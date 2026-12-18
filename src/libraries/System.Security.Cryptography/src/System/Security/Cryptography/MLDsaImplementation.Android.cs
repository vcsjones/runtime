// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

using System.Diagnostics;
using System.Formats.Asn1;
using System.Security.Cryptography.Asn1;
using SafeJObjectHandle = Interop.JObjectLifetime.SafeJObjectHandle;

namespace System.Security.Cryptography;

internal sealed partial class MLDsaImplementation : MLDsa
{
    private const int PrivateSeedSize = 32;

    // Both RFC 9881 key wrappers use one OID, no parameters, and up to 32 bytes of DER overhead.
    private const int MaxKeyEncodingOverhead = 32;

    private static readonly bool s_mldsa44Supported = Interop.AndroidCrypto.MLDsaIsSupported(MLDsaAlgorithm.MLDsa44.Name);
    private static readonly bool s_mldsa65Supported = Interop.AndroidCrypto.MLDsaIsSupported(MLDsaAlgorithm.MLDsa65.Name);
    private static readonly bool s_mldsa87Supported = Interop.AndroidCrypto.MLDsaIsSupported(MLDsaAlgorithm.MLDsa87.Name);

    private readonly SafeJObjectHandle? _publicKey;
    private readonly SafeJObjectHandle? _privateKey;

    private MLDsaImplementation(MLDsaAlgorithm algorithm, SafeJObjectHandle? publicKey, SafeJObjectHandle? privateKey)
        : base(algorithm)
    {
        Debug.Assert(publicKey is not null || privateKey is not null);
        _publicKey = publicKey;
        _privateKey = privateKey;
    }

    internal static partial bool SupportsAny() => s_mldsa44Supported || s_mldsa65Supported || s_mldsa87Supported;

    internal static partial bool IsAlgorithmSupported(MLDsaAlgorithm algorithm)
    {
        if (algorithm == MLDsaAlgorithm.MLDsa44)
        {
            return s_mldsa44Supported;
        }

        if (algorithm == MLDsaAlgorithm.MLDsa65)
        {
            return s_mldsa65Supported;
        }

        if (algorithm == MLDsaAlgorithm.MLDsa87)
        {
            return s_mldsa87Supported;
        }

        return false;
    }

    internal static partial MLDsaImplementation GenerateKeyImpl(MLDsaAlgorithm algorithm)
    {
        ThrowIfAlgorithmNotSupported(algorithm);
        Interop.AndroidCrypto.MLDsaGenerateKey(algorithm.Name, out SafeJObjectHandle publicKey, out SafeJObjectHandle privateKey);
        return new MLDsaImplementation(algorithm, publicKey, privateKey);
    }

    internal static partial MLDsaImplementation ImportPublicKey(MLDsaAlgorithm algorithm, ReadOnlySpan<byte> source)
    {
        ThrowIfAlgorithmNotSupported(algorithm);
        Debug.Assert(source.Length == algorithm.PublicKeySizeInBytes);

        ValueSubjectPublicKeyInfoAsn spki = new()
        {
            Algorithm = new ValueAlgorithmIdentifierAsn { Algorithm = algorithm.Oid },
            SubjectPublicKey = source,
        };

        AsnWriter writer = new(AsnEncodingRules.DER);
        spki.Encode(writer);
        SafeJObjectHandle publicKey = writer.Encode(
            algorithm.Name,
            static (name, encoded) => Interop.AndroidCrypto.MLDsaImportKey(name, encoded, isPrivate: false));
        return new MLDsaImplementation(algorithm, publicKey, privateKey: null);
    }

    internal static partial MLDsaImplementation ImportSeed(MLDsaAlgorithm algorithm, ReadOnlySpan<byte> source)
    {
        ThrowIfAlgorithmNotSupported(algorithm);
        Debug.Assert(algorithm.PrivateSeedSizeInBytes == PrivateSeedSize);
        Debug.Assert(source.Length == algorithm.PrivateSeedSizeInBytes);

        Span<byte> encodedSeed = stackalloc byte[PrivateSeedSize + MaxKeyEncodingOverhead];
        AsnWriter writer = new(AsnEncodingRules.DER);

        try
        {
            ValueMLDsaPrivateKeyAsn privateKeyAsn = new() { Seed = source };
            privateKeyAsn.Encode(writer);

            if (!writer.TryEncode(encodedSeed, out int written))
            {
                throw new CryptographicException(SR.Cryptography_NotValidPrivateKey);
            }

            writer.Reset();

            ValuePrivateKeyInfoAsn pkcs8 = new()
            {
                Version = 0,
                PrivateKeyAlgorithm = new ValueAlgorithmIdentifierAsn { Algorithm = algorithm.Oid },
                PrivateKey = encodedSeed[..written],
            };

            pkcs8.Encode(writer);

            SafeJObjectHandle privateKey = writer.Encode(
                algorithm.Name,
                static (name, encoded) => Interop.AndroidCrypto.MLDsaImportKey(name, encoded, isPrivate: true));

            return new MLDsaImplementation(algorithm, publicKey: null, privateKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encodedSeed);
            writer.Reset();
        }
    }

    internal static partial MLDsaImplementation ImportPrivateKey(MLDsaAlgorithm algorithm, ReadOnlySpan<byte> source)
    {
        ThrowIfAlgorithmNotSupported(algorithm);
        throw new CryptographicException(SR.Cryptography_MLDsaExpandedKeyFormatNotSupported);
    }

    protected override void SignDataCore(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context, Span<byte> destination)
    {
        ThrowIfContextNotSupported(context);
        SafeJObjectHandle privateKey = _privateKey ?? throw new CryptographicException(SR.Cryptography_NoPrivateKeyAvailable);
        Interop.AndroidCrypto.MLDsaSign(Algorithm.Name, privateKey, data, destination);
    }

    protected override bool VerifyDataCore(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
    {
        ThrowIfContextNotSupported(context);
        SafeJObjectHandle publicKey = _publicKey ??
            throw new PlatformNotSupportedException(SR.Cryptography_MLDsaPublicKeyFromSeedNotSupported);
        return Interop.AndroidCrypto.MLDsaVerify(Algorithm.Name, publicKey, data, signature);
    }

    protected override void SignPreHashCore(
        ReadOnlySpan<byte> hash,
        ReadOnlySpan<byte> context,
        string hashAlgorithmOid,
        Span<byte> destination)
    {
        throw new PlatformNotSupportedException(SR.Cryptography_MLDsaSignatureModeNotSupported);
    }

    protected override bool VerifyPreHashCore(
        ReadOnlySpan<byte> hash,
        ReadOnlySpan<byte> context,
        string hashAlgorithmOid,
        ReadOnlySpan<byte> signature)
    {
        throw new PlatformNotSupportedException(SR.Cryptography_MLDsaSignatureModeNotSupported);
    }

    protected override void SignMuCore(ReadOnlySpan<byte> externalMu, Span<byte> destination)
    {
        throw new PlatformNotSupportedException(SR.Cryptography_MLDsaSignatureModeNotSupported);
    }

    protected override bool VerifyMuCore(ReadOnlySpan<byte> externalMu, ReadOnlySpan<byte> signature)
    {
        throw new PlatformNotSupportedException(SR.Cryptography_MLDsaSignatureModeNotSupported);
    }

    protected override void ExportMLDsaPublicKeyCore(Span<byte> destination)
    {
        Debug.Assert(destination.Length == Algorithm.PublicKeySizeInBytes);

        if (_publicKey is null)
        {
            throw new PlatformNotSupportedException(SR.Cryptography_MLDsaPublicKeyFromSeedNotSupported);
        }

        int bufferLength = destination.Length + MaxKeyEncodingOverhead;

        using (CryptoPoolLease lease = CryptoPoolLease.Rent(bufferLength, skipClear: true))
        {
            Span<byte> spki = lease.Span;
            int written = Interop.AndroidCrypto.MLDsaExportKey(_publicKey, spki, isPrivate: false);
            ValueSubjectPublicKeyInfoAsn.Decode(spki[..written], AsnEncodingRules.DER, out ValueSubjectPublicKeyInfoAsn decoded);

            if (decoded.Algorithm.Algorithm != Algorithm.Oid ||
                decoded.Algorithm.HasParameters ||
                decoded.SubjectPublicKey.Length != destination.Length)
            {
                throw new CryptographicException(SR.Cryptography_NotValidPublicOrPrivateKey);
            }

            decoded.SubjectPublicKey.CopyTo(destination);
        }
    }

    protected override void ExportMLDsaPrivateSeedCore(Span<byte> destination)
    {
        Debug.Assert(Algorithm.PrivateSeedSizeInBytes == PrivateSeedSize);

        SafeJObjectHandle privateKey = _privateKey ?? throw new CryptographicException(SR.Cryptography_PqcNoSeed);
        Span<byte> pkcs8 = stackalloc byte[PrivateSeedSize + MaxKeyEncodingOverhead];

        try
        {
            int written = Interop.AndroidCrypto.MLDsaExportKey(privateKey, pkcs8, isPrivate: true);
            ValuePrivateKeyInfoAsn.Decode(pkcs8[..written], AsnEncodingRules.DER, out ValuePrivateKeyInfoAsn decoded);
            ValueMLDsaPrivateKeyAsn.Decode(decoded.PrivateKey, AsnEncodingRules.DER, out ValueMLDsaPrivateKeyAsn key);

            if (decoded.PrivateKeyAlgorithm.Algorithm != Algorithm.Oid ||
                decoded.PrivateKeyAlgorithm.HasParameters ||
                !key.HasSeed ||
                key.Seed.Length != destination.Length)
            {
                throw new CryptographicException(SR.Cryptography_PqcNoSeed);
            }

            key.Seed.CopyTo(destination);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    protected override void ExportMLDsaPrivateKeyCore(Span<byte> destination)
    {
        throw new CryptographicException(SR.Cryptography_MLDsaExpandedKeyFormatNotSupported);
    }

    protected override bool TryExportPkcs8PrivateKeyCore(Span<byte> destination, out int bytesWritten)
    {
        return MLDsaPkcs8.TryExportPkcs8PrivateKey(
            this,
            hasSeed: _privateKey is not null,
            hasPrivateKey: false,
            destination,
            out bytesWritten);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _privateKey?.Dispose();
            _publicKey?.Dispose();
        }

        base.Dispose(disposing);
    }

    private static void ThrowIfContextNotSupported(ReadOnlySpan<byte> context)
    {
        if (!context.IsEmpty)
        {
            throw new CryptographicException(SR.Cryptography_MLDsaSignatureModeNotSupported);
        }
    }

    private static void ThrowIfAlgorithmNotSupported(MLDsaAlgorithm algorithm)
    {
        if (!IsAlgorithmSupported(algorithm))
        {
            throw new CryptographicException(SR.Format(SR.Cryptography_AlgorithmNotSupported, algorithm.Name));
        }
    }
}
