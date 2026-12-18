// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

internal static partial class Interop
{
    internal static partial class AndroidCrypto
    {
        [LibraryImport(Libraries.AndroidCryptoNative, EntryPoint = "AndroidCryptoNative_MLDsaIsSupported",
            StringMarshalling = StringMarshalling.Utf8)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool MLDsaIsSupported(string algorithm);

        [LibraryImport(Libraries.AndroidCryptoNative, EntryPoint = "AndroidCryptoNative_MLDsaGenerateKey",
            StringMarshalling = StringMarshalling.Utf8)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool MLDsaGenerateKeyNative(
            string algorithm, out JObjectLifetime.SafeJObjectHandle publicKey, out JObjectLifetime.SafeJObjectHandle privateKey);

        internal static void MLDsaGenerateKey(
            string algorithm, out JObjectLifetime.SafeJObjectHandle publicKey, out JObjectLifetime.SafeJObjectHandle privateKey)
        {
            if (!MLDsaGenerateKeyNative(algorithm, out publicKey, out privateKey))
            {
                publicKey.Dispose();
                privateKey.Dispose();
                throw new CryptographicException();
            }
        }

        [LibraryImport(Libraries.AndroidCryptoNative, EntryPoint = "AndroidCryptoNative_MLDsaImportKey",
            StringMarshalling = StringMarshalling.Utf8)]
        private static partial JObjectLifetime.SafeJObjectHandle MLDsaImportKeyNative(
            string algorithm, ReadOnlySpan<byte> source, int sourceLength, [MarshalAs(UnmanagedType.Bool)] bool isPrivate);

        internal static JObjectLifetime.SafeJObjectHandle MLDsaImportKey(
            string algorithm, ReadOnlySpan<byte> source, bool isPrivate)
        {
            JObjectLifetime.SafeJObjectHandle key = MLDsaImportKeyNative(algorithm, source, source.Length, isPrivate);

            if (key.IsInvalid)
            {
                key.Dispose();
                throw new CryptographicException(SR.Cryptography_NotValidPublicOrPrivateKey);
            }

            return key;
        }

        [LibraryImport(Libraries.AndroidCryptoNative, EntryPoint = "AndroidCryptoNative_MLDsaExportKey")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool MLDsaExportKeyNative(
            JObjectLifetime.SafeJObjectHandle key,
            Span<byte> destination,
            int destinationLength,
            [MarshalAs(UnmanagedType.Bool)] bool isPrivate,
            out int bytesWritten);

        internal static int MLDsaExportKey(JObjectLifetime.SafeJObjectHandle key, Span<byte> destination, bool isPrivate)
        {
            if (!MLDsaExportKeyNative(key, destination, destination.Length, isPrivate, out int bytesWritten))
            {
                throw new CryptographicException(SR.Cryptography_NotRetrievable);
            }

            return bytesWritten;
        }

        [LibraryImport(Libraries.AndroidCryptoNative, EntryPoint = "AndroidCryptoNative_MLDsaSign",
            StringMarshalling = StringMarshalling.Utf8)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool MLDsaSignNative(
            string algorithm,
            JObjectLifetime.SafeJObjectHandle key,
            ReadOnlySpan<byte> data,
            int dataLength,
            Span<byte> signature,
            int signatureLength);

        internal static void MLDsaSign(
            string algorithm, JObjectLifetime.SafeJObjectHandle key, ReadOnlySpan<byte> data, Span<byte> signature)
        {
            if (!MLDsaSignNative(algorithm, key, data, data.Length, signature, signature.Length))
            {
                throw new CryptographicException();
            }
        }

        [LibraryImport(Libraries.AndroidCryptoNative, EntryPoint = "AndroidCryptoNative_MLDsaVerify",
            StringMarshalling = StringMarshalling.Utf8)]
        private static partial int MLDsaVerifyNative(
            string algorithm,
            JObjectLifetime.SafeJObjectHandle key,
            ReadOnlySpan<byte> data,
            int dataLength,
            ReadOnlySpan<byte> signature,
            int signatureLength);

        internal static bool MLDsaVerify(
            string algorithm, JObjectLifetime.SafeJObjectHandle key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        {
            const int Success = 1;
            const int InvalidSignature = 0;

            return MLDsaVerifyNative(algorithm, key, data, data.Length, signature, signature.Length) switch
            {
                Success => true,
                InvalidSignature => false,
                _ => throw new CryptographicException(),
            };
        }
    }
}
