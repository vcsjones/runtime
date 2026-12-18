// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

#include "pal_mldsa.h"
#include "pal_signature.h"

static jobject GetInstance(JNIEnv* env, jclass type, jmethodID getInstance, const char* algorithm)
{
    jstring name = make_java_string(env, algorithm);
    jobject instance = (*env)->CallStaticObjectMethod(env, type, getInstance, name);
    ReleaseLRef(env, name);
    return instance;
}

static void ClearByteArray(JNIEnv* env, jbyteArray array, jsize length)
{
    static const jbyte zeros[64] = { 0 };
    const jsize chunkSize = (jsize)sizeof(zeros);

    for (jsize offset = 0; offset < length;)
    {
        jsize remaining = length - offset;
        jsize count = remaining < chunkSize ? remaining : chunkSize;
        (*env)->SetByteArrayRegion(env, array, offset, count, zeros);
        offset += count;
    }
}

int32_t AndroidCryptoNative_MLDsaIsSupported(const char* algorithm)
{
    JNIEnv* env = GetJNIEnv();
    int32_t ret = FAIL;
    INIT_LOCALS(loc, generator, factory, signature);

    loc[generator] = GetInstance(env, g_keyPairGenClass, g_keyPairGenGetInstanceMethod, algorithm);
    if (TryClearJNIExceptions(env) || loc[generator] == NULL)
    {
        goto cleanup;
    }

    loc[factory] = GetInstance(env, g_KeyFactoryClass, g_KeyFactoryGetInstanceMethod, algorithm);
    if (TryClearJNIExceptions(env) || loc[factory] == NULL)
    {
        goto cleanup;
    }

    loc[signature] = GetInstance(env, g_SignatureClass, g_SignatureGetInstance, algorithm);
    if (!TryClearJNIExceptions(env) && loc[signature] != NULL)
    {
        ret = SUCCESS;
    }

cleanup:
    RELEASE_LOCALS(loc, env);
    return ret;
}

int32_t AndroidCryptoNative_MLDsaGenerateKey(const char* algorithm, jobject* publicKey, jobject* privateKey)
{
    *publicKey = NULL;
    *privateKey = NULL;

    JNIEnv* env = GetJNIEnv();
    int32_t ret = FAIL;
    INIT_LOCALS(loc, generator, pair, pub, priv);

    loc[generator] = GetInstance(env, g_keyPairGenClass, g_keyPairGenGetInstanceMethod, algorithm);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    loc[pair] = (*env)->CallObjectMethod(env, loc[generator], g_keyPairGenGenKeyPairMethod);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    loc[pub] = (*env)->CallObjectMethod(env, loc[pair], g_keyPairGetPublicMethod);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    loc[priv] = (*env)->CallObjectMethod(env, loc[pair], g_keyPairGetPrivateMethod);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    *publicKey = AddGRef(env, loc[pub]);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    *privateKey = AddGRef(env, loc[priv]);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    if (*publicKey != NULL && *privateKey != NULL)
    {
        ret = SUCCESS;
    }

cleanup:
    if (ret != SUCCESS)
    {
        ReleaseGRef(env, *privateKey);
        ReleaseGRef(env, *publicKey);
        *privateKey = NULL;
        *publicKey = NULL;
    }

    RELEASE_LOCALS(loc, env);
    return ret;
}

jobject AndroidCryptoNative_MLDsaImportKey(const char* algorithm, const uint8_t* source, int32_t sourceLength, int32_t isPrivate)
{
    JNIEnv* env = GetJNIEnv();
    jobject ret = NULL;
    INIT_LOCALS(loc, factory, encoded, spec, key);

    loc[factory] = GetInstance(env, g_KeyFactoryClass, g_KeyFactoryGetInstanceMethod, algorithm);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    loc[encoded] = make_java_byte_array(env, sourceLength);
    (*env)->SetByteArrayRegion(env, loc[encoded], 0, sourceLength, (const jbyte*)source);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    jclass specClass = isPrivate ? g_PKCS8EncodedKeySpec : g_X509EncodedKeySpecClass;
    jmethodID ctor = isPrivate ? g_PKCS8EncodedKeySpecCtor : g_X509EncodedKeySpecCtor;
    loc[spec] = (*env)->NewObject(env, specClass, ctor, loc[encoded]);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    jmethodID generate = isPrivate ? g_KeyFactoryGenPrivateMethod : g_KeyFactoryGenPublicMethod;
    loc[key] = (*env)->CallObjectMethod(env, loc[factory], generate, loc[spec]);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    ret = AddGRef(env, loc[key]);
    (void)CheckJNIExceptions(env);

cleanup:
    if (isPrivate && loc[encoded] != NULL)
    {
        ClearByteArray(env, loc[encoded], sourceLength);
    }

    RELEASE_LOCALS(loc, env);
    return ret;
}

int32_t AndroidCryptoNative_MLDsaExportKey(
    jobject key, uint8_t* destination, int32_t destinationLength, int32_t isPrivate, int32_t* bytesWritten)
{
    *bytesWritten = 0;

    JNIEnv* env = GetJNIEnv();
    int32_t ret = FAIL;
    jsize encodedLength = 0;
    INIT_LOCALS(loc, encoded);

    loc[encoded] = (*env)->CallObjectMethod(env, key, g_KeyGetEncoded);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    if (loc[encoded] == NULL)
    {
        goto cleanup;
    }

    encodedLength = (*env)->GetArrayLength(env, loc[encoded]);
    if (encodedLength > destinationLength)
    {
        goto cleanup;
    }

    (*env)->GetByteArrayRegion(env, loc[encoded], 0, encodedLength, (jbyte*)destination);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    *bytesWritten = encodedLength;
    ret = SUCCESS;

cleanup:
    if (isPrivate && encodedLength > 0)
    {
        ClearByteArray(env, loc[encoded], encodedLength);
    }

    RELEASE_LOCALS(loc, env);
    return ret;
}

static jobject CreateSignature(
    JNIEnv* env, const char* algorithm, jobject key, uint8_t* data, int32_t dataLength, bool signing)
{
    jobject ret = NULL;
    INIT_LOCALS(loc, signature, message);

    loc[signature] = GetInstance(env, g_SignatureClass, g_SignatureGetInstance, algorithm);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    (*env)->CallVoidMethod(env, loc[signature], signing ? g_SignatureInitSign : g_SignatureInitVerify, key);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    if (dataLength != 0)
    {
        // Signature.update consumes the message without modifying the caller's buffer.
        loc[message] = (*env)->NewDirectByteBuffer(env, data, dataLength);
        ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

        if (loc[message] == NULL)
        {
            goto cleanup;
        }

        (*env)->CallVoidMethod(env, loc[signature], g_SignatureUpdateByteBuffer, loc[message]);
        ON_EXCEPTION_PRINT_AND_GOTO(cleanup);
    }

    ret = loc[signature];
    loc[signature] = NULL;

cleanup:
    RELEASE_LOCALS(loc, env);
    return ret;
}

int32_t AndroidCryptoNative_MLDsaSign(
    const char* algorithm, jobject key, uint8_t* data, int32_t dataLength, uint8_t* signature, int32_t signatureLength)
{
    JNIEnv* env = GetJNIEnv();
    int32_t ret = FAIL;
    INIT_LOCALS(loc, signer, result);

    loc[signer] = CreateSignature(env, algorithm, key, data, dataLength, true);
    if (loc[signer] == NULL)
    {
        goto cleanup;
    }

    loc[result] = (*env)->CallObjectMethod(env, loc[signer], g_SignatureSign);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    if (loc[result] == NULL || (*env)->GetArrayLength(env, loc[result]) != signatureLength)
    {
        goto cleanup;
    }

    (*env)->GetByteArrayRegion(env, loc[result], 0, signatureLength, (jbyte*)signature);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    ret = SUCCESS;

cleanup:
    RELEASE_LOCALS(loc, env);
    return ret;
}

int32_t AndroidCryptoNative_MLDsaVerify(
    const char* algorithm, jobject key, uint8_t* data, int32_t dataLength, const uint8_t* signature, int32_t signatureLength)
{
    JNIEnv* env = GetJNIEnv();
    int32_t ret = SIGNATURE_VERIFICATION_ERROR;
    INIT_LOCALS(loc, verifier, encoded);

    loc[verifier] = CreateSignature(env, algorithm, key, data, dataLength, false);
    if (loc[verifier] == NULL)
    {
        goto cleanup;
    }

    loc[encoded] = make_java_byte_array(env, signatureLength);
    (*env)->SetByteArrayRegion(env, loc[encoded], 0, signatureLength, (const jbyte*)signature);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    jboolean verified = (*env)->CallBooleanMethod(env, loc[verifier], g_SignatureVerify, loc[encoded]);
    ON_EXCEPTION_PRINT_AND_GOTO(cleanup);

    ret = verified ? SUCCESS : FAIL;

cleanup:
    RELEASE_LOCALS(loc, env);
    return ret;
}
