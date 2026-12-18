// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

#pragma once

#include "pal_jni.h"

PALEXPORT int32_t AndroidCryptoNative_MLDsaIsSupported(const char* algorithm);

PALEXPORT int32_t AndroidCryptoNative_MLDsaGenerateKey(const char* algorithm, jobject* publicKey, jobject* privateKey);

PALEXPORT jobject AndroidCryptoNative_MLDsaImportKey(
    const char* algorithm, const uint8_t* source, int32_t sourceLength, int32_t isPrivate);

PALEXPORT int32_t AndroidCryptoNative_MLDsaExportKey(
    jobject key, uint8_t* destination, int32_t destinationLength, int32_t isPrivate, int32_t* bytesWritten);

PALEXPORT int32_t AndroidCryptoNative_MLDsaSign(
    const char* algorithm, jobject key, uint8_t* data, int32_t dataLength, uint8_t* signature, int32_t signatureLength);

PALEXPORT int32_t AndroidCryptoNative_MLDsaVerify(
    const char* algorithm, jobject key, uint8_t* data, int32_t dataLength, const uint8_t* signature, int32_t signatureLength);
