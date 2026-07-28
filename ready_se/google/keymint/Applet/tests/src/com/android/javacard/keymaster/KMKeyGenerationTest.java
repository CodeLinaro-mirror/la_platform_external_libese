/*
 * Copyright(C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.android.javacard.keymaster;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import javacard.framework.Util;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

/** This class tests the key generation operations and validations in KeyMint Applet. */
@RunWith(JUnit4.class)
public final class KMKeyGenerationTest extends KMBaseFunctionalTest {

    // Test Case 1 (Unsupported Tag): Generate a key with an invalid/unsupported tag -> Assert
    // UNSUPPORTED_TAG.
    @Test
    public void testGenerateKey_unsupportedTag_minSecondsBtwOps() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .minSecBetweenOps(1)
                        .algorithm(KMType.AES)
                        .keySize((short) 128)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .blockMode(new byte[] {KMType.ECB})
                        .build();
        short err = generateKeyError(keyParams);
        assertEquals(KMError.UNSUPPORTED_TAG, err);
    }

    @Test
    public void testGenerateKey_unsupportedTag_trustedUserPresence() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .trustedUserPresenceRequired()
                        .algorithm(KMType.AES)
                        .keySize((short) 128)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .blockMode(new byte[] {KMType.ECB})
                        .build();

        short err = generateKeyError(keyParams);
        assertEquals(KMError.UNSUPPORTED_TAG, err);
    }

    // Test Case 2 (Incompatible Purpose): Generate a key with purposes ATTEST_KEY AND SIGN ->
    // Assert INCOMPATIBLE_PURPOSE.
    @Test
    public void testGenerateKey_incompatiblePurpose() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.EC)
                        .ecCurve(KMType.P_256)
                        .purpose(new byte[] {KMType.ATTEST_KEY, KMType.SIGN})
                        .digest(new byte[] {KMType.SHA2_256})
                        .setDefaultValidity()
                        .build();

        short err = generateKeyError(keyParams);
        assertEquals(KMError.INCOMPATIBLE_PURPOSE, err);
    }

    // Test Case 3 (Unsupported Algorithm): Generate a key with ALGORITHM tag set to an invalid
    // value -> Assert UNKNOWN_ERROR.
    // Note: The decoder validates enums, so passing invalid algorithm (99) throws ISOException
    // during decode, returning UNKNOWN_ERROR.
    @Test
    public void testGenerateKey_unsupportedAlgorithm() {
        // Manually construct invalid algorithm tag (ALGORITHM = 99) to bypass host validation
        short invalidAlgTag = KMType.instance(KMType.TAG_TYPE, (short) 5);
        Util.setShort(
                KMType.heap, (short) (invalidAlgTag + KMType.TLV_HEADER_SIZE), KMType.ENUM_TAG);
        Util.setShort(
                KMType.heap,
                (short) (invalidAlgTag + KMType.TLV_HEADER_SIZE + 2),
                KMType.ALGORITHM);
        KMType.heap[(short) (invalidAlgTag + KMType.TLV_HEADER_SIZE + 4)] = (byte) 99;

        short arr = KMArray.instance((short) 1);
        KMArray.cast(arr).add((short) 0, invalidAlgTag);
        short keyParams = KMKeyParameters.instance(arr);

        short err = generateKeyError(keyParams);
        assertEquals(KMError.UNKNOWN_ERROR, err);
    }

    // Test Case 4 (Device Unique Attestation): Generate a key with DEVICE_UNIQUE_ATTESTATION tag
    // present -> Assert CANNOT_ATTEST_IDS.
    @Test
    public void testGenerateKey_deviceUniqueAttestation() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .deviceUniqueAttestation()
                        .algorithm(KMType.EC)
                        .ecCurve(KMType.P_256)
                        .purpose(new byte[] {KMType.SIGN})
                        .digest(new byte[] {KMType.SHA2_256})
                        .build();

        short err = generateKeyError(keyParams);
        assertEquals(KMError.CANNOT_ATTEST_IDS, err);
    }

    // Test Case 5 (Missing Challenge): Generate an RSA key, pass a valid attKeyBlob, but do NOT
    // pass attChallenge -> Assert ATTESTATION_CHALLENGE_MISSING.
    @Test
    public void testGenerateKey_missingChallenge() throws Exception {
        // 1. Generate an ATTEST_KEY (self-signed EC key)
        short attestKeyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.EC)
                        .ecCurve(KMType.P_256)
                        .purpose(new byte[] {KMType.ATTEST_KEY})
                        .digest(new byte[] {KMType.SHA2_256})
                        .setDefaultValidity()
                        .build();
        short attestKeyResult = generateKey(attestKeyParams);
        byte[] attKeyBlob =
                KMTestUtils.getByteBlobBytes(KMArray.cast(attestKeyResult).get((short) 1));
        byte[] certBytes =
                KMTestUtils.getByteBlobBytes(
                        KMArray.cast(KMArray.cast(attestKeyResult).get((short) 3)).get((short) 0));

        // Parse cert to get subject (issuer for next cert)
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert =
                (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certBytes));
        byte[] issuerDer = cert.getSubjectX500Principal().getEncoded();

        // 2. Generate RSA key passing attKeyBlob but NO challenge in keyParams
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.RSA)
                        .keySize((short) 2048)
                        .publicExponent(65537)
                        .purpose(new byte[] {KMType.SIGN})
                        .digest(new byte[] {KMType.SHA2_256})
                        .padding(new byte[] {KMType.RSA_PKCS1_1_5_SIGN})
                        .attestationApplicationId("appid".getBytes(StandardCharsets.UTF_8))
                        .setDefaultValidity()
                        .build();

        // Prepare APDU arguments
        short attKeyBlobPtr = byteBlob(attKeyBlob);
        short issuerPtr = byteBlob(issuerDer);
        // Re-build attestKeyParams
        short attKeyParamsPtr =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.EC)
                        .ecCurve(KMType.P_256)
                        .purpose(new byte[] {KMType.ATTEST_KEY})
                        .digest(new byte[] {KMType.SHA2_256})
                        .setDefaultValidity()
                        .build();

        short err = generateKeyError(keyParams, attKeyBlobPtr, attKeyParamsPtr, issuerPtr);
        assertEquals(KMError.ATTESTATION_CHALLENGE_MISSING, err);
    }

    // Test Case 6 (Keys Not Provisioned): Generate an RSA key, pass attChallenge, but do NOT pass
    // attKeyBlob -> Assert ATTESTATION_KEYS_NOT_PROVISIONED. Note: Applet does not support
    // factory provisioned keys.
    @Test
    public void testGenerateKey_keysNotProvisioned() {
        byte[] challenge = "challenge".getBytes(StandardCharsets.UTF_8);
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.RSA)
                        .keySize((short) 2048)
                        .publicExponent(65537)
                        .purpose(new byte[] {KMType.SIGN})
                        .digest(new byte[] {KMType.SHA2_256})
                        .padding(new byte[] {KMType.RSA_PKCS1_1_5_SIGN})
                        .attestationChallenge(challenge)
                        .setDefaultValidity()
                        .build();

        short err = generateKeyError(keyParams);
        assertEquals(KMError.ATTESTATION_KEYS_NOT_PROVISIONED, err);
    }

    // Test Case 7 (Fake Cert Mode): Generate an RSA key with PURPOSE set to DECRYPT only, and no
    // attChallenge -> Verify success and that a fake certificate (no signature) is returned.
    @Test
    public void testGenerateKey_fakeCertMode_rsa() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.RSA)
                        .keySize((short) 2048)
                        .publicExponent(65537)
                        .purpose(new byte[] {KMType.DECRYPT})
                        .padding(new byte[] {KMType.RSA_OAEP})
                        .digest(new byte[] {KMType.SHA2_256})
                        .setDefaultValidity()
                        .build();

        short ret = generateKey(keyParams);
        short certChain = KMArray.cast(ret).get((short) 3);
        assertTrue(KMArray.cast(certChain).length() > 0);
        short certBlob = KMArray.cast(certChain).get((short) 0);
        byte[] certBytes = KMTestUtils.getByteBlobBytes(certBlob);
        assertNotNull(certBytes);
        assertTrue(certBytes.length > 0);
    }

    // Test Case 8 (Attestation Cert Mode): Generate EC key attested by another EC key.
    @Test
    public void testGenerateKey_attestationCertMode() throws Exception {
        // 1. Generate an ATTEST_KEY (self-signed EC key)
        short attestKeyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.EC)
                        .ecCurve(KMType.P_256)
                        .purpose(new byte[] {KMType.ATTEST_KEY})
                        .digest(new byte[] {KMType.SHA2_256})
                        .setDefaultValidity()
                        .build();
        short attestKeyResult = generateKey(attestKeyParams);
        byte[] attKeyBlob =
                KMTestUtils.getByteBlobBytes(KMArray.cast(attestKeyResult).get((short) 1));
        byte[] certBytes =
                KMTestUtils.getByteBlobBytes(
                        KMArray.cast(KMArray.cast(attestKeyResult).get((short) 3)).get((short) 0));

        // Parse cert to get subject (issuer for next cert)
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert =
                (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certBytes));
        byte[] issuerDer = cert.getSubjectX500Principal().getEncoded();

        // 2. Generate EC key, passing attKeyBlob and challenge
        byte[] challenge = "challenge".getBytes(StandardCharsets.UTF_8);
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.EC)
                        .ecCurve(KMType.P_256)
                        .purpose(new byte[] {KMType.SIGN})
                        .digest(new byte[] {KMType.SHA2_256})
                        .attestationChallenge(challenge)
                        .attestationApplicationId("appid".getBytes(StandardCharsets.UTF_8))
                        .setDefaultValidity()
                        .build();

        // Prepare APDU arguments
        short attKeyBlobPtr = byteBlob(attKeyBlob);
        short issuerPtr = byteBlob(issuerDer);
        // Re-build attestKeyParams
        short attKeyParamsPtr =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.EC)
                        .ecCurve(KMType.P_256)
                        .purpose(new byte[] {KMType.ATTEST_KEY})
                        .digest(new byte[] {KMType.SHA2_256})
                        .setDefaultValidity()
                        .build();

        short ret = generateKey(keyParams, attKeyBlobPtr, attKeyParamsPtr, issuerPtr);
        short certChain = KMArray.cast(ret).get((short) 3);
        assertTrue(KMArray.cast(certChain).length() > 0);

        // Verify the attestation certificate was signed by the attest key
        byte[] attCertBytes = KMTestUtils.getByteBlobBytes(KMArray.cast(certChain).get((short) 0));
        X509Certificate attCert =
                (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(attCertBytes));
        attCert.verify(cert.getPublicKey());
    }

    @Test
    public void testGenerateKey_cryptoExceptionInGeneration() {
        // Configure mock provider to fail AES key creation
        mMockProvider.setForceAesKeyCreationFail(true);

        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.AES)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .keySize((short) 128)
                        .blockMode(new byte[] {KMType.ECB})
                        .build();

        short err = generateKeyError(keyParams);
        assertEquals(KMError.UNKNOWN_ERROR, err);
    }
}
