/*
 * Copyright (C) 2026 The Android Open Source Project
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

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.HexFormat;

@RunWith(JUnit4.class)
public final class KMKeyImportTest extends KMBaseFunctionalTest {

    private static final byte[] SAMPLE_EC_P256_PKCS8_DER =
            HexFormat.of()
                    .parseHex(
                            "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010"
                                    + "10420526c02acabdd79b77a346fc5a89f068399a94c74b5a34e11b"
                                    + "178b3dcfb8b9f68a144034200044840001ed1ee455eb5fa1dd54fa"
                                    + "ee5f5eea087d41bf2479a1aa19c1cfd6edc389684e2eea3ae49b3a"
                                    + "8a6c2e72aa1f6fd7c8a8195bbc81501e8c1749dac3ccbd8");

    private static final byte[] SAMPLE_RSA_2048_PKCS8_DER =
            HexFormat.of()
                    .parseHex(
                            "308204bf020100300d06092a864886f70d0101010500048204a9308204a50201000282010100"
                                + "c3a8d55de1782a54b5d8586b98a99e0c241bf35a4a991226274ff5d2ea4db79290b4450d75a1"
                                + "b9ff23dfbf75ef8d443380f95b87c00ae9c6b9cf16bb103312ddff7fed6140aee3e126eca137"
                                + "1921771d9a3b5f9cd3979c9537bb7a0f1b6b5def03785115e607b32a41d50404cb0a9d6fec01"
                                + "6c173dd7e0f0f0411052fb3c98d7c260d3bd169241cdf531c335a384777f039471b5fa7e6772"
                                + "70311fbf526b0dcc9afb8bc34d2c91592a25d7c8ab916b50bed72c8f9f8609a09cf8513db86b"
                                + "bd6aac17227ac2891c20bd7f7bb8b68713b1943183c2af364fc3afe103932233640f83a9fd31"
                                + "2fb546bf05af3c251d431cd67461731b0e2a24c327817d2470aca4a902030100010282010009"
                                + "001f7e8fd466081b0c5e76e6a128d8d0a16b86a4075a1720b8542bd564e954a7eceeff4141c5"
                                + "0b58545edb973f359bb3eb649b4049903af8c9aeb740b5c4c0ab13f0b0c857b33a647ebea4c8"
                                + "f669e315f8f4bb435d8651b3ec5f1f4a48dc5b961a870a5d984d94dc4de6ff2c72eace9ef9ea"
                                + "c5bfedca16734adeec1e4c0990d0b3b6b55b8e94480a1aed42a5e1cf5b79122bfb16a844061e"
                                + "1f8bfca5803ea11b455ef01665ec942f06d3eb1d768cac6ac61879d0568d4ecc91f8ba9a9a82"
                                + "7dcd3434c21853a8e8d00c5300d450e604a82ba7b289cb997423e987237c39319a5b7f1afd4c"
                                + "034bae7584d20aa4fdc11f274acb17d37b00e3cdceb7abedfcd4dd02818100dc8f3190caa904"
                                + "da73ed2eaf2f26afbeb2fa93f56fc842c6320da05d11d24a2a9a731ab32cf5040c03ae6350fe"
                                + "7fc0e78d94b9b1a2800fe7f9c5495386f7cb8e7adf593707115ea01fc20e8e4b945e81653b4f"
                                + "e41830545575d51194b4e9fd220fe160ce4f01b142197ee02b4beddfd7996affe5cadc3b9d1b"
                                + "e6b7ef4620af4502818100e3195fad89806c586a731aaf958cfe8fc5330ccb6baa7921ab3866"
                                + "156cfee828c59fe1c56482731ded97e050c0907f4159a2ce957c6e0196ae785c4b2389cd727f"
                                + "779a8909a1e182516e7349aea0bc510234b0ce852de9f5c388476b0655124df8ceb46cfb86ec"
                                + "4584edc247fadd8a311c908f8f4f559b4c12242a7a81f7741502818100c0f5a5ef7ede1018ee"
                                + "82faecd8db87b5d6efd2b24f716cb9e8e07303f9ab78a77d28669b8b2170c0f217875c3ccb98"
                                + "00fca4b930e772127868d4692a6252380c17038011dc651ddc08ecc5bf47f02e1e166aa5a270"
                                + "6717e10c8db42bdd7b38b2ac22098775278de4be5979d567405d2d4a538a3d8814d532c64e3b"
                                + "6d627505e10281810084519f6eb464103cbfe14b162d13d6aa9c22af7cc2c1b40c4afff472dd"
                                + "6bf486f506bffc4c20b9c4215051919b7155c414df08710eebe59f0f0eefef93c851dd39a9cd"
                                + "6fb51e0e0fe9346a95eeda967eb8c34c953801d584ada5f4bec614c1328f1a9903bad6154a38"
                                + "3673f18e989051272c8f88d797b081753c7f479bfc3b3502818100952407417db43f2c41ff50"
                                + "be22d6e1235448ce3f2fdcafe5b14956639e3af414c99072d1283a1d4b137dfd5e526e87cf41"
                                + "4a2cc94e4092ba4ce538c3d46be6a5214bfb0629802656c1d4a592cd064b2e0edb4bb2950b10"
                                + "7d1a4193cb352065e156b748aebabc9cc8ecb6a2e879600ff4e776023baaded491c3572fcc6a"
                                + "308903");

    @Test
    public void testImportKey_incompatiblePurpose() {
        // ATTEST_KEY cannot be combined with other purposes.
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.EC)
                        .purpose(new byte[] {KMType.ATTEST_KEY, KMType.SIGN})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(new byte[16]);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.INCOMPATIBLE_PURPOSE, err);
    }

    @Test
    public void testImportKey_rollbackResistanceUnavailable() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.AES)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .rollbackResistance()
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[16]);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.ROLLBACK_RESISTANCE_UNAVAILABLE, err);
    }

    @Test
    public void testImportKey_earlyBootEnded() {
        // EARLY_BOOT_ONLY is not allowed during import.
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.AES)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .earlyBootOnly()
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[16]);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.EARLY_BOOT_ENDED, err);
    }

    @Test
    public void testImportKeyUnsupportedTag_minSecondsBtwOps() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .minSecBetweenOps(1)
                        .algorithm(KMType.AES)
                        .keySize((short) 128)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[16]);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.UNSUPPORTED_TAG, err);
    }

    @Test
    public void testImportKeyUnsupportedTag_trustedUserPresence() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .trustedUserPresenceRequired()
                        .algorithm(KMType.AES)
                        .keySize((short) 128)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[16]);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.UNSUPPORTED_TAG, err);
    }

    @Test
    public void testImportKey_missingAlgorithm() {
        short keyParams = new KMKeyParametersBuilder().purpose(new byte[] {KMType.ENCRYPT}).build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[16]);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.INVALID_ARGUMENT, err);
    }

    @Test
    public void testImportKey_symmetricFormatNotRaw() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.AES)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .build();
        // PKCS8 is invalid for symmetric keys.
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(new byte[16]);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.UNSUPPORTED_KEY_FORMAT, err);
    }

    @Test
    public void testImportKey_asymmetricFormatNotPkcs8() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.RSA)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .build();
        // RAW is invalid for RSA.
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        // Use a properly encoded RSA key even though the format is invalid.
        short keyBlob = byteBlob(SAMPLE_RSA_2048_PKCS8_DER);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.UNSUPPORTED_KEY_FORMAT, err);
    }

    @Test
    public void testImportAesKey_happyPath() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.AES)
                        .purpose(new byte[] {KMType.ENCRYPT, KMType.DECRYPT})
                        .keySize((short) 128)
                        .blockMode(new byte[] {KMType.CTR})
                        .noAuthRequired()
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        byte[] keyMaterial = new byte[] {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        short keyBlob = byteBlob(keyMaterial);

        short ret = importKey(keyParams, keyFormat, keyBlob);
        assertNotNull(ret);
        // Response structure: [Error, KeyBlob, Characteristics, Certs]
        short err = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        assertEquals(KMError.OK, err);

        short importedBlob = KMArray.cast(ret).get((short) 1);
        assertTrue(KMByteBlob.cast(importedBlob).length() > 0);
    }

    @Test
    public void testImportTdesKey_happyPath() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.DES)
                        .purpose(new byte[] {KMType.ENCRYPT, KMType.DECRYPT})
                        .keySize((short) 168)
                        .blockMode(new byte[] {KMType.CBC})
                        .noAuthRequired()
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        // TDES key material must be 24 bytes
        byte[] keyMaterial = new byte[24];
        for (int i = 0; i < 24; i++) {
            keyMaterial[i] = (byte) (i + 1);
        }
        short keyBlob = byteBlob(keyMaterial);

        short ret = importKey(keyParams, keyFormat, keyBlob);
        assertNotNull(ret);
        short err = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        assertEquals(KMError.OK, err);

        short importedBlob = KMArray.cast(ret).get((short) 1);
        assertTrue(KMByteBlob.cast(importedBlob).length() > 0);
    }

    @Test
    public void testImportHmacKey_happyPath() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.HMAC)
                        .purpose(new byte[] {KMType.SIGN, KMType.VERIFY})
                        .keySize((short) 256)
                        .digest(new byte[] {KMType.SHA2_256})
                        .minMacLength((short) 128)
                        .noAuthRequired()
                        .setDefaultValidity()
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        // 256-bit key = 32 bytes
        byte[] keyMaterial = new byte[32];
        for (int i = 0; i < 32; i++) {
            keyMaterial[i] = (byte) (i + 1);
        }
        short keyBlob = byteBlob(keyMaterial);

        short ret = importKey(keyParams, keyFormat, keyBlob);
        assertNotNull(ret);
        short err = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        assertEquals(KMError.OK, err);

        short importedBlob = KMArray.cast(ret).get((short) 1);
        assertTrue(KMByteBlob.cast(importedBlob).length() > 0);
    }

    @Test
    public void testImportRsaKey_happyPath() throws Exception {
        byte[] pkcs8Der = SAMPLE_RSA_2048_PKCS8_DER;

        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.RSA)
                        .purpose(
                                new byte[] {
                                    KMType.ENCRYPT, KMType.DECRYPT, KMType.SIGN, KMType.VERIFY
                                })
                        .keySize((short) 2048)
                        .publicExponent(65537)
                        .padding(new byte[] {KMType.PADDING_NONE}) // No padding
                        .digest(new byte[] {KMType.DIGEST_NONE})
                        .noAuthRequired()
                        .setDefaultValidity()
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(pkcs8Der);

        short ret = importKey(keyParams, keyFormat, keyBlob);
        assertNotNull(ret);
        short err = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        assertEquals(KMError.OK, err);

        short importedBlob = KMArray.cast(ret).get((short) 1);
        assertTrue(KMByteBlob.cast(importedBlob).length() > 0);
    }

    @Test
    public void testImportEcKey_happyPath() throws Exception {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.EC)
                        .purpose(new byte[] {KMType.SIGN, KMType.VERIFY})
                        .keySize((short) 256)
                        .ecCurve(KMType.P_256)
                        .digest(new byte[] {KMType.SHA2_256})
                        .noAuthRequired()
                        .setDefaultValidity()
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(SAMPLE_EC_P256_PKCS8_DER);

        short ret = importKey(keyParams, keyFormat, keyBlob);
        assertNotNull(ret);
        short err = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        assertEquals(KMError.OK, err);

        short importedBlob = KMArray.cast(ret).get((short) 1);
        assertTrue(KMByteBlob.cast(importedBlob).length() > 0);
    }

    @Test
    public void testImportKey_attestationCertMode() throws Exception {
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

        // 2. Import EC key, passing attKeyBlob and challenge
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

        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(SAMPLE_EC_P256_PKCS8_DER);

        // Note: We cannot reuse attestKeyParams here because the Applet cleans the transient heap
        // after processing the generateKey APDU command, which invalidates the old pointer.
        short attKeyParamsPtr =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.EC)
                        .ecCurve(KMType.P_256)
                        .purpose(new byte[] {KMType.ATTEST_KEY})
                        .digest(new byte[] {KMType.SHA2_256})
                        .setDefaultValidity()
                        .build();

        short ret =
                importKey(keyParams, keyFormat, keyBlob, attKeyBlobPtr, attKeyParamsPtr, issuerPtr);
        assertNotNull(ret);
        short err = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        assertEquals(KMError.OK, err);

        short certChain = KMArray.cast(ret).get((short) 3);
        assertTrue(KMArray.cast(certChain).length() > 0);

        // Verify the attestation certificate was signed by the attest key
        byte[] attCertBytes = KMTestUtils.getByteBlobBytes(KMArray.cast(certChain).get((short) 0));
        X509Certificate attCert =
                (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(attCertBytes));
        attCert.verify(cert.getPublicKey());
    }

    // --- EC Import Coverage Tests ---

    @Test
    public void testImportEcKey_missingKeySizeAndCurve() throws Exception {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.EC)
                        .purpose(new byte[] {KMType.SIGN, KMType.VERIFY})
                        .digest(new byte[] {KMType.SHA2_256})
                        .noAuthRequired()
                        .setDefaultValidity()
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(SAMPLE_EC_P256_PKCS8_DER);

        short ret = importKey(keyParams, keyFormat, keyBlob);
        assertNotNull(ret);
        short err = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        assertEquals(KMError.OK, err);
    }

    @Test
    public void testImportEcKey_mismatchKeySize() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.EC)
                        .keySize((short) 384) // Mismatch (key is 256)
                        .purpose(new byte[] {KMType.SIGN})
                        .digest(new byte[] {KMType.SHA2_256})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(SAMPLE_EC_P256_PKCS8_DER);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.IMPORT_PARAMETER_MISMATCH, err);
    }

    @Test
    public void testImportEcKey_mismatchCurve() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.EC)
                        .ecCurve(KMType.P_384) // Mismatch (key is P_256)
                        .purpose(new byte[] {KMType.SIGN})
                        .digest(new byte[] {KMType.SHA2_256})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(SAMPLE_EC_P256_PKCS8_DER);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.IMPORT_PARAMETER_MISMATCH, err);
    }

    @Test
    public void testImportEcKey_unsupportedCurve_parserRejection() throws Exception {
        // Use P-384 key DER containing public key
        byte[] pkcs8Der =
                HexFormat.of()
                        .parseHex(
                                "3081b6020100301006072a8648ce3d020106052b8104002204819e30819b02010"
                                        + "104308b583c0adc3e91427355fd250d67c761a1805015aa8948001"
                                        + "1c57126e8f15eabbce01cfffa9f1e7f8e8891520ef6d3a1a164036"
                                        + "20004cff669f85edabf34ada4e47cfae47dd8f909a60a7d4b4b350"
                                        + "357932f98912142bcdb958335e0d0161a0bf65b2e7e64d93451114"
                                        + "395bad42f605a6325f6ec65fa5dbf27c6548bf2c365253ac08846e"
                                        + "9d982c8c730c9ff3a4fa8b525ff299a1bc2");

        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.EC)
                        .keySize((short) 384)
                        .ecCurve(KMType.P_384) // Unsupported by StrongBox
                        .purpose(new byte[] {KMType.SIGN})
                        .digest(new byte[] {KMType.SHA2_256})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(pkcs8Der);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        // Note: The Applet's ASN.1 parser compares the entire AlgorithmIdentifier block
        // (including both algorithm OID and curve OID) as a single static byte array (EC_ALGORITHM)
        // which is hardcoded for P-256. A mismatch in the curve OID (like P-384 here) causes the
        // comparison in decodeCommon to fail and throw UNKNOWN_ERROR, instead of parsing the OID
        // separately to return UNSUPPORTED_EC_CURVE or UNSUPPORTED_ALGORITHM.

        // TODO(b/543224822): Refactor KMAsn1Parser.decodeCommon to parse the algorithm OID and
        // curve OID separately. If the algorithm matches EC but the curve is not P-256, it should
        // throw UNSUPPORTED_EC_CURVE (or UNSUPPORTED_ALGORITHM if the algorithm itself is not
        // supported),
        // instead of throwing UNKNOWN_ERROR on a flat byte comparison failure.
        assertEquals(KMError.UNKNOWN_ERROR, err);
    }

    // --- HMAC Import Coverage Tests ---

    @Test
    public void testImportHmacKey_missingKeySize() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.HMAC)
                        .purpose(new byte[] {KMType.SIGN, KMType.VERIFY})
                        .digest(new byte[] {KMType.SHA2_256})
                        .minMacLength((short) 128)
                        .noAuthRequired()
                        .setDefaultValidity()
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[32]); // 256 bits

        short ret = importKey(keyParams, keyFormat, keyBlob);
        assertNotNull(ret);
        short err = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        assertEquals(KMError.OK, err);
    }

    @Test
    public void testImportHmacKey_unsupportedKeySize() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.HMAC)
                        .purpose(new byte[] {KMType.SIGN})
                        .keySize((short) 32) // Too small (min 64)
                        .digest(new byte[] {KMType.SHA2_256})
                        .minMacLength((short) 64)
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[4]); // 32 bits

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.UNSUPPORTED_KEY_SIZE, err);
    }

    @Test
    public void testImportHmacKey_keySizeMismatch() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.HMAC)
                        .purpose(new byte[] {KMType.SIGN})
                        .keySize((short) 256) // Mismatch (key is 128)
                        .digest(new byte[] {KMType.SHA2_256})
                        .minMacLength((short) 128)
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[16]); // 128 bits

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.IMPORT_PARAMETER_MISMATCH, err);
    }

    // --- TDES Import Coverage Tests ---

    @Test
    public void testImportTdesKey_missingKeySize() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.DES)
                        .purpose(new byte[] {KMType.ENCRYPT, KMType.DECRYPT})
                        .blockMode(new byte[] {KMType.CBC})
                        .noAuthRequired()
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[24]); // 192 bits (TDES)

        short ret = importKey(keyParams, keyFormat, keyBlob);
        assertNotNull(ret);
        short err = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        assertEquals(KMError.OK, err);
    }

    @Test
    public void testImportTdesKey_unsupportedKeySize() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.DES)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .keySize((short) 112) // Unsupported by StrongBox (only 168)
                        .blockMode(new byte[] {KMType.CBC})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[16]); // 128 bits (16 bytes)

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.UNSUPPORTED_KEY_SIZE, err);
    }

    @Test
    public void testImportTdesKey_keySizeMismatch() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.DES)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .keySize((short) 168) // Mismatch (key is 128 bits / 16 bytes)
                        .blockMode(new byte[] {KMType.CBC})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob =
                byteBlob(new byte[16]); // 128 bits (TDES expects 192 bits / 24 bytes key material)

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.IMPORT_PARAMETER_MISMATCH, err);
    }

    // --- AES Import Coverage Tests ---

    @Test
    public void testImportAesKey_missingKeySize() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.AES)
                        .purpose(new byte[] {KMType.ENCRYPT, KMType.DECRYPT})
                        .blockMode(new byte[] {KMType.CTR})
                        .noAuthRequired()
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[16]); // 128 bits

        short ret = importKey(keyParams, keyFormat, keyBlob);
        assertNotNull(ret);
        short err = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        assertEquals(KMError.OK, err);
    }

    @Test
    public void testImportAesKey_unsupportedKeySize() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.AES)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .keySize((short) 192) // Unsupported by StrongBox (only 128, 256)
                        .blockMode(new byte[] {KMType.CTR})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[24]); // 192 bits

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.UNSUPPORTED_KEY_SIZE, err);
    }

    @Test
    public void testImportAesKey_keySizeMismatch() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.AES)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .keySize((short) 256) // Mismatch (key is 128)
                        .blockMode(new byte[] {KMType.CTR})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[16]); // 128 bits

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.IMPORT_PARAMETER_MISMATCH, err);
    }

    // --- RSA Import Coverage Tests ---

    @Test
    public void testImportRsaKey_missingKeySize() throws Exception {
        byte[] pkcs8Der = SAMPLE_RSA_2048_PKCS8_DER;

        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.RSA)
                        .purpose(new byte[] {KMType.SIGN, KMType.VERIFY})
                        .publicExponent(65537)
                        .padding(new byte[] {KMType.PADDING_NONE})
                        .digest(new byte[] {KMType.DIGEST_NONE})
                        .noAuthRequired()
                        .setDefaultValidity()
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(pkcs8Der);

        short ret = importKey(keyParams, keyFormat, keyBlob);
        assertNotNull(ret);
        short err = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        assertEquals(KMError.OK, err);
    }

    @Test
    public void testImportRsaKey_missingExponent() throws Exception {
        byte[] pkcs8Der = SAMPLE_RSA_2048_PKCS8_DER;

        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.RSA)
                        .purpose(new byte[] {KMType.SIGN, KMType.VERIFY})
                        .keySize((short) 2048)
                        .padding(new byte[] {KMType.PADDING_NONE})
                        .digest(new byte[] {KMType.DIGEST_NONE})
                        .noAuthRequired()
                        .setDefaultValidity()
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(pkcs8Der);

        short ret = importKey(keyParams, keyFormat, keyBlob);
        assertNotNull(ret);
        short err = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        assertEquals(KMError.OK, err);
    }

    @Test
    public void testImportRsaKey_keySizeMismatch() throws Exception {
        byte[] pkcs8Der = SAMPLE_RSA_2048_PKCS8_DER;

        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.RSA)
                        .purpose(new byte[] {KMType.SIGN})
                        .keySize((short) 3072) // Mismatch (key is 2048)
                        .publicExponent(65537)
                        .padding(new byte[] {KMType.PADDING_NONE})
                        .digest(new byte[] {KMType.DIGEST_NONE})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(pkcs8Der);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.IMPORT_PARAMETER_MISMATCH, err);
    }

    @Test
    public void testImportRsaKey_invalidExponentLength() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(
                new RSAKeyGenParameterSpec(2048, BigInteger.valueOf(3))); // Exponent 3 (1 byte)
        KeyPair kp = kpg.generateKeyPair();
        byte[] pkcs8Der = kp.getPrivate().getEncoded();

        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.RSA)
                        .purpose(new byte[] {KMType.SIGN})
                        .keySize((short) 2048)
                        .publicExponent(3)
                        .padding(new byte[] {KMType.PADDING_NONE})
                        .digest(new byte[] {KMType.DIGEST_NONE})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(pkcs8Der);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        // The Applet strictly expects a 3-byte exponent (F4) and returns INVALID_KEY_BLOB if the
        // length check fails.
        // TODO(b/543229630): Update the Applet error code from INVALID_KEY_BLOB to
        // IMPORT_PARAMETER_MISMATCH on exponent length validation failure.
        assertEquals(KMError.INVALID_KEY_BLOB, err);
    }

    @Test
    public void testImportRsaKey_exponentMismatch() throws Exception {
        byte[] pkcs8Der = SAMPLE_RSA_2048_PKCS8_DER; // Exponent 65537

        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.RSA)
                        .purpose(new byte[] {KMType.SIGN})
                        .keySize((short) 2048)
                        .publicExponent(65539) // Mismatch (key has 65537)
                        .padding(new byte[] {KMType.PADDING_NONE})
                        .digest(new byte[] {KMType.DIGEST_NONE})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(pkcs8Der);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.IMPORT_PARAMETER_MISMATCH, err);
    }

    @Test
    public void testImportHmacKey_missingKeySize_unsupportedInferredSize() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.HMAC)
                        .purpose(new byte[] {KMType.SIGN})
                        .digest(new byte[] {KMType.SHA2_256})
                        .minMacLength((short) 64)
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[7]); // 56 bits (too small, min 64)

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.UNSUPPORTED_KEY_SIZE, err);
    }

    @Test
    public void testImportTdesKey_missingKeySize_unsupportedInferredSize() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.DES)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .blockMode(new byte[] {KMType.CBC})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[16]); // 128 bits (TDES expects 192 bits / 24 bytes)

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.UNSUPPORTED_KEY_SIZE, err);
    }

    @Test
    public void testImportAesKey_missingKeySize_unsupportedInferredSize() {
        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.AES)
                        .purpose(new byte[] {KMType.ENCRYPT})
                        .blockMode(new byte[] {KMType.CTR})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.RAW);
        short keyBlob = byteBlob(new byte[24]); // 192 bits (Unsupported by StrongBox)

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        assertEquals(KMError.UNSUPPORTED_KEY_SIZE, err);
    }

    @Test
    public void testImportRsaKey_missingKeySize_unsupportedInferredSize() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024); // 1024 bit (not 2048)
        KeyPair kp = kpg.generateKeyPair();
        byte[] pkcs8Der = kp.getPrivate().getEncoded();

        short keyParams =
                new KMKeyParametersBuilder()
                        .algorithm(KMType.RSA)
                        .purpose(new byte[] {KMType.SIGN})
                        .publicExponent(65537)
                        .padding(new byte[] {KMType.PADDING_NONE})
                        .digest(new byte[] {KMType.DIGEST_NONE})
                        .build();
        short keyFormat = KMEnum.instance(KMType.KEY_FORMAT, KMType.PKCS8);
        short keyBlob = byteBlob(pkcs8Der);

        short err = importKeyError(keyParams, keyFormat, keyBlob);
        // TODO(b/505028806): Update expected error code from IMPORT_PARAMETER_MISMATCH to
        // UNSUPPORTED_KEY_SIZE when applet fix is deployed.
        assertEquals(KMError.IMPORT_PARAMETER_MISMATCH, err);
    }
}
