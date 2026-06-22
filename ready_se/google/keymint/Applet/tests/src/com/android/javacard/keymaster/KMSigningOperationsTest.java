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

import static org.junit.Assert.assertTrue;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;

import javax.crypto.Cipher;

@RunWith(JUnit4.class)
public class KMSigningOperationsTest extends KMBaseFunctionalTest {

    private static final short RSA_PSS_SALT_LEN = 32;

    @Test
    public void testSigningRsaSuccess() throws Exception {
        short keySize = 2048;
        short response = generateRsaKeyNoAttestKey(keySize, null, null, false);
        byte[] keyBlob = KMTestUtils.getByteBlobBytes(KMArray.cast(response).get((short) 1));

        short certArr = KMArray.cast(response).get((short) 3);
        short leafCertBlob = KMArray.cast(certArr).get((short) 0);
        byte[] leafCertBytes = KMTestUtils.getByteBlobBytes(leafCertBlob);

        ByteArrayInputStream bis = new ByteArrayInputStream(leafCertBytes);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate x509Cert = (X509Certificate) cf.generateCertificate(bis);
        PublicKey publicKey = x509Cert.getPublicKey();

        byte[][] combinations = {
            {KMType.PADDING_NONE, KMType.DIGEST_NONE},
            {KMType.RSA_PKCS1_1_5_SIGN, KMType.DIGEST_NONE},
            {KMType.RSA_PKCS1_1_5_SIGN, KMType.SHA2_256},
            {KMType.RSA_PSS, KMType.SHA2_256}
        };

        byte[] message =
                "This is a test message for signing operations.".getBytes(StandardCharsets.UTF_8);

        for (byte[] combo : combinations) {
            byte padding = combo[0];
            byte digest = combo[1];

            short opParams =
                    new KMKeyParametersBuilder()
                            .padding(new byte[] {padding})
                            .digest(new byte[] {digest})
                            .build();

            short keyBlobPtr = KMByteBlob.instance(keyBlob, (short) 0, (short) keyBlob.length);
            BeginResult beginResult = executeBeginSuccess(KMType.SIGN, keyBlobPtr, opParams);

            OperationResult finishResult =
                    executeFinishSuccess(
                            beginResult.operationHandle,
                            message,
                            (short) 0,
                            (short) message.length);
            assertLocalRsaVerification(padding, digest, publicKey, message, finishResult.output);
        }
    }

    private void assertLocalRsaVerification(
            byte padding, byte digest, PublicKey publicKey, byte[] input, byte[] signature)
            throws Exception {
        boolean verified = false;
        String algorithm = "";

        if (padding == KMType.PADDING_NONE) {
            algorithm = "RSA/ECB/NoPadding";

            // Use Cipher for Raw RSA.
            Cipher cipher = Cipher.getInstance("RSA/ECB/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, publicKey);

            byte[] decryptedSignature = cipher.doFinal(signature);

            // RSA result length must match modulus size (e.g. 256 bytes for RSA-2048)
            if (input.length <= decryptedSignature.length) {
                byte[] expected = new byte[decryptedSignature.length];
                // Right-align the input to match the RSA raw integer representation
                System.arraycopy(input, 0, expected, expected.length - input.length, input.length);

                verified = java.security.MessageDigest.isEqual(expected, decryptedSignature);
            }

        } else if (padding == KMType.RSA_PSS) {
            // StrongBox currently only supports the SHA-256 digest for RSA-PSS;
            // therefore, the salt length is fixed at 32 bytes to match the digest output.
            // If support for additional digests is added in the future, this value
            // should be updated to dynamically match the selected digest length.
            algorithm = "RSASSA-PSS";

            Signature signatureInst = Signature.getInstance("RSASSA-PSS");

            // PSS parameters must strictly match Strongbox configuration
            PSSParameterSpec pssSpec =
                    new PSSParameterSpec(
                            "SHA-256",
                            "MGF1",
                            MGF1ParameterSpec.SHA256,
                            RSA_PSS_SALT_LEN,
                            1 // Trailer field
                            );

            signatureInst.initVerify(publicKey);
            signatureInst.setParameter(pssSpec);
            signatureInst.update(input);
            verified = signatureInst.verify(signature);

        } else if (padding == KMType.RSA_PKCS1_1_5_SIGN) {
            algorithm = "SHA256withRSA";
            if (digest == KMType.DIGEST_NONE) {
                algorithm = "NONEwithRSA";
            }
            Signature signatureInst = Signature.getInstance(algorithm);
            signatureInst.initVerify(publicKey);
            signatureInst.update(input);
            verified = signatureInst.verify(signature);
        } else {
            throw new IllegalArgumentException("Unsupported padding mode: " + padding);
        }

        assertTrue("Signature verification failed for: " + algorithm, verified);
    }

    private void runSigningEcSuccess() throws Exception {
        KMKeyParametersBuilder builder =
                new KMKeyParametersBuilder()
                        .digest(new byte[] {KMType.DIGEST_NONE, KMType.SHA2_256})
                        .purpose(new byte[] {KMType.SIGN, KMType.VERIFY})
                        .noAuthRequired()
                        .algorithm(KMType.EC)
                        .ecCurve(KMType.P_256)
                        .setDefaultValidity();

        short response = generateKey(builder.build());
        byte[] keyBlob = KMTestUtils.getByteBlobBytes(KMArray.cast(response).get((short) 1));

        short certArr = KMArray.cast(response).get((short) 3);
        short leafCertBlob = KMArray.cast(certArr).get((short) 0);
        byte[] leafCertBytes = KMTestUtils.getByteBlobBytes(leafCertBlob);

        ByteArrayInputStream bis = new ByteArrayInputStream(leafCertBytes);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate x509Cert = (X509Certificate) cf.generateCertificate(bis);
        PublicKey publicKey = x509Cert.getPublicKey();

        byte[] digests = {KMType.DIGEST_NONE, KMType.SHA2_256};
        byte[] message = "Ec signing requirement test.".getBytes(StandardCharsets.UTF_8);

        for (byte digest : digests) {
            short opParams = new KMKeyParametersBuilder().digest(new byte[] {digest}).build();

            short keyBlobPtr = KMByteBlob.instance(keyBlob, (short) 0, (short) keyBlob.length);
            BeginResult beginResult = executeBeginSuccess(KMType.SIGN, keyBlobPtr, opParams);

            byte[] payload = message;
            if (digest == KMType.DIGEST_NONE) {
                // P-256 requires exactly 32 bytes for DIGEST_NONE
                payload = "0".repeat(32).getBytes(StandardCharsets.UTF_8);
            }

            OperationResult finishResult =
                    executeFinishSuccess(
                            beginResult.operationHandle,
                            payload,
                            (short) 0,
                            (short) payload.length);

            assertLocalEcVerification(digest, publicKey, payload, finishResult.output);
        }
    }

    @Test
    public void testSigningEcSuccess() throws Exception {
        runSigningEcSuccess();
    }

    @Test
    public void testSigningEcSuccessLoop() throws Exception {
        // The test is executed in a loop to ensure that signing and verification work
        // reliably even when the generated EC P-256 private key has leading zeros (which
        // is mathematically expected to occur with ~1/256 probability, resulting in a
        // 31-byte representation). This ensures we catch regressions where JCardSimulator
        // fails to pad the key to 32 bytes.
        // We use 500 iterations to achieve a ~85.8% probability of triggering at least
        // one 31-byte key during the test run.
        for (int i = 0; i < 500; i++) {
            runSigningEcSuccess();
        }
    }

    private void assertLocalEcVerification(
            byte digest, PublicKey publicKey, byte[] input, byte[] signature) throws Exception {
        String jceAlgorithm = "SHA256withECDSA";
        if (digest == KMType.DIGEST_NONE) {
            jceAlgorithm = "NONEwithECDSA";
        }

        Signature signatureInst = Signature.getInstance(jceAlgorithm);
        signatureInst.initVerify(publicKey);
        signatureInst.update(input);
        boolean verified = signatureInst.verify(signature);

        assertTrue("Signature verification failed for EC: " + jceAlgorithm, verified);
    }

    @Test
    public void testSigningHmacSuccess() throws Exception {
        for (int keySize = 64; keySize <= 512; keySize += 8) {
            KMKeyParametersBuilder builder =
                    new KMKeyParametersBuilder()
                            .keySize((short) keySize)
                            .purpose(new byte[] {KMType.SIGN, KMType.VERIFY})
                            .noAuthRequired()
                            .algorithm(KMType.HMAC)
                            .digest(new byte[] {KMType.SHA2_256})
                            .minMacLength((short) 128)
                            .setDefaultValidity();

            short response = generateKey(builder.build());
            byte[] keyBlob = KMTestUtils.getByteBlobBytes(KMArray.cast(response).get((short) 1));

            short opParams =
                    new KMKeyParametersBuilder()
                            .digest(new byte[] {KMType.SHA2_256})
                            .macLength((short) 128)
                            .build();

            byte[] message = "HMAC Verification content".getBytes(StandardCharsets.UTF_8);

            short keyBlobPtr = KMByteBlob.instance(keyBlob, (short) 0, (short) keyBlob.length);
            BeginResult beginResult = executeBeginSuccess(KMType.SIGN, keyBlobPtr, opParams);

            OperationResult finishResult =
                    executeFinishSuccess(
                            beginResult.operationHandle,
                            message,
                            (short) 0,
                            (short) message.length);

            keyBlobPtr = KMByteBlob.instance(keyBlob, (short) 0, (short) keyBlob.length);
            opParams =
                    new KMKeyParametersBuilder()
                            .digest(new byte[] {KMType.SHA2_256})
                            .build();
            BeginResult verifyBegin = executeBeginSuccess(KMType.VERIFY, keyBlobPtr, opParams);
            executeFinishSuccess(
                    verifyBegin.operationHandle,
                    message,
                    (short) 0,
                    (short) message.length,
                    finishResult.output);
        }
    }
}
