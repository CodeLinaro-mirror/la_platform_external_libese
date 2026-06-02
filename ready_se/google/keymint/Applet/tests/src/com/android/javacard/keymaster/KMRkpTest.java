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
import static org.junit.Assert.assertTrue;

import com.android.javacard.seprovider.KMException;
import com.android.javacard.seprovider.KMJCardSimulator;
import com.android.javacard.seprovider.KMSEProvider;

import javacard.framework.Util;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

/** RKP Functional integration tests in JCardSim environment. */
@RunWith(JUnit4.class)
public class KMRkpTest extends KMBaseFunctionalTest {

    // RKP Command Instructions
    public static final byte INS_BEGIN_SEND_DATA_CMD = KEYMINT_CMD_APDU_START + 29; // 0x3D
    public static final byte INS_UPDATE_KEY_CMD = KEYMINT_CMD_APDU_START + 30; // 0x3E
    public static final byte INS_FINISH_SEND_DATA_CMD = KEYMINT_CMD_APDU_START + 33; // 0x41
    public static final byte INS_GET_RKP_HARDWARE_INFO = KEYMINT_CMD_APDU_START + 27; // 0x3B
    public static final byte INS_GENERATE_RKP_KEY_CMD = KEYMINT_CMD_APDU_START + 28; // 0x3C
    public static final byte INS_GET_UDS_CERTS_CMD = KEYMINT_CMD_APDU_START + 35; // 0x43
    public static final byte INS_GET_DICE_CERT_CHAIN_CMD = KEYMINT_CMD_APDU_START + 36; // 0x44

    private static final byte[] CSR_CHALLENGE = new byte[32];
    private static final String RPC_AUTHOR_NAME = "Google";
    private static final String RPC_UNIQUE_ID_V3 = "Google Strongbox KeyMint 3";

    private final KMSEProvider cryptoProvider;

    public KMRkpTest() {
        super();
        cryptoProvider = new KMJCardSimulator();
    }

    @Test
    public void testGetRkpHwInfo() {
        short arrPtr = KMArray.instance((short) 0);
        CommandAPDU apdu =
                KMTestUtils.encodeApdu(mEncoder, (byte) INS_GET_RKP_HARDWARE_INFO, mP1, arrPtr);
        ResponseAPDU response = mSimulator.transmitCommand(apdu);
        byte[] resp = response.getBytes();
        assertEquals(0x9000, response.getSW());

        KMRpcHardwareInfo info = parseRpcHardwareInfo(resp);

        assertEquals(KMError.OK, info.errorCode);
        assertEquals(RPC_AUTHOR_NAME, info.rpcAuthorName);
        assertEquals(RPC_UNIQUE_ID_V3, info.uniqueId);
        assertEquals(KMType.RKP_CURVE_NONE, info.supportedEekCurve);
        assertEquals(3, info.versionNumber);
        assertTrue(
                "supportedNumKeysInCsr is less than MIN_SUPPORTED_NUM_KEYS_IN_CSR(20)",
                info.supportedNumKeysInCsr >= 20);
    }

    @Test
    public void testRkpGeneratedEcdsaKeyPair() {
        short ret = generateRkpEcdsaKeyPair(false);
        // Prepare exp() for coseMac.
        short coseMacArrPtr = KMArray.instance((short) 4);
        short coseHeadersExp = KMCoseHeaders.exp();
        KMArray.cast(coseMacArrPtr).add((short) 0, KMByteBlob.exp());
        KMArray.cast(coseMacArrPtr).add((short) 1, coseHeadersExp);
        KMArray.cast(coseMacArrPtr).add((short) 2, KMByteBlob.exp());
        KMArray.cast(coseMacArrPtr).add((short) 3, KMByteBlob.exp());
        short byteBlobMac = KMArray.cast(ret).get((short) 1);
        short arrPtr =
                mDecoder.decode(
                        coseMacArrPtr,
                        KMByteBlob.cast(byteBlobMac).getBuffer(),
                        KMByteBlob.cast(byteBlobMac).getStartOff(),
                        KMByteBlob.cast(byteBlobMac).length());
        // Decode CoseMac0
        short protectedHeader = KMArray.cast(arrPtr).get((short) 0);
        short unprotectedHeader = KMArray.cast(arrPtr).get((short) 1);
        // Verify algorithm inside protected header.
        ret =
                mDecoder.decode(
                        KMCoseHeaders.exp(),
                        KMByteBlob.cast(protectedHeader).getBuffer(),
                        KMByteBlob.cast(protectedHeader).getStartOff(),
                        KMByteBlob.cast(protectedHeader).length());
        short[] scratchBuffer = new short[10];
        assertTrue(
                KMCoseHeaders.cast(ret)
                        .isDataValid(
                                scratchBuffer, KMCose.COSE_ALG_HMAC_256, KMType.INVALID_VALUE));
        // Verify that unprotected header length is 0.
        assertEquals(0, KMCoseHeaders.cast(unprotectedHeader).length());
    }

    @Test
    public void testGenerateCsrProdMode() throws Exception {
        short[] numOfKeys = {0, 5, 10};
        for (int i = 0; i < numOfKeys.length; i++) {
            testGenerateCsr(numOfKeys[i]);
            KMRepository.instance().clean();
        }
    }

    private short generateRkpEcdsaKeyPair(boolean testMode) {
        short arrPtr = KMArray.instance((short) 1);
        KMArray.cast(arrPtr)
                .add(
                        (short) 0,
                        KMSimpleValue.instance(
                                testMode ? KMSimpleValue.TRUE : KMSimpleValue.FALSE));
        CommandAPDU apdu =
                KMTestUtils.encodeApdu(mEncoder, (byte) INS_GENERATE_RKP_KEY_CMD, mP1, arrPtr);
        ResponseAPDU response = mSimulator.transmitCommand(apdu);
        byte[] resp = response.getBytes();
        assertEquals(0x9000, response.getSW());

        arrPtr = KMArray.instance((short) 3);
        KMArray.cast(arrPtr).add((short) 0, KMInteger.exp());
        KMArray.cast(arrPtr).add((short) 1, KMByteBlob.exp()); // bstr of cose mac0
        KMArray.cast(arrPtr).add((short) 2, KMByteBlob.exp()); // keyblob
        short ret = mDecoder.decode(arrPtr, resp, (short) 0, (short) resp.length);
        assertEquals(KMError.OK, KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort());
        return ret;
    }

    public static class KMRpcHardwareInfo {
        public int errorCode;
        public int versionNumber;
        public String rpcAuthorName;
        public int supportedEekCurve;
        public String uniqueId;
        public int supportedNumKeysInCsr;
    }

    public static class RKPBeginResponse {
        public final byte[] deviceInfo;
        public final int version;
        public final String certType;
        public final short errorCode;

        public RKPBeginResponse(byte[] deviceInfo, int version, String certType, short errorCode) {
            this.deviceInfo = deviceInfo;
            this.version = version;
            this.certType = certType;
            this.errorCode = errorCode;
        }

        @Override
        public String toString() {
            return "RKPBeginResponse{"
                    + "errorCode="
                    + errorCode
                    + ", hasDeviceInfo="
                    + (deviceInfo != null)
                    + ", version="
                    + version
                    + ", hasCertType="
                    + (certType != null)
                    + '}';
        }
    }

    public static class RKPUpdateResponse {
        public final short errorCode;
        public final byte[] coseKey;

        public RKPUpdateResponse(short errorCode, byte[] coseKey) {
            this.errorCode = errorCode;
            this.coseKey = coseKey;
        }

        @Override
        public String toString() {
            return "RKPUpdateResponse{"
                    + "errorCode="
                    + errorCode
                    + ", hasCoseKey="
                    + (coseKey != null)
                    + '}';
        }
    }

    public static class RKPFinishResponse {
        public final short errorCode;
        public final byte[] protectedHeaders;
        public final byte[] signature;
        public final int version;
        public final int moreData;

        public RKPFinishResponse(
                short errorCode,
                byte[] protectedHeaders,
                byte[] signature,
                int version,
                int moreData) {
            this.errorCode = errorCode;
            this.protectedHeaders = protectedHeaders;
            this.signature = signature;
            this.version = version;
            this.moreData = moreData;
        }

        @Override
        public String toString() {
            return "RKPFinishResponse{"
                    + "errorCode="
                    + errorCode
                    + ", hasProtectedHeaders="
                    + (protectedHeaders != null)
                    + ", hasSignature="
                    + (signature != null)
                    + ", version="
                    + version
                    + ", moreData="
                    + moreData
                    + '}';
        }
    }

    /**
     * Sends the {@code INS_BEGIN_SEND_DATA_CMD} APDU command to initialize the CSR generation phase
     * in the applet, providing the number of keys and their total encoded length.
     *
     * @param numKeys The number of keys that will be sent in subsequent update calls.
     * @param encodedCoseKeysLen The total length of the CBOR-encoded COSE keys array.
     * @return An {@link RKPBeginResponse} instance containing the device info, schema version,
     *     certificate type, and error code returned by the applet.
     */
    private RKPBeginResponse beginSendData(short numKeys, short encodedCoseKeysLen) {

        short challenge =
                KMByteBlob.instance(CSR_CHALLENGE, (short) 0, (short) CSR_CHALLENGE.length);

        short arr = KMArray.instance((short) 3);
        KMArray.cast(arr).add((short) 0, KMInteger.uint_8((byte) numKeys));
        KMArray.cast(arr).add((short) 1, KMInteger.uint_16(encodedCoseKeysLen));
        KMArray.cast(arr).add((short) 2, challenge);

        CommandAPDU apdu =
                KMTestUtils.encodeApdu(mEncoder, (byte) INS_BEGIN_SEND_DATA_CMD, mP1, arr);
        ResponseAPDU response = mSimulator.transmitCommand(apdu);
        byte[] resp = response.getBytes();
        assertEquals(0x9000, response.getSW());

        arr = KMArray.instance((short) 4);
        KMArray.cast(arr).add((short) 0, KMInteger.exp()); // OK
        KMArray.cast(arr).add((short) 1, KMByteBlob.exp()); // deviceInfo
        KMArray.cast(arr).add((short) 2, KMInteger.exp()); // version
        KMArray.cast(arr).add((short) 3, KMTextString.exp()); // certType
        short ret = mDecoder.decode(arr, resp, (short) 0, (short) resp.length);
        assertEquals(KMError.OK, KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort());

        short deviceInfo = KMArray.cast(ret).get((short) 1);
        short deviceInfoLen = KMByteBlob.cast(deviceInfo).length();
        byte[] deviceInfoBytes = new byte[deviceInfoLen];
        Util.arrayCopyNonAtomic(
                KMByteBlob.cast(deviceInfo).getBuffer(),
                KMByteBlob.cast(deviceInfo).getStartOff(),
                deviceInfoBytes,
                (short) 0,
                deviceInfoLen);

        short version = KMArray.cast(ret).get((short) 2);
        int versionVal = KMInteger.cast(version).getShort() & 0xFFFF;

        short certType = KMArray.cast(ret).get((short) 3);
        short certTypeLen = KMTextString.cast(certType).length();
        byte[] certTypeBytes = new byte[certTypeLen];
        Util.arrayCopyNonAtomic(
                KMTextString.cast(certType).getBuffer(),
                KMTextString.cast(certType).getStartOff(),
                certTypeBytes,
                (short) 0,
                certTypeLen);
        String certTypeStr = new String(certTypeBytes, java.nio.charset.StandardCharsets.UTF_8);

        short errorCode = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();

        return new RKPBeginResponse(deviceInfoBytes, versionVal, certTypeStr, errorCode);
    }

    /**
     * Sends a single MACed public key to the applet for inclusion in the CSR using the {@code
     * INS_UPDATE_KEY_CMD} APDU command.
     *
     * @param macedKey The MACed public key bytes to be updated.
     * @return An {@link RKPUpdateResponse} instance containing the error code and the corresponding
     *     COSE Key bytes returned by the applet.
     */
    private RKPUpdateResponse sendUpdateKey(byte[] macedKey) {
        short coseMacPtr = decodeCoseMac(macedKey, (short) 0, (short) macedKey.length);
        short coseMacContainer = KMArray.instance((short) 1);
        KMArray.cast(coseMacContainer).add((short) 0, coseMacPtr);
        CommandAPDU apdu =
                KMTestUtils.encodeApdu(mEncoder, (byte) INS_UPDATE_KEY_CMD, mP1, coseMacContainer);
        ResponseAPDU response = mSimulator.transmitCommand(apdu);
        byte[] resp = response.getBytes();
        assertEquals(0x9000, response.getSW());

        short arr = KMArray.instance((short) 2);
        KMArray.cast(arr).add((short) 0, KMInteger.exp()); // OK
        KMArray.cast(arr).add((short) 1, KMByteBlob.exp()); // cosekey
        short ret = mDecoder.decode(arr, resp, (short) 0, (short) resp.length);
        assertEquals(KMError.OK, KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort());

        short errorCode = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        short cKey = KMArray.cast(ret).get((short) 1);
        short cKeyLen = KMByteBlob.cast(cKey).length();
        byte[] coseKeyBytes = new byte[cKeyLen];
        Util.arrayCopyNonAtomic(
                KMByteBlob.cast(cKey).getBuffer(),
                KMByteBlob.cast(cKey).getStartOff(),
                coseKeyBytes,
                (short) 0,
                cKeyLen);

        return new RKPUpdateResponse(errorCode, coseKeyBytes);
    }

    /**
     * Sends the {@code INS_FINISH_SEND_DATA_CMD} APDU command to transition the applet out of the
     * data sending phase and retrieve the signature and protected headers.
     *
     * @return An {@link RKPFinishResponse} instance containing the error code, protected headers,
     *     signature, version, and more data flag returned by the applet.
     */
    private RKPFinishResponse finishSendData() {
        CommandAPDU apdu =
                new CommandAPDU(
                        0x80, INS_FINISH_SEND_DATA_CMD, mP1, (byte) 0x00, (byte[]) null, 65536);
        ResponseAPDU response = mSimulator.transmitCommand(apdu);
        byte[] resp = response.getBytes();
        assertEquals(0x9000, response.getSW());

        short arr = KMArray.instance((short) 5);
        KMArray.cast(arr).add((short) 0, KMInteger.exp()); // OK
        KMArray.cast(arr).add((short) 1, KMByteBlob.exp()); // protectedHeaders
        KMArray.cast(arr).add((short) 2, KMByteBlob.exp()); // signature
        KMArray.cast(arr).add((short) 3, KMInteger.exp()); // version
        KMArray.cast(arr).add((short) 4, KMInteger.exp()); // more data
        short ret = mDecoder.decode(arr, resp, (short) 0, (short) resp.length);
        assertEquals(KMError.OK, KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort());

        short errorCode = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();

        short protectedHeaders = KMArray.cast(ret).get((short) 1);
        short protectedHeadersLen = KMByteBlob.cast(protectedHeaders).length();
        byte[] protectedHeadersBytes = new byte[protectedHeadersLen];
        Util.arrayCopyNonAtomic(
                KMByteBlob.cast(protectedHeaders).getBuffer(),
                KMByteBlob.cast(protectedHeaders).getStartOff(),
                protectedHeadersBytes,
                (short) 0,
                protectedHeadersLen);

        // Verify algorithm inside protected header.
        short coseHeadersPtr =
                mDecoder.decode(
                        KMCoseHeaders.exp(),
                        protectedHeadersBytes,
                        (short) 0,
                        (short) protectedHeadersBytes.length);
        short[] scratchBuffer = new short[10];
        assertTrue(
                KMCoseHeaders.cast(coseHeadersPtr)
                        .isDataValid(scratchBuffer, KMCose.COSE_ALG_ES256, KMType.INVALID_VALUE));

        short signatureData = KMArray.cast(ret).get((short) 2);
        short signatureLen = KMByteBlob.cast(signatureData).length();
        byte[] signatureBytes = new byte[signatureLen];
        Util.arrayCopyNonAtomic(
                KMByteBlob.cast(signatureData).getBuffer(),
                KMByteBlob.cast(signatureData).getStartOff(),
                signatureBytes,
                (short) 0,
                signatureLen);

        short version = KMArray.cast(ret).get((short) 3);
        int versionVal = KMInteger.cast(version).getShort() & 0xFFFF;

        short moreData = KMArray.cast(ret).get((short) 4);
        int moreDataVal = KMInteger.cast(moreData).getShort() & 0xFFFF;

        return new RKPFinishResponse(
                errorCode, protectedHeadersBytes, signatureBytes, versionVal, moreDataVal);
    }

    /**
     * Constructs the {@code Sig_structure} payload required for verifying the COSE Sign1 signature
     * over the {@code SignedData}.
     *
     * <p>This method CBOR-encodes the {@code SignedDataPayload} which includes the challenge,
     * schema version, certificate type, device information, and the array of COSE keys. It then
     * wraps it in a COSE {@code Sig_structure} with the provided protected headers.
     *
     * @param protectedHeadersBytes The serialized protected headers from the finish response.
     * @param schemaVersion The schema version of the payload.
     * @param certTypeBytes The certificate type as UTF-8 bytes.
     * @param deviceInfoBytes The serialized device information map.
     * @param coseKeyArrayBytes The CBOR-encoded array containing the generated COSE keys.
     * @param coseKeyBytesLen The length of the COSE keys array.
     * @return A byte array containing the fully constructed and serialized {@code Sig_structure}.
     */
    private byte[] constructSignedDataSigStruct(
            byte[] protectedHeadersBytes,
            short schemaVersion,
            byte[] certTypeBytes,
            byte[] deviceInfoBytes,
            byte[] coseKeyArrayBytes,
            short coseKeyBytesLen) {
        byte[] tmp = new byte[10];

        // 1. Serialize SignedData
        byte[] signedDataBuffer = new byte[2048];
        short signedDataLen = 0;

        // Array header (4 elements)
        signedDataLen +=
                mEncoder.encodeArrayHeader((short) 4, signedDataBuffer, signedDataLen, (short) 3);

        // schemaVersion (uint)
        short schemaVersionVersion = KMInteger.uint_16(schemaVersion);
        signedDataLen +=
                mEncoder.encode(
                        schemaVersionVersion,
                        signedDataBuffer,
                        signedDataLen,
                        (short) (signedDataBuffer.length - signedDataLen));

        // certType (tstr)
        short certTypeTstr =
                KMTextString.instance(certTypeBytes, (short) 0, (short) certTypeBytes.length);
        signedDataLen +=
                mEncoder.encode(
                        certTypeTstr,
                        signedDataBuffer,
                        signedDataLen,
                        (short) (signedDataBuffer.length - signedDataLen));

        // deviceInfo (already encoded bstr)
        Util.arrayCopyNonAtomic(
                deviceInfoBytes,
                (short) 0,
                signedDataBuffer,
                signedDataLen,
                (short) deviceInfoBytes.length);
        signedDataLen += (short) deviceInfoBytes.length;

        // keysToSign (already encoded Array)
        Util.arrayCopyNonAtomic(
                coseKeyArrayBytes, (short) 0, signedDataBuffer, signedDataLen, coseKeyBytesLen);
        signedDataLen += coseKeyBytesLen;

        // 2. Serialize SignedDataPayload
        byte[] payloadBuffer = new byte[2048];
        short payloadBufferLen = 0;

        // Array header (2 elements)
        payloadBufferLen +=
                mEncoder.encodeArrayHeader((short) 2, payloadBuffer, payloadBufferLen, (short) 3);

        // challenge (bstr)
        short challengeBlob =
                KMByteBlob.instance(CSR_CHALLENGE, (short) 0, (short) CSR_CHALLENGE.length);
        payloadBufferLen +=
                mEncoder.encode(
                        challengeBlob,
                        payloadBuffer,
                        payloadBufferLen,
                        (short) (payloadBuffer.length - payloadBufferLen));

        // signedData (bstr containing signedDataBuffer)
        payloadBufferLen +=
                mEncoder.encodeByteBlobHeader(
                        signedDataLen, payloadBuffer, payloadBufferLen, (short) 3);
        Util.arrayCopyNonAtomic(
                signedDataBuffer, (short) 0, payloadBuffer, payloadBufferLen, signedDataLen);
        payloadBufferLen += signedDataLen;

        // 3. Construct Sig_structure
        short protectedHeaders =
                KMByteBlob.instance(
                        protectedHeadersBytes, (short) 0, (short) protectedHeadersBytes.length);
        short aad = KMByteBlob.instance(tmp, (short) 0, (short) 0);
        short payloadBlob = KMByteBlob.instance(payloadBuffer, (short) 0, payloadBufferLen);

        short signStructure = KMCose.constructCoseSignStructure(protectedHeaders, aad, payloadBlob);

        byte[] sigStructureResult = new byte[2048];
        short sigStructureResultLen =
                mEncoder.encode(
                        signStructure,
                        sigStructureResult,
                        (short) 0,
                        (short) sigStructureResult.length);

        byte[] exactSigStructure = new byte[sigStructureResultLen];
        Util.arrayCopyNonAtomic(
                sigStructureResult, (short) 0, exactSigStructure, (short) 0, sigStructureResultLen);
        return exactSigStructure;
    }

    /**
     * Fetches the complete UDS Certificate Chain from the applet by repeatedly sending {@code
     * INS_GET_UDS_CERTS_CMD} APDU commands until no more data is available.
     *
     * @return A byte array containing the concatenated raw CBOR bytes of the UDS certificate chain.
     */
    private byte[] getUdsCertChain() {
        byte moreData;
        ByteArrayOutputStream udsCerts = new ByteArrayOutputStream();
        CommandAPDU apdu;
        ResponseAPDU response;
        short arr;
        byte[] resp;
        short ret;
        do {
            apdu =
                    new CommandAPDU(
                            0x80, INS_GET_UDS_CERTS_CMD, mP1, (byte) 0x00, (byte[]) null, 65536);
            response = mSimulator.transmitCommand(apdu);
            assertEquals(0x9000, response.getSW());

            arr = KMArray.instance((short) 3);
            KMArray.cast(arr).add((short) 0, KMInteger.exp()); // OK
            KMArray.cast(arr).add((short) 1, KMByteBlob.exp()); // data
            KMArray.cast(arr).add((short) 2, KMInteger.exp()); // more data

            resp = response.getBytes();
            ret = mDecoder.decode(arr, resp, (short) 0, (short) resp.length);
            assertEquals(KMError.OK, KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort());
            short partialData = KMArray.cast(ret).get((short) 1);
            udsCerts.write(
                    KMByteBlob.cast(partialData).getBuffer(),
                    KMByteBlob.cast(partialData).getStartOff(),
                    KMByteBlob.cast(partialData).length());

            moreData = KMInteger.cast(KMArray.cast(ret).get((short) 2)).getByte();
        } while (moreData != 0);

        return udsCerts.toByteArray();
    }

    /**
     * Fetches the complete DICE Certificate Chain (DCC) from the applet by repeatedly sending
     * {@code INS_GET_DICE_CERT_CHAIN_CMD} APDU commands until no more data is available.
     *
     * @return A byte array containing the concatenated raw CBOR bytes of the DICE certificate
     *     chain.
     */
    private byte[] getDiceCertChain() {
        byte moreData;
        ByteArrayOutputStream diceCerts = new ByteArrayOutputStream();
        CommandAPDU apdu;
        ResponseAPDU response;
        short arr;
        byte[] resp;
        short ret;
        do {
            apdu =
                    new CommandAPDU(
                            0x80,
                            INS_GET_DICE_CERT_CHAIN_CMD,
                            mP1,
                            (byte) 0x00,
                            (byte[]) null,
                            65536);
            response = mSimulator.transmitCommand(apdu);
            assertEquals(0x9000, response.getSW());

            arr = KMArray.instance((short) 3);
            KMArray.cast(arr).add((short) 0, KMInteger.exp()); // OK
            KMArray.cast(arr).add((short) 1, KMByteBlob.exp()); // data
            KMArray.cast(arr).add((short) 2, KMInteger.exp()); // more data
            resp = response.getBytes();
            ret = mDecoder.decode(arr, resp, (short) 0, (short) resp.length);
            assertEquals(KMError.OK, KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort());
            short partialData = KMArray.cast(ret).get((short) 1);
            diceCerts.write(
                    KMByteBlob.cast(partialData).getBuffer(),
                    KMByteBlob.cast(partialData).getStartOff(),
                    KMByteBlob.cast(partialData).length());

            moreData = KMInteger.cast(KMArray.cast(ret).get((short) 2)).getByte();
        } while (moreData != 0);

        return diceCerts.toByteArray();
    }

    /**
     * Helper method to test the complete Remote Key Provisioning (RKP) flow for generating a
     * Certificate Signing Request (CSR) in production mode.
     *
     * <p>The test performs the following steps:
     *
     * <ol>
     *   <li>Generates the specified number of RKP ECDSA key pairs and extracts their MACed public
     *       keys.
     *   <li>Initializes the data sending phase in the applet with {@link #beginSendData}.
     *   <li>Sends each MACed key to the applet using {@link #sendUpdateKey} and collects the
     *       returned COSE Keys.
     *   <li>Finalizes the data sending phase with {@link #finishSendData} to retrieve the signature
     *       and protected headers.
     *   <li>Retrieves and validates the UDS (Unique Device Secret) certificate chain using {@link
     *       #getUdsCertChain}.
     *   <li>Retrieves and parses the DICE Certificate Chain (DCC) using {@link #getDiceCertChain}.
     *   <li>Extracts the signing authority public key from the DCC using {@link #getDccPublicKey}.
     *   <li>Constructs the expected {@code Sig_structure} using {@link
     *       #constructSignedDataSigStruct}.
     *   <li>Verifies the signature over the constructed {@code Sig_structure} using the extracted
     *       public key.
     * </ol>
     *
     * @param numKeys The number of keys to generate and include in the CSR.
     * @throws Exception If any step of the RKP flow or validation fails.
     */
    private void testGenerateCsr(short numKeys) throws Exception {
        byte[][] macedKeys = new byte[numKeys][];
        short ret;
        short totalEncodedCoseKeysLen = 0;
        for (short i = 0; i < numKeys; i++) {
            ret = generateRkpEcdsaKeyPair(false);
            short byteBlobCoseMac0 = KMArray.cast(ret).get((short) 1);
            macedKeys[i] = new byte[KMByteBlob.cast(byteBlobCoseMac0).length()];
            Util.arrayCopy(
                    KMByteBlob.cast(byteBlobCoseMac0).getBuffer(),
                    KMByteBlob.cast(byteBlobCoseMac0).getStartOff(),
                    macedKeys[i],
                    (short) 0,
                    KMByteBlob.cast(byteBlobCoseMac0).length());
        }
        for (short i = 0; i < numKeys; i++) {
            short coseMacPtr = decodeCoseMac(macedKeys[i], (short) 0, (short) macedKeys[i].length);
            short payload = KMArray.cast(coseMacPtr).get((short) 2);
            totalEncodedCoseKeysLen += KMByteBlob.cast(payload).length();
        }

        RKPBeginResponse beginResponse = beginSendData(numKeys, totalEncodedCoseKeysLen);
        assertEquals(KMError.OK, beginResponse.errorCode);

        byte[] coseKeyArrayBytes = new byte[2048];
        short coseKeyBytesLen = 0;
        coseKeyBytesLen +=
                mEncoder.encodeArrayHeader(numKeys, coseKeyArrayBytes, coseKeyBytesLen, (short) 3);
        for (short i = 0; i < numKeys; i++) {
            RKPUpdateResponse updateResponse = sendUpdateKey(macedKeys[i]);
            assertEquals(KMError.OK, updateResponse.errorCode);

            byte[] coseKeyBytes = updateResponse.coseKey;
            Util.arrayCopyNonAtomic(
                    coseKeyBytes,
                    (short) 0,
                    coseKeyArrayBytes,
                    coseKeyBytesLen,
                    (short) coseKeyBytes.length);
            coseKeyBytesLen += (short) coseKeyBytes.length;
        }

        RKPFinishResponse finishResponse = finishSendData();
        assertEquals(KMError.OK, finishResponse.errorCode);

        byte[] udsCertChainBytes = getUdsCertChain();
        short x509Arr = KMArray.exp(KMByteBlob.exp());
        short udsCertChain = KMMap.instance((short) 1);
        KMMap.cast(udsCertChain).add((short) 0, KMTextString.exp(), x509Arr);
        ret =
                mDecoder.decode(
                        udsCertChain,
                        udsCertChainBytes,
                        (short) 0,
                        (short) udsCertChainBytes.length);
        assertTrue("UDS certificate chain must be present", KMMap.cast(ret).length() > 0);
        ret = KMMap.cast(ret).getKeyValue((short) 0);
        assertTrue(validateCertChain(ret));

        byte[] diceCertChainBytes = getDiceCertChain();
        short dccLen = getCborArrayLength(diceCertChainBytes, (short) 0);
        assertTrue("DICE certificate chain length must be at least 2", dccLen >= 2);

        short coseKeyExp = KMCoseKey.exp();
        short signedMacArr = KMArray.instance((short) 4);
        short headersExp = KMCoseHeaders.exp();
        KMArray.cast(signedMacArr).add((short) 0, KMByteBlob.exp());
        KMArray.cast(signedMacArr).add((short) 1, headersExp);
        KMArray.cast(signedMacArr).add((short) 2, KMByteBlob.exp());
        KMArray.cast(signedMacArr).add((short) 3, KMByteBlob.exp());

        short dccArr = KMArray.instance(dccLen);
        KMArray.cast(dccArr).add((short) 0, coseKeyExp);
        for (short i = 1; i < dccLen; i++) {
            KMArray.cast(dccArr).add(i, signedMacArr);
        }

        short dccPtr =
                mDecoder.decode(
                        dccArr, diceCertChainBytes, (short) 0, (short) diceCertChainBytes.length);

        byte[] pubKey = new byte[100];
        short pubLen = getDccPublicKey(dccPtr, pubKey, (short) 0);

        byte[] encodedSignBuf = new byte[512];
        short encodedSignLen =
                encodeES256CoseSignSignature(
                        finishResponse.signature,
                        (short) 0,
                        (short) finishResponse.signature.length,
                        encodedSignBuf,
                        (short) 0);

        byte[] deviceInfoBytes = beginResponse.deviceInfo;
        short schemaVersion = (short) beginResponse.version;
        byte[] certTypeBytes =
                beginResponse.certType.getBytes(java.nio.charset.StandardCharsets.UTF_8);

        byte[] sigStructure =
                constructSignedDataSigStruct(
                        finishResponse.protectedHeaders,
                        schemaVersion,
                        certTypeBytes,
                        deviceInfoBytes,
                        coseKeyArrayBytes,
                        coseKeyBytesLen);
        short sigStructureLen = (short) sigStructure.length;

        assertTrue(
                cryptoProvider.ecVerify256(
                        pubKey,
                        (short) 0,
                        pubLen,
                        sigStructure,
                        (short) 0,
                        sigStructureLen,
                        encodedSignBuf,
                        (short) 0,
                        encodedSignLen));
    }

    private short decodeCoseMac(byte[] coseMac, short coseMacOff, short coseMacLen) {
        short arrPtr = KMArray.instance((short) 4);
        short coseHeadersExp = KMCoseHeaders.exp();
        KMArray.cast(arrPtr).add((short) 0, KMByteBlob.exp());
        KMArray.cast(arrPtr).add((short) 1, coseHeadersExp);
        KMArray.cast(arrPtr).add((short) 2, KMByteBlob.exp());
        KMArray.cast(arrPtr).add((short) 3, KMByteBlob.exp());
        return mDecoder.decode(arrPtr, coseMac, coseMacOff, coseMacLen);
    }

    private short getCborArrayLength(byte[] buffer, short offset) {
        byte val = buffer[offset];
        if ((short) (val & 0xE0) != 0x80) {
            KMException.throwIt(KMError.INVALID_DATA);
        }
        short lenType = (short) (val & 0x1F);
        short payloadLength = 0;
        if (lenType < 24) {
            payloadLength = lenType;
        } else if (lenType == 24) {
            payloadLength = (short) (buffer[(short) (offset + 1)] & 0xFF);
        } else if (lenType == 25) {
            payloadLength =
                    Util.makeShort(buffer[(short) (offset + 1)], buffer[(short) (offset + 2)]);
        } else {
            KMException.throwIt(KMError.INVALID_DATA);
        }
        return payloadLength;
    }

    private short getCoseKeyFromCoseMac(short coseMacPtr) {
        short payload = KMArray.cast(coseMacPtr).get((short) 2);
        return mDecoder.decode(
                KMCoseKey.exp(),
                KMByteBlob.cast(payload).getBuffer(),
                KMByteBlob.cast(payload).getStartOff(),
                KMByteBlob.cast(payload).length());
    }

    private X509Certificate decodeCert(byte[] cert, short certOff, short certLen)
            throws IOException {
        byte[] certificate = new byte[certLen];
        Util.arrayCopyNonAtomic(cert, certOff, certificate, (short) 0, certLen);
        InputStream inStream = new ByteArrayInputStream(certificate);
        CertificateFactory certFactory;
        try {
            certFactory = CertificateFactory.getInstance("X.509");
        } catch (CertificateException e) {
            throw new RuntimeException(e);
        }
        try {
            return (X509Certificate) certFactory.generateCertificate(inStream);
        } catch (CertificateException e) {
            throw new IOException(e);
        }
    }

    private boolean validateCertChain(short certChainArr) throws Exception {
        short arrLen = KMArray.cast(certChainArr).length();
        PublicKey previousKey = null;
        for (short i = 0; i < arrLen; i++) {
            short byteBlob = KMArray.cast(certChainArr).get((short) i);
            X509Certificate x509Cert =
                    decodeCert(
                            KMByteBlob.cast(byteBlob).getBuffer(),
                            KMByteBlob.cast(byteBlob).getStartOff(),
                            KMByteBlob.cast(byteBlob).length());
            if (i == 0) {
                previousKey = x509Cert.getPublicKey();
            }
            x509Cert.checkValidity();
            x509Cert.verify(previousKey);
            previousKey = x509Cert.getPublicKey();
        }
        return true;
    }

    private boolean isSignedByte(byte b) {
        return ((b & 0x0080) != 0);
    }

    private short writeIntegerHeader(short valueLen, byte[] data, short offset) {
        data[offset] = (byte) valueLen;
        offset--;
        data[offset] = 0x02;
        return offset;
    }

    private short writeSequenceHeader(short valueLen, byte[] data, short offset) {
        data[offset] = (byte) valueLen;
        offset--;
        data[offset] = 0x30;
        return offset;
    }

    private short writeSignatureData(
            byte[] input, short inputOff, short inputlen, byte[] output, short offset) {
        Util.arrayCopyNonAtomic(input, inputOff, output, offset, inputlen);
        if (isSignedByte(input[inputOff])) {
            offset--;
            output[offset] = (byte) 0;
        }
        return offset;
    }

    private short encodeES256CoseSignSignature(
            byte[] input, short offset, short len, byte[] scratchPad, short scratchPadOff) {
        if (len != 64) {
            KMException.throwIt(KMError.INVALID_DATA);
        }
        short maxTotalLen = 72;
        short end = (short) (scratchPadOff + maxTotalLen);
        short start = (short) (end - 32);
        start = writeSignatureData(input, (short) (offset + 32), (short) 32, scratchPad, start);
        short length = (short) (end - start);
        start--;
        start = writeIntegerHeader(length, scratchPad, start);
        short rEnd = start;
        start = (short) (start - 32);
        start = writeSignatureData(input, offset, (short) 32, scratchPad, start);
        length = (short) (rEnd - start);
        start--;
        start = writeIntegerHeader(length, scratchPad, start);
        length = (short) (end - start);
        start--;
        start = writeSequenceHeader(length, scratchPad, start);
        length = (short) (end - start);
        if (start > scratchPadOff) {
            Util.arrayCopyNonAtomic(scratchPad, start, scratchPad, scratchPadOff, length);
        }
        return length;
    }

    /**
     * Parses and validates the DICE Certificate Chain (DCC) to extract the leaf public key.
     *
     * <p>This method iterates sequentially through the certificate chain, validating each
     * certificate's signature using the public key of its issuer. The verification originates from
     * the root authority key (at index 0) and bubbles down to the end of the chain. Once the entire
     * chain is cryptographically verified, the leaf public key is extracted and written to the
     * destination buffer.
     *
     * @param dccPtr Memory pointer/handle to the DCC array within the applet memory.
     * @param pub The destination byte array where the extracted leaf public key will be copied.
     * @param pubOff The starting offset within the {@code pub} destination buffer.
     * @return The length (in bytes) of the extracted leaf public key.
     * @throws Exception If certificate parsing fails, a signature verification breaks, or the chain
     *     is structurally invalid.
     */
    private short getDccPublicKey(short dccPtr, byte[] pub, short pubOff) {
        short len = KMArray.cast(dccPtr).length();
        short pubKeyLen = 0;
        short prevCoseKey = KMArray.cast(dccPtr).get((short) 0);
        for (short index = 1; index < len; index++) {
            short coseSign1Arr = KMArray.cast(dccPtr).get(index);
            short headers = KMArray.cast(coseSign1Arr).get((short) 0);
            short protectedHeader = headers;
            headers =
                    mDecoder.decode(
                            KMCoseHeaders.exp(),
                            KMByteBlob.cast(headers).getBuffer(),
                            KMByteBlob.cast(headers).getStartOff(),
                            KMByteBlob.cast(headers).length());
            assertEquals(
                    KMCose.COSE_ALG_ES256,
                    (byte) KMNInteger.cast(KMCoseHeaders.cast(headers).getAlgorithm()).getShort());
            headers = KMArray.cast(coseSign1Arr).get((short) 1);
            assertEquals(0, KMCoseHeaders.cast(headers).length());
            short payload = KMArray.cast(coseSign1Arr).get((short) 2);
            short signature = KMArray.cast(coseSign1Arr).get((short) 3);
            short signStructure =
                    KMCose.constructCoseSignStructure(
                            protectedHeader, KMByteBlob.instance((short) 0), payload);
            byte[] input = new byte[1024];
            short inputLen = mEncoder.encode(signStructure, input, (short) 0, (short) 1024);

            byte[] tempPubKey = new byte[100];
            short tempPubKeyLen =
                    KMCoseKey.cast(prevCoseKey).getEcdsa256PublicKey(tempPubKey, (short) 0);

            byte[] scratchPad = new byte[80];
            short signatureLen =
                    encodeES256CoseSignSignature(
                            KMByteBlob.cast(signature).getBuffer(),
                            KMByteBlob.cast(signature).getStartOff(),
                            KMByteBlob.cast(signature).length(),
                            scratchPad,
                            (short) 0);
            assertTrue(
                    cryptoProvider.ecVerify256(
                            tempPubKey,
                            (short) 0,
                            tempPubKeyLen,
                            input,
                            (short) 0,
                            inputLen,
                            scratchPad,
                            (short) 0,
                            signatureLen));

            short certPayload = KMCoseCertPayload.exp();
            short payloadPtr =
                    mDecoder.decode(
                            certPayload,
                            KMByteBlob.cast(payload).getBuffer(),
                            KMByteBlob.cast(payload).getStartOff(),
                            KMByteBlob.cast(payload).length());
            short coseKeyPtr = KMCoseCertPayload.cast(payloadPtr).getSubjectPublicKey();
            coseKeyPtr =
                    mDecoder.decode(
                            KMCoseKey.exp(),
                            KMByteBlob.cast(coseKeyPtr).getBuffer(),
                            KMByteBlob.cast(coseKeyPtr).getStartOff(),
                            KMByteBlob.cast(coseKeyPtr).length());
            prevCoseKey = coseKeyPtr;
        }
        pubKeyLen = KMCoseKey.cast(prevCoseKey).getEcdsa256PublicKey(pub, pubOff);
        return pubKeyLen;
    }

    private KMRpcHardwareInfo parseRpcHardwareInfo(byte[] resp) {
        short blobExp = KMByteBlob.exp();
        short arrPtr = KMArray.instance((short) 6);
        KMArray.cast(arrPtr).add((short) 0, KMInteger.exp()); // ErrorCode
        KMArray.cast(arrPtr).add((short) 1, KMInteger.exp()); // Version
        KMArray.cast(arrPtr).add((short) 2, blobExp); // Byte blob (Author)
        KMArray.cast(arrPtr).add((short) 3, KMInteger.exp()); // support Eek Curve.
        KMArray.cast(arrPtr).add((short) 4, blobExp); // unique id
        KMArray.cast(arrPtr).add((short) 5, KMInteger.exp()); // supported number of keys in CSR
        arrPtr = mDecoder.decode(arrPtr, resp, (short) 0, (short) resp.length);

        KMRpcHardwareInfo info = new KMRpcHardwareInfo();
        info.errorCode = KMInteger.cast(KMArray.cast(arrPtr).get((short) 0)).getShort();
        info.versionNumber = KMInteger.cast(KMArray.cast(arrPtr).get((short) 1)).getShort();

        short authorBlob = KMArray.cast(arrPtr).get((short) 2);
        short authorLen = KMByteBlob.cast(authorBlob).length();
        byte[] authorBytes = new byte[authorLen];
        KMByteBlob.cast(authorBlob).getValue(authorBytes, (short) 0, authorLen);
        info.rpcAuthorName = new String(authorBytes, java.nio.charset.StandardCharsets.UTF_8);

        info.supportedEekCurve = KMInteger.cast(KMArray.cast(arrPtr).get((short) 3)).getShort();

        short uniqueIdBlob = KMArray.cast(arrPtr).get((short) 4);
        short uniqueIdLen = KMByteBlob.cast(uniqueIdBlob).length();
        byte[] uniqueIdBytes = new byte[uniqueIdLen];
        KMByteBlob.cast(uniqueIdBlob).getValue(uniqueIdBytes, (short) 0, uniqueIdLen);
        info.uniqueId = new String(uniqueIdBytes, java.nio.charset.StandardCharsets.UTF_8);

        info.supportedNumKeysInCsr = KMInteger.cast(KMArray.cast(arrPtr).get((short) 5)).getShort();

        return info;
    }
}
