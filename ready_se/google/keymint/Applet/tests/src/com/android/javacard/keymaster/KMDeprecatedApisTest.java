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

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

@RunWith(JUnit4.class)
public class KMDeprecatedApisTest extends KMBaseFunctionalTest {

    @Test
    public void testDeviceLockedReturnsUnimplemented() {
        short passwordOnly = KMSimpleValue.instance(KMSimpleValue.FALSE);
        short verToken = KMVerificationToken.instance();
        CommandAPDU apdu =
                encodeCommandAPDU(new short[] {passwordOnly, verToken}, INS_DEVICE_LOCKED_CMD);
        assertReturnsUnimplemented(apdu);
    }

    @Test
    public void testDestroyAttestationIdsReturnsUnimplemented() {
        CommandAPDU apdu = encodeCommandAPDU(new short[] {}, INS_DESTROY_ATT_IDS_CMD);
        assertReturnsUnimplemented(apdu);
    }

    private void assertReturnsUnimplemented(CommandAPDU apdu) {
        ResponseAPDU response = mSimulator.transmitCommand(apdu);
        assertEquals(0x9000, response.getSW());

        byte[] respBuf = response.getBytes();
        short ret = decodeResponse(new short[] {KMInteger.exp()}, respBuf);
        short err = KMInteger.cast(KMArray.cast(ret).get((short) 0)).getShort();
        assertEquals(KMError.UNIMPLEMENTED, err);
    }
}
