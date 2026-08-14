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

import com.android.javacard.seprovider.KMJCardSimulator;

import javacard.security.CryptoException;

/**
 * A mock implementation of {@link KMSEProvider} that delegates to {@link KMJCardSimulator} by
 * default. Tests can inherit from this or configure it to simulate failures.
 */
public class MockSEProvider extends KMJCardSimulator {
    private boolean mForceAesKeyCreationFail = false;

    void setForceAesKeyCreationFail(boolean fail) {
        mForceAesKeyCreationFail = fail;
    }

    @Override
    public short createSymmetricKey(byte alg, short keysize, byte[] buf, short startOff) {
        if (alg == KMType.AES && mForceAesKeyCreationFail) {
            CryptoException.throwIt(CryptoException.ILLEGAL_USE);
        }
        return super.createSymmetricKey(alg, keysize, buf, startOff);
    }
}
