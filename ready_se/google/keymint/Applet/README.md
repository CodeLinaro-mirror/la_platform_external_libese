# KeyMint JavaCard Applet

This directory contains the source code for the KeyMint JavaCard applet. It
implements the isolated execution engine and security-critical policy evaluation
for KeyMint, Remote Key Provisioning (RKP), and SharedSecret on a
tamper-resistant Secure Element.

## Applet Structural Patterns

Operating within a JavaCard 3.0.5 Secure Element environment imposes rigorous
memory and processing constraints. To maintain stable execution without risking
hardware memory exhaustion, this codebase employs two foundational design
patterns.

### 1. Platform Abstraction: The Provider Pattern

To support diverse hardware vendors and simulators, the applet decouples core
state logic from native hardware calls using the **Provider Pattern** split into
four distinct layer directories:

*   **`BaseSEProviderLib/` (The Contract)**: Defines the abstract `KMSEProvider`
    interface and platform-independent base classes (like `KMBaseSEProvider` and
    `KMType`). This library contains zero platform dependencies.

*   **`*Lib/` Suffix (The Platform Implementations)**: Implements the abstract
    `KMSEProvider` for targeted runtimes:

    *   `AndroidSEProviderLib/`: Implements `KMAndroidSEProvider` using native
        JavaCard hardware cryptographic APIs.
    *   `JCardSimProviderLib/`: Implements the jcardsim-compatible provider for
        host-side testing.

*   **`*Provider/` Suffix (The Dependency Injection)**: Contains *exclusively* a
    single file: `KMSEProviderFactory.java`. During compilation for a specific
    target, the build system includes only the corresponding factory directory
    to instantiate and inject the correct concrete provider into the applet.

*   **`BaseSEProvider/` (The Applet Entrypoints)**: Holds the version-specific
    deployable applet classes (such as `KM3Applet` and `KM4Applet`) that inherit
    from `KMAndroidSEApplet` (which ultimately extends `KMKeymasterApplet`).

### 2. The Memory-Safe Data Model (`KMType`)

Dynamically allocating memory (`new`) during a standard JavaCard transaction
exhausts NVM and risks damaging the physical card. To prevent memory exhaustion,
the applet replaces standard Java object graphs with custom, highly efficient
transient memory wrappers.

*   **`KMType.java`**: The foundational root for all custom memory abstractions.

*   **Data Containers**: `KMArray.java` and `KMMap.java` handle nested object
    structures.

*   **Buffer Management**: `KMByteBlob.java` and `KMInteger.java` manage raw
    byte blocks and large mathematical integers.

*   **Tag Enforcement**: `KMTag.java` represents the immutable authorization
    tags bound to key blobs.

*   **Heap Paradigms**: For a deep technical dive into how transient RAM
    allocations operate under the hood to prevent NVM bloat, refer to the
    [Flyweight Memory Paradigm Guide](../references/heap_management_paradigm.md).

## APDU Processing Flow

The applet processes incoming APDU frames through a structured entrypoint and
branches execution based on command instruction bytes:

```
                  [ Raw APDU Frame ]
                          │
                          ▼
            [ KMKeymasterApplet.java:process() ]
                          │
            ┌─────────────┴─────────────┐
   ( Standard KeyMint )           ( RKP Operations )
    [ INS_*: 0x20-0x3A ]          [ INS_*: 0x3B-0x44 ]
            │                           │
            ▼                           ▼
   [ KMDecoder: CBOR Parse ]    [ rkp.process(ins, apdu) ]
            │                           │
            ▼                           ▼
  [ KMKeymintDataStore NVM ]   [ KMRemotelyProvisioned... ]
            │                           │
            ▼                           ▼
   [ KMSEProvider Math ]       [ COSE_Mac0 Secure Seal ]
```

> [!NOTE] While the diagram shows separate execution paths, both subsystems
> share the underlying `KMKeymintDataStore` for NVM storage and `KMSEProvider`
> for cryptographic operations.

### 1. The Command Gateway

All communication enters through
**`src/com/android/javacard/keymaster/KMKeymasterApplet.java`**. The
`process(APDU apdu)` lifecycle block captures raw APDU buffer frames, identifies
incoming custom INS bytes, and routes the request.

### 2. Version-Specific Applet Entrypoints

While `KMKeymasterApplet` houses the core APDU loop, the build system deploys
concrete applet instances based on version features:

*   **`BaseSEProvider/src/com/android/javacard/keymaster/KM3Applet.java`**:
    Concrete entrypoint compiled for KeyMint v3 Secure Element environments.
*   **`BaseSEProvider/src/com/android/javacard/keymaster/KM4Applet.java`**:
    Concrete entrypoint compiled for KeyMint v4 Secure Element environments.

### 3. Custom Serialization Parsers

To parse complex incoming structures efficiently in working RAM, the applet
implements custom sequential parsers and serializers:

*   **CBOR/COSE**: `KMDecoder.java` performs schema-guided (expression-driven)
    sequential decoding (parsing) of CBOR data. `KMEncoder.java` handles
    sequential CBOR encoding (serialization). `KMCose.java` parses and
    constructs the CBOR Object Signing and Encryption structures required by
    RKP.

*   **ASN.1**: `KMAsn1Parser.java` sequentially decodes ASN.1 DER structures,
    such as key descriptions (for secure import), private keys, and signatures
    (extracting raw Elliptic Curve R/S signature sequences).

### 4. Execution Forking

Upon evaluating the instruction code, the applet branches internal operational
execution:

*   **Standard KeyMint (`processGenerateKey`, etc.)**: Standard key lifecycle
    instructions unpack arguments using `KMDecoder`, validate authorization tag
    policies, pull non-volatile persistent state from `KMKeymintDataStore`, and
    invoke `KMSEProvider` to generate encrypted key blobs wrapped under hardware
    master keys.

*   **Remote Key Provisioning (`KMRemotelyProvisionedComponentDevice.java`)**:
    Dedicated RKP provisioning commands (`0x3C`, etc.) delegate entirely to
    `rkp.process()`. This isolated execution engine bypasses standard key
    characteristics, strictly forcing Elliptic Curve P-256 key generation and
    sealing public keys into CBOR Object Signing (`COSE_Mac0`) containers to
    ensure uncompromised factory root attestation. For a deep-dive into the
    multi-APDU protocol and memory management used during CSR generation, see
    the
    [RKP StrongBox Technical Specification](rkp_strongbox_technical_spec.md).

## Build & Hardware Support

### Build Integration

For the Cuttlefish virtual emulator inside AOSP, the applet targets are defined
within Soong build files (`Android.bp`).

*   **Hermetic Testing**: Functional logic verification runs against pure-Java
    simulators (`JCardSimProvider`) via local Atest build rules without
    requiring physical Secure Element hardware.

*   **Production Deployment**: Release configurations compile targeted applet
    module versions (`keymint3_applet_sources` / `keymint4_applet_sources`).
    Note that this reference applet implementation and its specific build
    integrations are tailored for reference simulators and are not universally
    utilized across all commercial third-party OEMs.

### Unsupported Features

The following capabilities are excluded from this applet runtime:

*   **Factory-Provisioned Attestation Keys**: This applet does not support
    factory-provisioned device attestation keys. Attestation key material must
    be dynamically provisioned via Remote Key Provisioning (RKP).

*   **Limited Usage Keys**: Keys requiring enforced single-use or limited-usage
    transaction counts are not supported in this runtime.

*   **Rollback Resistance**: `Tag::ROLLBACK_RESISTANCE` is unsupported. Key
    generation/import requests with this tag will fail with
    `ROLLBACK_RESISTANCE_UNAVAILABLE`.

*   **Unsupported Cryptographic Algorithms**:

    *   **ML-DSA (Post-Quantum Cryptography)**: The applet does not support
        ML-DSA yet.
    *   **EdDSA & EdDH (Curve25519)**: Algorithms based on Curve25519 (Ed25519
        for signatures and X25519 for key agreement) are not supported. Only
        NIST P-256 is supported for Elliptic Curve cryptography.
