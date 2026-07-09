# Host HAL Implementation for ReadySE

This directory contains the C++ host-side service implementation for the
KeyMint, Remote Key Provisioning (RKP), and SharedSecret HALs. This single host
daemon runs in Android `/vendor` userspace, translating AIDL HAL requests into
APDUs consumed by the Secure Element.

## Primary Interface Implementations

The host-side HAL service is organized around the following C++ implementation
classes:

### 1. Service Entrypoints

*   **`KeyMint3Service.cpp` / `KeyMint4Service.cpp`**: The service binary
    daemons. They instantiate the version-specific KeyMint device,
    `JavacardSharedSecret`, and `JavacardRemotelyProvisionedComponentDevice`
    instances and register them with the system.

### 2. Version-Specific Delegation Wrappers

*   **`JavacardKeyMint3Device.cpp` / `JavacardKeyMint4Device.cpp`**: These
    classes directly implement the AIDL binder interfaces (`BnKeyMintDevice`).
    To prevent code duplication, they delegate all standard cryptographic calls
    to the underlying `JavacardKeyMintDevice` core class, while handling
    version-specific capabilities directly (e.g., `setAdditionalAttestationInfo`
    in the v4 wrapper).
*   **`JavacardKeyMintDevice.cpp`**: The core, shared implementation class that
    houses the common logic for key generation, key importing, usage policy
    validation, and APDU CBOR packaging.

### 3. Helper Service & Operation Classes

*   **`JavacardRemotelyProvisionedComponentDevice.cpp`**: Implements the RKP
    interface, handling remote keypair sampling and CSR generation.
*   **`JavacardSharedSecret.cpp`**: Implements the shared secret interface,
    managing initial HMAC key negotiation between security components.
*   **`JavacardKeyMintOperation.cpp`**: Manages the active state and incremental
    execution logic (update, finish, abort) for active cryptographic operations
    returned by calling `begin()`.

## Communication & Data Encoding

This reference implementation uses standard transports (OMAPI or Sockets) but
implements a custom application-level protocol (APDU frames carrying
CBOR-serialized payloads) to exchange data with the Secure Element.

### Custom CBOR Payloading (`CborConverter.cpp`)

To communicate with the Secure Element applet, the C++ HAL serializes almost all
internal command arguments and response structures into **CBOR**. The
`CborConverter.cpp` class packs cryptographic parameters (such as authorization
tags, encrypted key blobs, and hardware authentication tokens) into structured
CBOR arrays before sending them as APDU payloads.

### Host-Side Data Buffering

Due to Secure Element (SE) RAM constraints, the C++ HAL buffers data on the host
AP. The buffering mode is determined by the applet during initialization.
Depending on the mode, the HAL:

*   **Accumulates** inputs for RSA/EC (up to key size) to process them at once.
*   **Aligns blocks** for AES/DES (PKCS7 only). It buffers partial blocks during
    encryption, and holds back the last block during decryption, allowing the SE
    to handle padding only during `finish`.
*   **Isolates GCM tags** during decryption by buffering the last N bytes (tag
    size) to prevent them from being processed as ciphertext.

This offloads memory management from the constrained SE.

### Instruction Opcodes (`INS_*`)

The translation layer wraps CBOR-serialized arrays inside APDU frames using a
custom instruction class (`0x80`). Incoming requests map to dedicated INS
opcodes defined in `JavacardSecureElement.h` (e.g., `0x21` for
`INS_GENERATE_KEY_CMD`, `0x3C` for `INS_GENERATE_RKP_KEY_CMD`).

### Transport Abstraction (`libjc_keymint_transport`)

`JavacardSecureElement.cpp` abstracts the physical communication channel behind
a message-oriented, bidirectional transport interface, allowing system
integrators to plug in different hardware communication drivers:

*   **`OmapiTransport.cpp`**: Communicates over OMAPI to interact with physical
    Secure Element chips on production devices and simulated environments
    running inside AOSP Cuttlefish.

*   **`SocketTransport.cpp`**: (Legacy/Deprecated) Previously used only for
    emulator environments. It allowed the guest HAL to communicate directly via
    local TCP sockets with a proxy Java application running on the host machine,
    which then forwarded the APDU payloads to the JCard simulator. This has been
    deprecated in favor of routing all communication through the standard
    Android OMAPI stack using `OmapiTransport`.
