# StrongBox KeyMint Reference Implementation for Secure Element

This repository contains Android's reference implementation of the
security-critical Hardware Abstraction Layers (HALs) designed for execution on a
JavaCard-based Secure Element.

## Architecture Overview

This codebase provides a reference implementation of the host-side HAL service
(`HAL/`) and the corresponding JavaCard Applet (`Applet/`) designed to run on a
Secure Element.

```
        [ Android Keystore ]
                 │
       ( AIDL HAL Binding )
                 ▼
      [ KeyMint HAL Service ]     ──► ready_se/google/keymint/HAL/
                 │
   ( APDU / CBOR Marshaling )
                 ▼
        [ JavaCard Applet ]       ──► ready_se/google/keymint/Applet/
```

### The Trust Perimeter

In this architecture, the **Secure Element running the JavaCard applet is the
sole boundary of trust**.

The host-side HAL service executes in `/vendor` userspace and is considered
untrusted in the event of an Android OS or vendor-space compromise. A corrupted
HAL service can only submit operational requests to the Secure Element (which
are strictly validated against the applet's internal hardware-bound policies),
but it can never bypass physical isolation barriers or extract raw private key
material from the secure runtime.

### Related Specifications

This implementation targets the following Android AIDL HAL specifications:

*   `android.hardware.security.keymint` (KeyMint)

*   `android.hardware.security.sharedsecret` (Shared Secret)

*   `android.hardware.security.rkp` (Remote Key Provisioning)

## Repository Architecture & Code Maps

This project separates codebase responsibilities into two independent
environments. For detailed developer manuals, protocol definitions, and code
navigation maps, please refer to the corresponding subdirectory guides:

*   **[`HAL/README.md`](HAL/README.md)**: Developer documentation for the C++
    host system services, custom CBOR APDU packaging, instruction opcodes, and
    transports (OMAPI vs. Sockets).

*   **[`Applet/README.md`](Applet/README.md)**: Developer documentation for the
    JavaCard KeyMint implementation, including how the applet securely stores
    cryptographic keys, enforces usage authorization policies, and executes
    sensitive cryptographic operations on the Secure Element.
