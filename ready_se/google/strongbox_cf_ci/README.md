# Strongbox on Cuttlefish CI Integration

This document describes the architecture, configuration, build, and test steps
for the Strongbox KeyMint HAL simulation on Cuttlefish virtual devices.

This setup is to facilitate both xTS integration testing on Cuttlefish (via
`strongbox_simulator`) and unit testing (via `keymint_applet_tests`).

## Architecture Overview

In the Cuttlefish virtualized environment, secure hardware features like KeyMint
and Weaver are emulated via a host-side Java Card simulator (`jcardsimulator`).
Because the Android guest lacks physical hardware backing, it routes
cryptographic and credential operations out of the virtual machine via a
dedicated Hypervisor Virtual Console (`/dev/hvc17`) to a host-side secure
environment processor.

```text
┌────────────────────────────────────────────────────────┐
│                     Cuttlefish VM                      │
│  ┌────────────────────┐      ┌──────────────────────┐  │
│  │ KeyMint/Weaver HAL │ ───> │        OMAPI         │  │
│  └────────────────────┘      └──────────────────────┘  │
│                                         │              │
│                                         ▼              │
│                              ┌──────────────────────┐  │
│                              │  SecureElement HAL   │  │
│                              └──────────────────────┘  │
│                                         │              │
│                                         ▼              │
│                                    /dev/hvc17          │
└─────────────────────────────────────────│──────────────┘
                                          │
                                          ▼ [VM Boundary]
                      ┌────────────────────────────────────────┐
                      │  strongbox_simulator (under secureEnv) │
                      └────────────────────────────────────────┘
```

**1. Service Layer:** The KeyMint HAL or Weaver HAL triggers a secure request
inside Android.

**2. Framework Transport:** The request passes through the Open Mobile API
(OMAPI) framework down to the SecureElement HAL.

**3. Hypervisor Bridge:** The SecureElement HAL writes the APDU commands
directly to the virtual serial console device file `/dev/hvc17`.

**4. Host Processing:** The hypervisor pipes this data across the VM boundary
into `strongbox_simulator`, which runs wrapped inside the host's `secureEnv`
daemon process to handle the payload.

### Key Components

The simulation setup involves the following components:

1.  **Strongbox HAL** (`external/libese/ready_se/google/keymint/HAL/`)
    *   Modularized as an APEX package: `com.android.hardware.strongbox`
        (defined in
        `external/libese/ready_se/google/keymint/HAL/apex/Android.bp`).
    *   Implements KeyMint 3.0 (currently enabled) and 4.0 specifications.
    *   Uses OMAPI transport layer to communicate with the SecureElement HAL.
2.  **OMAPI Service** (Native Rust Daemon: `system/secure_element/omapi`)
    *   Provides the native OMAPI service daemon (`omapi`).
    *   By default, internal Cuttlefish targets (e.g., `cf_x86_64_*`) enable
        Native OMAPI.
    *   Configured via
        `device/google/cuttlefish/shared/omapi/device_secure_element_service.mk`.
    *   Uses UUID mapping defined in
        `device/google/cuttlefish/shared/omapi/hal_uuid_map_config.xml`.
    *   Enabled via property `persist.sys.secure_element.backend=rust`.
3.  **SecureElement HAL**
    (`device/google/cuttlefish/guest/hals/secure_element/`)
    *   Modularized as an APEX package:
        `com.android.hardware.secure_element_jcardsim` (defined in
        `device/google/cuttlefish/guest/hals/secure_element/Android.bp`).
    *   Implements the `ISecureElement` AIDL interface.
    *   Communicates with the host-side JCardSimulator via virtual console
        device `/dev/hvc17`.
4.  **Cuttlefish Launch Config (Assemble CVD)**
    (`device/google/cuttlefish/host/commands/assemble_cvd/`)
    *   `device/google/cuttlefish/host/commands/assemble_cvd/bootconfig_args.cpp`
        dynamically includes the Strongbox and SecureElement APEX modules if
        `kGuestStrongboxInsecure` is set in `secure_hals`.
    *   This is triggered by passing `--enable_jcard_simulator=true` during
        Cuttlefish launch.
5.  **SecureEnv Host Process**
    (`device/google/cuttlefish/host/commands/secure_env/`)
    *   Host-side process (`secure_env` binary) that runs a thread to process
        messages from `/dev/hvc17`.
    *   Routes messages: `/dev/hvc17` ->
        `device/google/cuttlefish/host/commands/secure_env/jcardsim_responder.cpp`
        ->
        `device/google/cuttlefish/host/commands/secure_env/jcardsim_interface.cpp`.
    *   `jcardsim_interface` dynamically loads the host Java library
        `strongbox_simulator.jar` (expected at
        `framework/strongbox_simulator.jar` in host artifacts).
6.  **Strongbox Simulator (JCardSim Proxy)**
    (`device/google/cuttlefish/host/commands/jcardsim/src/com/android/javacard/jcproxy/`)
    *   Java-based simulator that handles channel management, applet
        installation, and provisioning.

## Running on Public AOSP

> [!NOTE] **For Internal Developers:** You can skip the steps in this section.
> For internal Google development and testing, the necessary prebuilts and
> configurations are already integrated under internal directories (e.g.,
> `vendor/google/products/cuttlefish/jcardsim`). You only need to follow these
> steps if you are working on a public AOSP branch without access to
> vendor-internal repositories.

You can set up the JCardSim simulation locally by replicating the build
configuration in your source tree (for example, in the
`device/google/cuttlefish` directory).

### 1. Create the Local Build Directory

Create a new directory for the simulator configuration:

```bash
mkdir -p device/google/cuttlefish/jcardsim/pre-builts
```

### 2. Download and Place Prebuilt JARs

You need to download the following Java Card and simulator libraries and place
them inside the `device/google/cuttlefish/jcardsim/pre-builts/` directory:

1.  **JCardSim Runtime**:
    *   **Source**: Download the latest compatible 3.0.5 version of the
        `jcardsim` jar from the official
        [jcardsim GitHub Packages](https://github.com/licel/jcardsim/packages/1650016).
    *   **Target Path**:
        `device/google/cuttlefish/jcardsim/pre-builts/jcardsim_jar.jar`.
2.  **GlobalPlatform Upgrade API**:
    *   **Source**: Download `gpapi-upgrade.jar` from the
        [GlobalPlatform Specs Library](https://globalplatform.org/specs-library/globalplatform-card-api-org-globalplatform-upgrade/).
    *   **Target Path**:
        `device/google/cuttlefish/jcardsim/pre-builts/gpapi-upgrade.jar`.
3.  **Oracle Java Card Classic API**:
    *   **Source**: Download the Classic API JAR (`api_classic-3.0.5.jar`) from
        [Oracle Java Card Downloads](https://www.oracle.com/java/technologies/javacard-downloads.html#sdk-tools).
    *   **Target Path**:
        `device/google/cuttlefish/jcardsim/pre-builts/api_classic.jar`.

After placing the jars, create a
`device/google/cuttlefish/jcardsim/pre-builts/Android.bp` file to define them as
prebuilt modules:

```blueprint
java_import {
    name: "jcardsim_jar",
    jars: ["jcardsim_jar.jar"],
    host_supported: true,
}

java_import {
    name: "gpapi_upgrade_jar",
    jars: ["gpapi-upgrade.jar"],
    host_supported: true,
}

java_import {
    name: "javacard_api_jar",
    jars: ["api_classic.jar"],
    host_supported: true,
}
```

### 3. Create the Local `Android.bp`

Create the file `device/google/cuttlefish/jcardsim/Android.bp` with the
following content, which combines the applet, proxy, and test definitions:

```blueprint

java_library_host {
    name: "keymint_applet",
    srcs: [
        ":keymint3_applet_sources",
    ],
    static_libs: [
        "gpapi_upgrade_jar",
    ],
    libs: [
        "javacard_api_jar",
    ],
}

java_library_host {
    name: "cts_omapi_test_applet",
    srcs: [
        ":cts_omapi_test_sources",
    ],
    libs: [
        "javacard_api_jar",
    ],
}

java_library_host {
    name: "strongbox_simulator",
    srcs: [
        ":jcardsim_proxy_sources",
    ],
    static_libs: [
        "cts_omapi_test_applet",
        "jcardsim_jar",
        "keymint_applet",
    ],
}

java_test_host {
    name: "keymint_applet_tests",
    srcs: [
        ":keymint_applet_tests_sources",
    ],
    static_libs: [
        "jcardsim_jar",
        "junit",
        "keymint_applet",
    ],
    test_suites: ["general-tests"],
}
```

### 4. Enable the Modules in Cuttlefish Build

To ensure the newly defined modules are compiled and packaged into your
Cuttlefish build, follow these steps to configure your target's product makefile
(for example, `device/google/cuttlefish/shared/phone/device_vendor.mk` or
equivalent inherited makefile):

```makefile
# Enable Native OMAPI (required for Strongbox <-> SecureElement communication)
$(call inherit-product, device/google/cuttlefish/shared/omapi/device_secure_element_service.mk)

# Include host simulator helper
PRODUCT_HOST_PACKAGES += \
    strongbox_simulator

# Include guest HAL and SecureElement APEXes
PRODUCT_PACKAGES += \
    com.android.hardware.strongbox \
    com.android.hardware.secure_element_jcardsim
```

#### How to Switch Back to Java OMAPI (for testing):

If you need to switch back to the legacy Java-based OMAPI for testing:

1.  Revert the property changes:
    *   Remove `persist.sys.secure_element.backend=rust` (or set it to `java`).
2.  Restore the legacy Java OMAPI configurations (overlay, VINTF manifest, and
    compatibility matrix) that were removed from
    `device/google/cuttlefish/shared/omapi/` (refer to commit `8f85336b6` to
    restore them). This will also revert `device_secure_element_service.mk` to
    its Java configuration.

## Build Targets

Before building, initialize your Android build environment and select a
Cuttlefish target:

```bash
source build/envsetup.sh
# Select a Cuttlefish target, e.g.:
lunch aosp_cf_x86_64_only_phone-trunk_staging-userdebug
# Build
m
```

## Running Cuttlefish with Strongbox Simulator

Launch Cuttlefish with the simulator enabled:

```bash
launch_cvd --enable_jcard_simulator=true
```

This flag ensures that `assemble_cvd` configures the guest boot args to activate
the Strongbox and SecureElement APEXes, and `secure_env` starts the JCardSim
responder thread.

## Verification & Testing

### Unit Tests

Run the KeyMint applet tests:

```bash
atest keymint_applet_tests
```

### VTS Tests

To run KeyMint VTS tests

```bash
atest VtsHalKeymintTargetTest
```

## Troubleshooting

-   **Log Monitoring:** Check host logs for `secure_env` and guest logs
    (`logcat`) for `SecureElement` and `keymint` tags.
-   **JVM loading:** If `secure_env` fails to start, verify `JAVA_HOME` is set
    correctly and `libjvm.so` can be loaded.
