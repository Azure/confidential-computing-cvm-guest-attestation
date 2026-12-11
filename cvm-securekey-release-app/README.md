# AKV (or mHSM) Secure Key Release sample application

The code in this directory demonstrates how to get an asymmetric encryption key stored in Azure Key Vault or managed HSM released to a Windows or Linux confidential VM. Attestation cryptographically verifies that the VM meets the requirements of the key's release policy. The securely released asymmetric key can be used to wrap and unwrap a symmetric key.

- [Windows build](#windows-build)
- [Windows unit tests](#run-the-windows-unit-tests)
- [Confidential VM usage and command-line arguments](#usage-in-confidential-vms)

## Build Instructions for Linux

The repository's CodeQL workflow uses Ubuntu 22.04 and explicit CMake builds
for this sample, the attestation sample, and Azure Protected VM Secrets.
Dependencies are installed before CodeQL initialization; application builds run
after initialization so CodeQL can trace compilation. Automatic build discovery
is not used because the repository contains multiple independent build roots.
This job analyzes Linux code paths; Windows-only code requires a Windows analysis job.

Create a Linux Confidential or Trusted Launch virtual machine in Azure, tested on Ubuntu 22.04, 24.04, and 26.04 with openssl 3.0.x package.

Use the below command to install the `build-essential` package. This package will install everything required for compiling our sample application written in C++.

```sh
$ sudo apt-get install -y build-essential
```

Install the below packages

```sh
$ sudo apt-get install -y libssl-dev libcurl4-openssl-dev libjsoncpp-dev libboost-all-dev nlohmann-json3-dev cmake
```

Download the latest attestation package from the following location - https://packages.microsoft.com/repos/azurecore/pool/main/a/azguestattestation1/

Use the below command to install the attestation package

```sh
$ wget https://packages.microsoft.com/repos/azurecore/pool/main/a/azguestattestation1/azguestattestation1_1.1.2_amd64.deb
$ sudo dpkg -i azguestattestation1_1.1.2_amd64.deb
```

Once the above packages have been installed, use below steps to build and run the app

```sh
$ git clone --recursive https://github.com/Azure/confidential-computing-cvm-guest-attestation
$ cd confidential-computing-cvm-guest-attestation
$ cd cvm-securekey-release-app/
$ mkdir build && cd build
$ cmake .. -DCMAKE_BUILD_TYPE=Release  # Debug for more tracing output and define TRACE constant in CMakeLists.txt
$ make
```

## Build Instructions for Azure Local

On Azure Local, the Evidence SDK (`edge-cc-base-attestation-sdk`) handles AKV authentication and key release via the host, using the Azure Local cluster identity, so IMDS/Service Principal credentials are not required.

Note for Azure Local the attestation package must be built from source with Azure Local support enabled.
Use the following script from the repo root to build and install:

```sh
$ cd cvm-attestation-sample-app/
$ sudo ./ClientLibBuildAndInstallAzureLocal.sh -p  # -p to install pre-requisites (first time only)
```

See client-library/src/Readme.md for more details.

Once the prerequisites have been installed, build with the `AZURE_LOCAL` CMake option enabled:

```sh
$ cd cvm-securekey-release-app/
$ mkdir build && cd build
$ cmake .. -DCMAKE_BUILD_TYPE=Release -DAZURE_LOCAL=ON
$ make
```

# Execution instructions.

1- Create or use an existing Azure KeyVault in your subscription.
2- Create an RSA key with below sample confidentiality policy for Azure.

```json
{
  "version": "1.0.0",
  "anyOf": [
    {
      "authority": "https://sharedweu.weu.attest.azure.net",
      "allOf": [
        {
          "claim": "x-ms-isolation-tee.x-ms-attestation-type",
          "equals": "sevsnpvm"
        },
        {
          "claim": "x-ms-isolation-tee.x-ms-compliance-status",
          "equals": "azure-compliant-cvm"
        }
      ]
    }
  ]
}
```

For Azure Local, use the following SKR sample policy:

```json
{
  "version": "1.0.0",
  "anyOf": [
    {
      "authority": "https://sharedweu.weu.attest.azure.net",
      "allOf": [
        {
          "claim": "x-ms-isolation-tee.x-ms-sevsnpvm-is-debuggable",
          "equals": "false"
        },
        {
          "claim": "x-ms-isolation-tee.x-ms-attestation-type",
          "equals": "sevsnpvm"
        },
        {
          "claim": "x-ms-policy.edge-compliant-cvm",
          "equals": "true"
        }
      ]
    }
  ]
}
```

3- Create or use an existing Managed Identity (user-assigned).

> **⚠️ Azure Local Note:** Managed Identities are not supported on Azure Local CVMs. SKR is handled using the Azure Local cluster identity. You must grant this identity the 'Release' permissions on the key you wish to release.
4- Assign the managed identity to the confidential VM.
4- Grant 'Get' and 'Release' permissions to the managed identity in the Azure Keyvault access policies.
5- Copy the built sample application to your target confidential VM.

```sh
scp -P 22 -i ssh.key AzureAttestSKR user@<VM_ip>:~
```

6- Execute wrap and unwrap key operations as shown below:

```sh
# to wrap a secret key
sudo ./AzureAttestSKR -a "https://sharedweu.weu.attest.azure.net" -k "https://mykv.vault.azure.net/keys/mykey/version_GUID" -s mysecretkey123 -w

# to unwrap an encrypted key
sudo ./AzureAttestSKR -a "https://sharedweu.weu.attest.azure.net" -k "https://mykv.vault.azure.net/keys/mykey/version_GUID" -s <copy_base64_from_previous_run> -u

```

Optional Arguments

- `-n`: If a nonce needs to be passed as client_payload json, use `-n` argument as below. This demo app only supports `nonce` key, however clients can send in any arbitary json as the `client_payload` in the MAA request.

```sh
sudo ./AzureAttestSKR -a "https://sharedweu.weu.attest.azure.net" -n "<some-identifier-per-maa-request>" -k "https://mykv.vault.azure.net/keys/mykey/version_GUID" -s <copy_base64_from_previous_run> -u
```

- `-c (imds|sp)`: Override the credentials source provider for accessing AKV

  - `imds`: If multiple managed identities are associated with the Confidential VM, `IMDS_CLIENT_ID` environment variable can be used to get the IMDS token for a selected identity

  - `sp`: If a custom service principal credentials needs to be used, `AKV_SKR_CLIENT_ID`, `AKV_SKR_CLIENT_SECRET` and `AKV_SKR_TENANT_ID` environment variables can be provided

---

## Enhancements

### Cross-Platform Support (Windows + Linux)

The application now builds on both **Linux** and **Windows**.

#### Windows Build

Build on a Windows x64 development machine; a confidential VM is not required for compilation or offline unit tests.

##### Install:

- Visual Studio 2022 (or Build Tools 2022) with **Desktop development with C++**,
  the MSVC x64 tools, and a Windows 10/11 SDK.
- CMake 3.21 or newer (for the VS 2022 generator), Git, and `nuget.exe`,
  available on `PATH`. Use a current
  CMake version compatible with your vcpkg checkout.
- [vcpkg](https://github.com/microsoft/vcpkg), bootstrapped as below if not already installed. Only publicly available build dependencies are required.

Open **Developer PowerShell for VS 2022**. If needed, set up vcpkg once:

```powershell
git clone https://github.com/microsoft/vcpkg.git C:\vcpkg
& C:\vcpkg\bootstrap-vcpkg.bat -disableMetrics
```

Check out this repository, or use an existing checkout, then enter the application directory. All subsequent build/test commands run from there:

```powershell
git clone --recursive https://github.com/Azure/confidential-computing-cvm-guest-attestation.git
Set-Location .\confidential-computing-cvm-guest-attestation\cvm-securekey-release-app

$env:VCPKG_ROOT = "C:\vcpkg" # Change this if vcpkg is installed elsewhere.
nuget install Microsoft.Azure.Security.GuestAttestatio -Version 1.1.4 `
      -Source https://api.nuget.org/v3/index.json -OutputDirectory .\packages -NonInteractive

cmake -S . -B build-windows -G "Visual Studio 17 2022" -A x64 `
      "-DCMAKE_TOOLCHAIN_FILE=$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake" `
      -DVCPKG_TARGET_TRIPLET=x64-windows-release `
      "-DVCPKG_OVERLAY_TRIPLETS=$PWD\triplets" `
      -DBUILD_TESTING=ON
cmake --build build-windows --config Release
```

If NuGet reports **"Could not create SSL/TLS secure channel"** when connecting
to `api.nuget.org`, retry using NuGet's official HTTPS v2 feed. Run this from
the application directory, not the repository root, so the package is restored
where CMake expects it:

```powershell
# From the repository root:
Set-Location .\cvm-securekey-release-app
nuget install Microsoft.Azure.Security.GuestAttestation -Version 1.1.4 `
      -Source https://www.nuget.org/api/v2/ -OutputDirectory .\packages -NonInteractive
```

CMake restores the dependencies listed in `vcpkg.json`; do not install them manually into the source tree. Initial configuration requires network access for dependency downloads and can take several minutes. Use a fresh build directory if an existing cache uses another generator, architecture, or
toolchain. Windows and WSL/Linux must not share a build directory: their Make caches contain different paths and toolchains. These Windows commands
use `build-windows` so an existing WSL/Linux `build` directory can be retained.
If CMake reports a cache/source path mismatch involving `/mnt/c/`, configure
into `build-windows` instead; do not edit the cached paths.

The Release-only vcpkg triplet uses the dynamic CRT. Keep `--config Release`
for these commands. The `build-windows\Release\` output contains `AzureAttestSKR.exe`,
`SkrTests.exe`, and the required runtime DLLs, including `AttestationClientLib.dll`
and the MSVC runtime. Keep the application and its runtime DLLs together when
deploying to a CVM; copying only the executable is insufficient.

GuestAttestation 1.1.4 uses the C API (`GuestAttestationApi.h`). The build also
supports older SDKs exposing `AttestationClient.h`; set `ATTESTATION_NUGET_DIR`
to the desired package's `build/native` directory. Linux continues to support
the existing C++ SDK and Azure Local flow, and detects the C API when installed.
Do not mix headers and binaries from different SDK versions.

##### Run the Windows unit tests

Run the GoogleTest unit tests and CLI regression tests from the application
directory (no Azure credentials, CVM, TPM hardware, or administrator access
required):

```powershell
cmake --build build-windows --config Release
ctest --test-dir build-windows -C Release --output-on-failure
$LASTEXITCODE # 0 means all selected tests passed.
```

Tests are enabled by `BUILD_TESTING` (default `ON`). CMake uses an installed
GoogleTest package when available (for example, `libgtest-dev` on Ubuntu);
otherwise it downloads a pinned GoogleTest revision at configure time. For
offline builds, set `GTest_DIR` to an installed package or
`FETCHCONTENT_SOURCE_DIR_GOOGLETEST` to a local GoogleTest source checkout.
Use `-DBUILD_TESTING=OFF` when configuring a production-only build.

Each GoogleTest case is discovered individually by CTest and labeled `unit`:

```powershell
ctest --test-dir build-windows -C Release -L unit --output-on-failure
ctest --test-dir build-windows -C Release -R Metadata --output-on-failure
```

For repeated runs in randomized order within one process:

```powershell
.\build-windows\Release\SkrTests.exe --gtest_shuffle --gtest_repeat=5
```

Coverage includes sovereign-cloud audiences and hostname spoofing, managed
identity precedence and environment fallback, independent RSA padding/hash
interoperability, and binary encoding. Windows tests additionally check
legacy/current ADE metadata, malformed headers/fields, UTF-8 conversion,
buffer bounds, settings restoration, and OpenSSL-to-BCrypt/NCrypt RSA
interoperability. NCrypt tests use unnamed, ephemeral software keys, not TPM
or persisted keys. Tests restore identity environment variables and global
configuration between cases; they do not call Azure, IMDS, or FVE exports.
Live attestation, key release, and actual BitLocker/TPM operations still need
separate integration validation.

##### Package the Windows application

Create a standalone Windows ZIP or NuGet package from the same build:

```powershell
cpack --config build-windows\CPackConfig.cmake -C Release -G ZIP
# Requires nuget.exe on PATH:
cpack --config build-windows\CPackConfig.cmake -C Release -G NuGet -D CPACK_PACKAGE_VERSION=2026.12.8.1
```

Archives use the NuGet runtime layout
`tools/win-x64/AzureAttestSKRBinaries/` (executable and runtime DLLs).

#### Usage in confidential VMs

Run the application **inside the target confidential VM**. Building or passing
the offline tests on a development machine does not establish that the target
VM can attest or release a key.

Before attempting live SKR:

1. Use a supported Azure confidential VM with its virtual TPM enabled and a
   Guest Attestation SDK compatible with that VM's OS and platform.
2. Configure an exportable RSA or EC key in Key Vault or managed HSM with a
   release policy that trusts your Microsoft Azure Attestation (MAA) provider
   and the target VM's claims. The policy samples above target AMD SEV-SNP
   (`sevsnpvm`); adapt them to the intended platform.
3. Assign a managed identity to the VM and grant it permission to get and
   release the key, or provision the service-principal credentials described
   below. Wrapping/unwrapping and Windows disk/TPM operations require an RSA
   key; `-r`/`-t` also support EC.
4. Ensure the VM can reach its MAA endpoint and Key Vault/mHSM over HTTPS.
   IMDS authentication additionally needs access to Azure IMDS at
   `169.254.169.254`; service-principal authentication needs the corresponding
   cloud's Microsoft Entra token endpoint.
5. Copy `AzureAttestSKR.exe` and its runtime DLLs into one directory on the
   Windows CVM, or extract the Windows ZIP and run from its
   `tools\win-x64\AzureAttestSKRBinaries\` directory. The executable is
   `AzureAttestSKR` on Linux.

Attestation-only mode does not require a key URL or Key Vault permissions.
Windows disk operations require an elevated shell. TPM import uses a
machine-scoped key and should also be run from an elevated shell with access
to the Microsoft Platform Crypto Provider.

##### Command-line synopsis

The options below map to [Main.cpp](Main.cpp). Switch names are case-sensitive.
Pass each switch separately; square brackets mark
optional arguments and are not typed literally.

```text
AzureAttestSKR.exe -h
AzureAttestSKR.exe -a <maa-endpoint> [-n <nonce>]
AzureAttestSKR.exe -a <maa-endpoint> -k <key-url> -r [authentication options]
AzureAttestSKR.exe -a <maa-endpoint> -k <key-url> -w -s <plaintext> [-p <padding>] [authentication options]
AzureAttestSKR.exe -a <maa-endpoint> -k <key-url> -u -s <base64-ciphertext> [-p <padding>] [-H <hash>] [-G <hash>] [authentication options]
AzureAttestSKR.exe -a <maa-endpoint> -k <key-url> -B <file|-|inline-json> [-p <padding>] [-H <hash>] [-G <hash>] [authentication options]

Windows disk/TPM operations:
AzureAttestSKR.exe -a <maa-endpoint> -k <key-url> -P -v <volume> -N <numerical-password> [-p <padding>] [authentication options]
AzureAttestSKR.exe -o -v <volume>
AzureAttestSKR.exe -u -v <volume>
AzureAttestSKR.exe -a <maa-endpoint> -k <key-url> -e -i <key-name> [authentication options]
```

Select one operation: `-r`/`-t`, `-w`, `-u`, `-B`, `-P`, `-o`, or `-e`.
Omitting an operation selects attestation-only mode and requires `-a` without
`-k`. Authentication options are `-c imds|sp` (default `imds`) and, for managed
identity selection, `-m <identity>`. Add `-n <nonce>` to supply a nonce on
operations that perform attestation. `-M` is an additional Windows-only
transport option, not an authentication method.

##### Arguments

To obtain only the MAA JWT on Windows, run
`.\AzureAttestSKR.exe -a <attestation-endpoint> [-n nonce]`.
The token is printed to stdout; omit `-k` and operation flags such as `-r`.
The `-a` option selects the MAA endpoint for both attestation-only and SKR operations.

| Argument | Meaning |
|----------|---------|
| `-h` | Print usage and exit successfully; makes no network requests. |
| `-a <endpoint>` | MAA provider HTTPS endpoint. With no operation and no `-k`, print the attestation token to stdout. |
| `-n <nonce>` | Optional nonce in the attestation client payload. |
| `-k <key-url>` | Versioned Key Vault or mHSM key URL, such as `https://example.vault.azure.net/keys/name/version`. Required for SKR operations except those that read settings from disk metadata. |
| `-c imds` or `-c sp` | Key Vault/mHSM credential source: VM managed identity through IMDS (default), or service-principal environment variables. |
| `-m <identity>` | Managed identity ARM resource ID, `client_id=<GUID>`, or `object_id=<GUID>`. Overrides the `IMDS_*` environment variables; does not select a service principal. |
| `-r` or `-t` | Release an RSA or EC key in-process and report its type to stderr. Does **not** print or export the private key to stdout. |
| `-w` | Release an RSA key and wrap the plaintext supplied with `-s`; print Base64 ciphertext. |
| `-u` | Release an RSA key and unwrap the Base64 ciphertext supplied with `-s`; print plaintext. On Windows, `-u -v <volume>` without `-s` instead recovers the numerical password from ADE metadata. |
| `-s <value>` | Plaintext for `-w`, or Base64 ciphertext for `-u`. Required for ordinary single-value wrap/unwrap. |
| `-B <input>` | Batch unwrap with one SKR request. Input is a JSON file path, `-` for stdin, or inline JSON beginning with `{`. Prints JSON results; see the batch format below. |
| `-p <padding>` | Case-insensitive `RSA-OAEP` (default, SHA-256) or explicit legacy `RSA1.5` (PKCS#1 v1.5) for wrapping/unwrapping. Does not change the SKR transfer-key algorithm. |
| `-H <hash>` | OAEP hash for ordinary `-u`/`-B`: `sha256` (default), `sha384`, or `sha512`. Not valid with `RSA1.5` or non-unwrap operations. |
| `-G <hash>` | MGF1 hash for ordinary `-u`/`-B`; same choices as `-H`, defaulting to the OAEP hash. Not valid with `RSA1.5`. |
| `-P` | Windows: add an ADE public-key protector to the data volume. Requires `-v`, `-N`, and `-k`. |
| `-v <volume>` | Windows: volume path for protector creation, unlock, or numerical-password recovery, for example `\\.\F:`. |
| `-N <password>` | Windows: numerical recovery password to wrap into ADE metadata when using `-P`. |
| `-o` | Windows: unlock `-v <volume>` using the key URL, MAA endpoint, identity, and credential source recorded in the ADE protector. |
| `-e` | Windows: release and import an RSA key into the machine TPM KSP. Requires `-k` and `-i`; does not overwrite existing named keys. |
| `-i <key-name>` | Windows: unique TPM key name for `-e`; this is not a Key Vault key URL. |
| `-M` | Windows: explicitly send no client certificate to an optional-mTLS SKR endpoint. Does **not** provision a certificate or enable certificate-authenticated mTLS. |

For `-o -v` and `-u -v` without `-s`, the ADE metadata supplies the original
MAA endpoint, nonce, key URL, identity, and credential source; CLI values for
those settings do not override the stored values. Do not use `-H`/`-G` to
override disk recovery padding.

##### Authentication environment variables

| Variable | Purpose |
|----------|---------|
| `IMDS_CLIENT_ID` | User-assigned managed identity client ID when `-m` is absent. First environment selection checked. |
| `IMDS_OBJECT_ID` | Managed identity object ID when neither `-m` nor a nonempty `IMDS_CLIENT_ID` selects an identity. |
| `IMDS_MSI_RES_ID` | Managed identity ARM resource ID when neither of the preceding environment selectors is nonempty. |
| `AKV_SKR_CLIENT_ID`, `AKV_SKR_CLIENT_SECRET`, `AKV_SKR_TENANT_ID` | Required service-principal credentials for `-c sp`; populate securely in the process environment. |
| `SKR_AUTH_TOKEN` | Nonempty Key Vault/mHSM bearer token overriding IMDS/SP token acquisition. |
| `SKR_TRACE_ON` | Optional tracing: `1` enables partial redaction where implemented; `2` enables unredacted tracing. Both may expose sensitive data. |

Without `-m` or an `IMDS_*` selector, the request contains no identity selector
(normally using the VM's system-assigned identity). With multiple user-assigned
identities, select the intended identity explicitly. `-m` takes precedence,
then `IMDS_CLIENT_ID`, `IMDS_OBJECT_ID`, and `IMDS_MSI_RES_ID`, in that order.

`SKR_AUTH_TOKEN`, when nonempty, supplies the Key Vault/mHSM bearer token instead
of obtaining one from IMDS or a service principal. It does not replace MAA
attestation. Azure Local continues to authenticate through the host cluster
identity and does not use this token or IMDS/service-principal selection.

Key Vault and managed HSM audiences support Azure public, China, and US
Government cloud suffixes. Service-principal authentication selects the
corresponding cloud authority.

##### Windows CVM examples

Run these commands from the directory containing the deployed executable and
DLLs. Replace the endpoint/key placeholders with resources configured for the
target CVM. A normal wrap/unwrap round trip uses managed identity by default:

```powershell
$skr = ".\AzureAttestSKR.exe"
$maa = "https://<provider>.<region>.attest.azure.net"
$keyUrl = "https://<vault-name>.vault.azure.net/keys/<key-name>/<key-version>"

& $skr -h
# Attestation only: outputs the MAA JWT, not a released key.
& $skr -a $maa -n "request-id"

# Validate RSA/EC key release; check $LASTEXITCODE for success.
& $skr -a $maa -k $keyUrl -r

# Wrap and unwrap using an RSA key. This is demonstration plaintext only.
$wrapped = & $skr -a $maa -k $keyUrl -w -s "example-secret"
if ($LASTEXITCODE -ne 0) { throw "Wrap failed" }
& $skr -a $maa -k $keyUrl -u -s $wrapped

# Select a user-assigned managed identity explicitly.
& $skr -a $maa -k $keyUrl -m "client_id=<managed-identity-client-id>" -t

# Use a service principal after securely populating AKV_SKR_* variables.
& $skr -a $maa -k $keyUrl -c sp -r

# Batch JSON format is documented below.
& $skr -a $maa -k $keyUrl -B .\keys.json -H sha256 -G sha256
$LASTEXITCODE
```

For Windows disk/TPM operations, use an **elevated** shell on a disposable
test CVM and retain a separately verified recovery protector. These commands
change a volume's protector configuration or import a machine TPM key:

```powershell
# Replace with the numerical recovery password for the test data volume.
.\AzureAttestSKR.exe -a $maa -k $keyUrl -P -v "\\.\F:" -N "<numerical-recovery-password>"
# Subsequent recovery reads the original settings from ADE metadata.
.\AzureAttestSKR.exe -o -v "\\.\F:"
.\AzureAttestSKR.exe -u -v "\\.\F:"
# Use a unique TPM key name; this persists a machine-scoped key.
.\AzureAttestSKR.exe -a $maa -k $keyUrl -e -i "skr-test-key-unique-name"
```

The disk commands do not format a volume or enable BitLocker; prepare the
test data volume separately. Unlock and numerical-password recovery perform
live attestation and key release again, so the recorded key version, release
policy, endpoint, and credentials must remain usable.

Result values go to stdout; diagnostics go to stderr. Check `$LASTEXITCODE`
immediately after a command (or `$?` in a POSIX shell) and see the structured
exit-code table below. Protect JWTs, unwrapped values, and numerical passwords.
Command-line secrets can appear in process listings and shell history;
examples here are for testing, not a secret-injection mechanism. Keep tracing
disabled when handling real secrets.

**Undocumented Windows API boundary:** `FveApiLib.cpp` contains all native FVE
ABI declarations, dynamic loading, custom protector metadata handling, and
Windows key conversion. It loads only `System32\fveapi.dll`, resolves required
exports at runtime, and fails explicitly if the DLL or any required export is
unavailable. The build does not require private FVE headers or import
libraries. TPM import uses public NCrypt APIs and does not load FVE.

Dynamic loading does not make these FVE APIs documented or supported. The
adapter currently targets the original 64-bit Windows ABI. Windows updates may
change it. Validate protector creation, reading while locked, numerical-password
recovery, and unlock against disposable volumes on every supported Windows
release before production use. Keep an
independently verified recovery protector; the offline tests do not establish
on-disk or hardware compatibility.

The adapter retains the legacy ADE metadata header and description. Older
protectors are interpreted as OAEP/SHA-256 even if their recorded `PaddingAlgorithm`
says otherwise, preserving compatibility with existing protectors.
New protectors record the selected padding, nonce, and credential source, but
never persist access tokens or service-principal secrets. Protectors using `sp`
require those credentials to be available again during recovery.

The SKR transfer-key algorithm is `RSA_AES_KEY_WRAP_256` with SHA-256.

#### Linux Build — Classic vs Portable

The CMake file supports a **`SKR_PORTABLE_DEPLOY`** option (default `OFF`):

| Mode | CMake flag | Behavior |
|------|-----------|----------|
| **Classic** (default) | none | Hardcoded system paths, links jsoncpp. Matches the original main-branch build. |
| **Portable** | `-DSKR_PORTABLE_DEPLOY=ON` | Uses `find_path`/`find_library`, sets `RPATH=$ORIGIN`, drops jsoncpp from the link line. Used by Dockerfiles and `build-linux.sh`. |

### Docker Build (Ubuntu 22.04)

Builds the application inside a Docker container using the pre-built `azguestattestation1` .deb package. Build time is ~2 minutes.

```sh
# From repo root:
docker build -t azureattest-skr -f cvm-securekey-release-app/Dockerfile .

# Extract the binaries:
docker create --name skr-build azureattest-skr /bin/false
docker cp skr-build:/out/ .
docker rm skr-build
```

Output is a flat deploy directory:
```
out/AzureAttestSKR                  # executable (RPATH=$ORIGIN)
out/libazguestattestation.so.1      # attestation library (RUNPATH stripped)
```

### Docker Build (Azure Linux 3.0)

Builds the attestation library from source (Azure Linux has no pre-built .deb). System OpenSSL/curl/tpm2-tss packages are symlinked into the paths the attestation library's CMake expects.

```sh
docker build -t azureattest-skr-azl \
    -f cvm-securekey-release-app/Dockerfile.azurelinux .
```

### Runtime Dependencies (target machine)

| Distro | Packages |
|--------|----------|
| Ubuntu 22.04+ | `libcurl4 libssl3 libtss2-esys-3.0.2-0` |
| RHEL 9+ | `openssl-libs libcurl tpm2-tss` |
| Azure Linux 3.0+ | `curl-libs openssl-libs tpm2-tss libgcrypt` |

### Batch Key Unwrap (`-B` flag)

Performs **one SKR call** followed by multiple unwrap operations. Accepts input from a file, stdin (`-`), or inline JSON.

```sh
# From a JSON file
sudo ./AzureAttestSKR -a <attestation-url> -k <kek-url> -c imds -B keys.json

# From stdin
cat keys.json | sudo ./AzureAttestSKR -a <attestation-url> -k <kek-url> -c imds -B -

# Inline JSON
sudo ./AzureAttestSKR -a <attestation-url> -k <kek-url> -c imds \
    -B '{"keys":[{"id":"label1","wrapped":"base64..."}]}'
```

**Input format** (`id` is a caller-chosen label for correlating results — it is not a key vault reference):
```json
{
  "keys": [
    { "id": "label1", "wrapped": "base64-encoded-ciphertext" },
    { "id": "label2", "wrapped": "base64-encoded-ciphertext" }
  ]
}
```

**Output format** (stdout):
```json
{
  "results": [
    { "id": "label1", "unwrapped": "plaintext-key" },
    { "id": "label2", "unwrapped": "plaintext-key" }
  ]
}
```

### OAEP / MGF1 Hash Algorithm Options

For unwrap operations (`-u` and `-B`), the OAEP and MGF1 hash algorithms can be specified:

- `-H <hash>` — OAEP hash algorithm: `sha256`, `sha384`, `sha512` (default: `sha256`, i.e. RSA-OAEP-256)
- `-G <hash>` — MGF1 hash algorithm (default: same as `-H`)

```sh
# Unwrap with SHA-256 for both OAEP and MGF1 (default — AKV standard)
sudo ./AzureAttestSKR -a <url> -k <kek> -c imds -s <wrapped> -u
```

### Structured Exit Codes

The application returns structured exit codes for programmatic callers:

| Code | Constant | Meaning |
|------|----------|---------|
| 0 | `EXIT_OK` | Success |
| 1 | `EXIT_USAGE` | Bad CLI arguments |
| 2 | `EXIT_ATTEST_FAIL` | MAA attestation failed |
| 3 | `EXIT_AUTH_FAIL` | IMDS / AAD token acquisition failed |
| 4 | `EXIT_SKR_FAIL` | AKV/MHSM SKR HTTP error (policy, 403, key not found) |
| 5 | `EXIT_CRYPTO_FAIL` | OpenSSL error (decrypt, parse, unwrap) |
| 6 | `EXIT_NETWORK_FAIL` | curl/WinHTTP transport failure |

### Cross-Distro SSL CA Bundle Fix

On non-Ubuntu distros (RHEL, Fedora, SUSE, Alpine), the attestation library's hardcoded CA path (`/etc/ssl/certs/ca-certificates.crt`) does not exist, causing HTTPS failures. The application now auto-creates a `curl-ca-bundle.crt` symlink in the current working directory pointing to the distro's actual CA bundle at startup.

### Stdout / Stderr Separation

All diagnostic and trace output is written to **stderr**. Only the final result (plaintext key, JSON) is written to **stdout**, enabling clean piping:

```sh
# Pipe unwrapped key directly to another tool
sudo ./AzureAttestSKR -a <url> -k <kek> -c imds -s <wrapped> -u 2>/dev/null | my-consumer
```

  Example:

  ```sh
  sudo ./AzureAttestSKR -a "https://sharedweu.weu.attest.azure.net" -k "https://mykv.vault.azure.net/keys/mykey/version_GUID" -c "sp" -s "<copy_base64_from_previous_run>" -u
  ```

## Debugging

To enable debug trace output, set the `SKR_TRACE_ON` environment variable at runtime. Use `-E` with `sudo` to preserve the environment variable (if using Service Principle environment vars).

```sh
# Level 1: partial redaction where implemented; may still expose secrets
sudo SKR_TRACE_ON=1 ./AzureAttestSKR -a "https://sharedweu.weu.attest.azure.net" -k "https://mykv.vault.azure.net/keys/mykey/version_GUID" -s mysecretkey123 -w

# Level 2: unredacted trace output
sudo  SKR_TRACE_ON=2 ./AzureAttestSKR -a "https://sharedweu.weu.attest.azure.net" -k "https://mykv.vault.azure.net/keys/mykey/version_GUID" -s mysecretkey123 -w
```
