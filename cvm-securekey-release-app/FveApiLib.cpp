// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "AttestationUtil.h"

#ifdef _WIN32
#include <ncrypt.h>
#include <nlohmann/json.hpp>
#include <cstddef>
#include <cstring>
#include <limits>
#include <memory>
#include <sstream>
#include <type_traits>

namespace
{
using json = nlohmann::json;
constexpr wchar_t ProtectorDescription[] = L"Azure Data Disk Encryption: PubKey Protector";

// Undocumented native ABI. Keep these declarations local; the Windows SDK
// does not define this interface. Verified against the original x64 consumer.
namespace abi
{
struct ElementHeader
{
    ULONG size, version, flags, type;
};
template<class T> struct Element
{
    ElementHeader header;
    T data;
};
struct PublicKey
{
    BCRYPT_KEY_HANDLE key;
    ULONG blobSize;
    BYTE *blob;
};
struct PrivateKey
{
    NCRYPT_KEY_HANDLE key;
    HCRYPTPROV provider;
    HCRYPTKEY legacyKey;
    DWORD keySpec;
};
struct PublicKeyInfo
{
    ULONG keySize, keyOffset, blobSize, blobOffset;
};
struct AuthInfo
{
    ULONG size, version, flags, count;
    ElementHeader **elements;
    const wchar_t *description;
    FILETIME creationTime;
    GUID identifier;
};
struct MetadataHeader
{
    ULONG signature, size, flags, length;
};
constexpr ULONG MetadataSignature = 0x6E697367;
constexpr ULONG PublicKeyType = 5, PrivateKeyType = 6, PublicKeyInfoType = 7;
constexpr ULONG IdentitySet = 1, UsesPublicKey = 0x00200000, UsesPrivateKey = 0x00400000;
static_assert(sizeof(void *) == 8, "The FVE compatibility ABI requires 64-bit Windows");
static_assert(sizeof(AuthInfo) == 56 && offsetof(AuthInfo, identifier) == 40, "FVE auth ABI");
static_assert(sizeof(Element<PublicKey>) == 40 && sizeof(Element<PrivateKey>) == 48, "FVE key ABI");
static_assert(sizeof(MetadataHeader) == 16 && sizeof(PublicKeyInfo) == 16, "FVE metadata ABI");
}

void check(HRESULT result, const char *operation, int code = EXIT_CRYPTO_FAIL)
{
    if (FAILED(result))
    {
        std::ostringstream message;
        message << operation << " failed: 0x" << std::hex << static_cast<unsigned long>(result);
        throw skr_error(code, message.str());
    }
}

std::wstring wide(const std::string &value)
{
    if (value.empty() || value.find('\0') != std::string::npos ||
        value.size() > static_cast<size_t>(std::numeric_limits<int>::max()))
        throw skr_error(EXIT_USAGE, "Expected a nonempty UTF-8 volume path or key identifier");
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                        static_cast<int>(value.size()), nullptr, 0);
    if (size == 0)
        throw skr_error(EXIT_USAGE, "Invalid UTF-8 volume path or key identifier");
    std::wstring result(size, L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), &result[0], size))
        throw skr_error(EXIT_USAGE, "Failed to convert volume path or key identifier");
    return result;
}

struct ModuleDeleter
{
    void operator()(HMODULE module) const { FreeLibrary(module); }
};

class FveApi
{
    std::unique_ptr<std::remove_pointer_t<HMODULE>, ModuleDeleter> module{
        LoadLibraryExW(L"fveapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)};

    template<class T> T bind(const char *name)
    {
        const auto address = GetProcAddress(module.get(), name);
        if (!address)
            throw skr_error(EXIT_CRYPTO_FAIL, std::string("Required undocumented FVE export is unavailable: ") + name);
        return reinterpret_cast<T>(address);
    }

public:
    using Open = HRESULT (WINAPI *)(PCWSTR, BOOL, HANDLE *);
    using Close = HRESULT (WINAPI *)(HANDLE);
    using Guids = HRESULT (WINAPI *)(HANDLE, GUID *, UINT, UINT *);
    using Information = HRESULT (WINAPI *)(HANDLE, abi::AuthInfo *, SIZE_T, SIZE_T *);
    using AllowExport = HRESULT (WINAPI *)(BOOL);
    using Add = HRESULT (WINAPI *)(HANDLE, const abi::AuthInfo *, GUID *);
    using Commit = HRESULT (WINAPI *)(HANDLE);
    using Unlock = HRESULT (WINAPI *)(HANDLE, const abi::AuthInfo *);
    Open open;
    Close close;
    Guids guids;
    Information information;
    AllowExport allowExport;
    Add add;
    Commit commit;
    Unlock unlock;

    FveApi()
    {
        if (!module)
            throw skr_error(EXIT_CRYPTO_FAIL, "Cannot load System32\\fveapi.dll: " + std::to_string(GetLastError()));
        open = bind<Open>("FveOpenVolumeW");
        close = bind<Close>("FveCloseHandle");
        guids = bind<Guids>("FveGetAuthMethodGuids");
        information = bind<Information>("FveGetAuthMethodInformation");
        allowExport = bind<AllowExport>("FveSetAllowKeyExport");
        add = bind<Add>("FveAddAuthMethodInformation");
        commit = bind<Commit>("FveCommitChanges");
        unlock = bind<Unlock>("FveUnlockVolume");
    }
};

FveApi &api()
{
    static FveApi instance;
    return instance;
}

class Volume
{
    HANDLE handle = nullptr;
public:
    explicit Volume(const std::string &path, bool write)
    {
        check(api().open(wide(path).c_str(), write, &handle), "FveOpenVolumeW");
    }
    Volume(const Volume &) = delete;
    Volume &operator=(const Volume &) = delete;
    HANDLE get() const { return handle; }
    void close()
    {
        const auto current = handle;
        handle = nullptr;
        check(api().close(current), "FveCloseHandle");
    }
    ~Volume()
    {
        if (handle)
        {
            const HRESULT result = api().close(handle);
            if (FAILED(result))
                fprintf(stderr, "FveCloseHandle during cleanup failed: 0x%08lx\n",
                        static_cast<unsigned long>(result));
        }
    }
};

struct SecretBytes
{
    std::vector<BYTE> bytes;
    ~SecretBytes() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

struct CngKey
{
    BCRYPT_KEY_HANDLE key = nullptr;
    ~CngKey() { if (key) BCryptDestroyKey(key); }
};
struct StorageHandle
{
    NCRYPT_HANDLE handle = 0;
    ~StorageHandle() { if (handle) NCryptFreeObject(handle); }
};

SecretBytes rsaBlob(EVP_PKEY *key, bool privateKey)
{
    if (!key || EVP_PKEY_base_id(key) != EVP_PKEY_RSA)
        throw skr_error(EXIT_CRYPTO_FAIL, "Windows disk/TPM operations require an RSA key");
    const char *names[] = {"n", "e", "rsa-factor1", "rsa-factor2"};
    std::unique_ptr<BIGNUM, decltype(&BN_clear_free)> values[] = {
        {nullptr, BN_clear_free}, {nullptr, BN_clear_free},
        {nullptr, BN_clear_free}, {nullptr, BN_clear_free}};
    const size_t count = privateKey ? 4 : 2;
    for (size_t i = 0; i < count; ++i)
    {
        BIGNUM *value = nullptr;
        const int result = EVP_PKEY_get_bn_param(key, names[i], &value);
        values[i].reset(value);
        if (result != 1 || !value || BN_is_zero(value))
            throw skr_error(EXIT_CRYPTO_FAIL, "Cannot export RSA key component");
    }
    const ULONG modulus = static_cast<ULONG>(BN_num_bytes(values[0].get()));
    const ULONG exponent = static_cast<ULONG>(BN_num_bytes(values[1].get()));
    const ULONG prime1 = privateKey ? static_cast<ULONG>(BN_num_bytes(values[2].get())) : 0;
    const ULONG prime2 = privateKey ? static_cast<ULONG>(BN_num_bytes(values[3].get())) : 0;
    const BCRYPT_RSAKEY_BLOB header{static_cast<ULONG>(privateKey ? BCRYPT_RSAPRIVATE_MAGIC : BCRYPT_RSAPUBLIC_MAGIC),
        static_cast<ULONG>(BN_num_bits(values[0].get())), exponent, modulus, prime1, prime2};
    SecretBytes result;
    result.bytes.resize(sizeof(header) + exponent + modulus + prime1 + prime2);
    memcpy(result.bytes.data(), &header, sizeof(header));
    BYTE *out = result.bytes.data() + sizeof(header);
    for (const size_t index : {size_t(1), size_t(0), size_t(2), size_t(3)})
    {
        if (index >= count)
            continue;
        const int length = BN_num_bytes(values[index].get());
        if (BN_bn2binpad(values[index].get(), out, length) != length)
            throw skr_error(EXIT_CRYPTO_FAIL, "Cannot serialize RSA key component");
        out += length;
    }
    return result;
}

void importStorageKey(EVP_PKEY *key, LPCWSTR providerName, LPCWSTR name,
                       StorageHandle &provider, StorageHandle &output)
{
    auto blob = rsaBlob(key, true);
    check(NCryptOpenStorageProvider(&provider.handle, providerName, 0), "NCryptOpenStorageProvider");
    NCryptBuffer argument{};
    NCryptBufferDesc arguments{NCRYPTBUFFER_VERSION, 1, &argument};
    if (name)
    {
        argument.BufferType = NCRYPTBUFFER_PKCS_KEY_NAME;
        argument.cbBuffer = static_cast<ULONG>((wcslen(name) + 1) * sizeof(wchar_t));
        argument.pvBuffer = const_cast<wchar_t *>(name);
    }
    check(NCryptImportKey(provider.handle, 0, BCRYPT_RSAPRIVATE_BLOB, name ? &arguments : nullptr,
                         &output.handle, blob.bytes.data(), static_cast<DWORD>(blob.bytes.size()),
                         NCRYPT_SILENT_FLAG | (name ? NCRYPT_MACHINE_KEY_FLAG : 0)), "NCryptImportKey");
}

bool inBuffer(const std::vector<BYTE> &buffer, const void *pointer, size_t length)
{
    const auto start = reinterpret_cast<uintptr_t>(buffer.data());
    const auto address = reinterpret_cast<uintptr_t>(pointer);
    return address >= start && address - start <= buffer.size() &&
        length <= buffer.size() - static_cast<size_t>(address - start);
}

json decodeMetadata(const BYTE *blob, size_t size)
{
    if (size < sizeof(abi::MetadataHeader))
        throw skr_error(EXIT_CRYPTO_FAIL, "Truncated ADE metadata header");
    abi::MetadataHeader header{};
    memcpy(&header, blob, sizeof(header));
    if (header.signature != abi::MetadataSignature || header.size > size ||
        header.size < sizeof(header) || header.length > header.size - sizeof(header))
        throw skr_error(EXIT_CRYPTO_FAIL, "Invalid ADE metadata header");
    const char *text = reinterpret_cast<const char *>(blob + sizeof(header));
    size_t length = header.length;
    while (length && (text[length - 1] == '\0' || text[length - 1] == '\n'))
        --length;
    try
    {
        json result = json::parse(text, text + length);
        if (result.at("Type") != "Azure_Disk_Encryption" || result.at("Version") != "1.0")
            throw skr_error(EXIT_CRYPTO_FAIL, "Unsupported ADE protector metadata");
        for (const char *field : {"KeyEncryptionKeyUrl", "ManagedIdentity", "AttestationUrl",
                                  "NumericalPasswordWrapped", "PaddingAlgorithm"})
        {
            if (!result.at(field).is_string())
                throw skr_error(EXIT_CRYPTO_FAIL, std::string("Invalid ADE metadata field: ") + field);
        }
        const auto credentials = result.value("CredentialSource", "imds");
        if (credentials != "imds" && credentials != "sp")
            throw skr_error(EXIT_CRYPTO_FAIL, "Invalid ADE credential source");
        return result;
    }
    catch (const json::exception &error)
    {
        throw skr_error(EXIT_CRYPTO_FAIL, std::string("Malformed ADE protector metadata: ") + error.what());
    }
}

json readMetadata(Volume &volume)
{
    UINT count = 0;
    check(api().guids(volume.get(), nullptr, 0, &count), "FveGetAuthMethodGuids");
    std::vector<GUID> identifiers(count);
    if (count)
        check(api().guids(volume.get(), identifiers.data(), count, &count), "FveGetAuthMethodGuids");
    if (count > identifiers.size())
        throw skr_error(EXIT_CRYPTO_FAIL, "FVE returned an invalid protector count");
    check(api().allowExport(TRUE), "FveSetAllowKeyExport");
    for (UINT i = 0; i < count; ++i)
    {
        abi::AuthInfo request{};
        request.size = sizeof(request);
        request.version = 1;
        request.flags = abi::IdentitySet;
        request.identifier = identifiers[i];
        SIZE_T required = 0;
        const HRESULT probe = api().information(volume.get(), &request, sizeof(request), &required);
        if (FAILED(probe) && HRESULT_CODE(probe) != ERROR_INSUFFICIENT_BUFFER)
            check(probe, "FveGetAuthMethodInformation");
        if (required < sizeof(request) || required > 1024 * 1024)
            throw skr_error(EXIT_CRYPTO_FAIL, "FVE returned an invalid protector information size");
        std::vector<BYTE> buffer(required);
        auto *info = reinterpret_cast<abi::AuthInfo *>(buffer.data());
        *info = {};
        info->size = sizeof(*info);
        info->version = 1;
        info->flags = abi::IdentitySet;
        info->identifier = identifiers[i];
        check(api().information(volume.get(), info, buffer.size(), &required), "FveGetAuthMethodInformation");
        if (required > buffer.size() ||
            !inBuffer(buffer, info->description, sizeof(ProtectorDescription)))
            continue;
        if (memcmp(info->description, ProtectorDescription, sizeof(ProtectorDescription)) != 0)
            continue;
        if (info->count > buffer.size() / sizeof(void *) ||
            !inBuffer(buffer, info->elements, info->count * sizeof(void *)))
            throw skr_error(EXIT_CRYPTO_FAIL, "Invalid FVE protector element array");
        for (ULONG j = 0; j < info->count; ++j)
        {
            const auto *element = info->elements[j];
            if (!inBuffer(buffer, element, sizeof(abi::ElementHeader)))
                throw skr_error(EXIT_CRYPTO_FAIL, "Invalid FVE protector element");
            if (element->type != abi::PublicKeyInfoType)
                continue;
            if (element->size < sizeof(abi::Element<abi::PublicKeyInfo>) ||
                !inBuffer(buffer, element, element->size))
                throw skr_error(EXIT_CRYPTO_FAIL, "Invalid FVE public-key element size");
            abi::PublicKeyInfo keyInfo{};
            const BYTE *data = reinterpret_cast<const BYTE *>(element) + sizeof(*element);
            memcpy(&keyInfo, data, sizeof(keyInfo));
            const size_t available = buffer.size() - static_cast<size_t>(data - buffer.data());
            if (keyInfo.blobOffset < sizeof(keyInfo) || keyInfo.blobOffset > available ||
                keyInfo.blobSize > available - keyInfo.blobOffset ||
                keyInfo.blobSize < sizeof(abi::MetadataHeader))
                throw skr_error(EXIT_CRYPTO_FAIL, "Invalid FVE metadata bounds");
            return decodeMetadata(data + keyInfo.blobOffset, keyInfo.blobSize);
        }
    }
    throw skr_error(EXIT_CRYPTO_FAIL, "No ADE public-key protector metadata found on the volume");
}

struct SettingsGuard
{
    std::string identity = Util::get_managed_identity();
    std::string padding = Util::get_padding_algorithm();
    SettingsGuard() { Util::set_managed_identity(identity); }
    ~SettingsGuard()
    {
        Util::set_managed_identity(identity);
        Util::set_padding_algorithm(padding);
    }
};

using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
Key releaseKey(const std::string &endpoint, const std::string &nonce,
               const std::string &url, const Util::AkvCredentialSource &credentials)
{
    EVP_PKEY *key = nullptr;
    if (!Util::doSKR(endpoint, nonce, url, &key, credentials))
        throw skr_error(EXIT_SKR_FAIL, "Failed to release the disk/TPM key");
    return Key(key, EVP_PKEY_free);
}
}

void Util::AddPublicProtectorDataVolume(const std::string &attestation_url,
                                        const std::string &nonce,
                                        const std::string &volume,
                                        const std::string &key_url,
                                        const std::string &numerical_password,
                                        const AkvCredentialSource &credential_source)
{
    // Load and validate every required export before attesting or changing a disk.
    Volume disk(volume, true);
    auto key = releaseKey(attestation_url, nonce, key_url, credential_source);
    json metadata{{"Type", "Azure_Disk_Encryption"}, {"Version", "1.0"},
        {"KeyEncryptionKeyUrl", key_url}, {"ManagedIdentity", get_managed_identity()},
        {"AttestationUrl", attestation_url}, {"Nonce", nonce},
        {"PaddingAlgorithm", get_padding_algorithm()},
        {"CredentialSource", credential_source == AkvCredentialSource::Imds ? "imds" : "sp"},
        {"Note", "This is an important configuration. Please do not edit."}};
    metadata["NumericalPasswordWrapped"] = WrapKey(attestation_url, nonce, numerical_password,
                                                  key_url, credential_source);
    const std::string text = metadata.dump() + "\n";
    if (text.size() > 4096 - sizeof(abi::MetadataHeader) - 1)
        throw skr_error(EXIT_USAGE, "ADE metadata exceeds the legacy 4 KiB limit");
    // Legacy metadata uses a packed header with a one-byte trailing array.
    std::vector<BYTE> blob(sizeof(abi::MetadataHeader) + 1 + text.size());
    const abi::MetadataHeader header{abi::MetadataSignature, static_cast<ULONG>(blob.size()),
                                    0, static_cast<ULONG>(text.size())};
    memcpy(blob.data(), &header, sizeof(header));
    memcpy(blob.data() + sizeof(header), text.data(), text.size());
    auto publicBlob = rsaBlob(key.get(), false);
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    const NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_RSA_ALGORITHM, nullptr, 0);
    if (status < 0)
        check(static_cast<HRESULT>(status), "BCryptOpenAlgorithmProvider");
    CngKey publicKey;
    const NTSTATUS imported = BCryptImportKeyPair(algorithm, nullptr, BCRYPT_RSAPUBLIC_BLOB, &publicKey.key,
        publicBlob.bytes.data(), static_cast<ULONG>(publicBlob.bytes.size()), 0);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (imported < 0)
        check(static_cast<HRESULT>(imported), "BCryptImportKeyPair");
    abi::Element<abi::PublicKey> element{{sizeof(element), 1, 1, abi::PublicKeyType},
        {publicKey.key, static_cast<ULONG>(blob.size()), blob.data()}};
    abi::ElementHeader *elements[] = {&element.header};
    abi::AuthInfo info{};
    info.size = sizeof(info);
    info.version = 1;
    info.flags = abi::UsesPublicKey;
    info.count = 1;
    info.elements = elements;
    info.description = ProtectorDescription;
    GUID identifier{};
    check(api().add(disk.get(), &info, &identifier), "FveAddAuthMethodInformation");
    check(api().commit(disk.get()), "FveCommitChanges");
    disk.close();
}

void Util::UnlockDataVolume(const std::string &volume)
{
    Volume disk(volume, true);
    const json metadata = readMetadata(disk);
    SettingsGuard restore;
    set_managed_identity(metadata.at("ManagedIdentity").get<std::string>());
    auto key = releaseKey(metadata.at("AttestationUrl").get<std::string>(),
        metadata.value("Nonce", ""), metadata.at("KeyEncryptionKeyUrl").get<std::string>(),
        metadata.value("CredentialSource", "imds") == "sp"
            ? AkvCredentialSource::EnvServicePrincipal : AkvCredentialSource::Imds);
    StorageHandle provider, privateKey;
    importStorageKey(key.get(), MS_KEY_STORAGE_PROVIDER, nullptr, provider, privateKey);
    abi::Element<abi::PrivateKey> element{{sizeof(element), 1, 1, abi::PrivateKeyType},
        {privateKey.handle, 0, 0, 0}};
    abi::ElementHeader *elements[] = {&element.header};
    abi::AuthInfo info{};
    info.size = sizeof(info);
    info.version = 1;
    info.flags = abi::UsesPrivateKey;
    info.count = 1;
    info.elements = elements;
    check(api().unlock(disk.get(), &info), "FveUnlockVolume");
    disk.close();
}

std::string Util::UnwrapNumericalPassword(const std::string &volume)
{
    Volume disk(volume, false);
    const json metadata = readMetadata(disk);
    disk.close();
    SettingsGuard restore;
    set_managed_identity(metadata.at("ManagedIdentity").get<std::string>());
    // The original implementation recorded -p but always used OAEP/SHA-256.
    // Honor padding only on newly written protectors carrying CredentialSource.
    set_padding_algorithm(metadata.contains("CredentialSource")
        ? metadata.at("PaddingAlgorithm").get<std::string>() : "RSA-OAEP");
    return UnwrapKey(metadata.at("AttestationUrl").get<std::string>(), metadata.value("Nonce", ""),
        metadata.at("NumericalPasswordWrapped").get<std::string>(),
        metadata.at("KeyEncryptionKeyUrl").get<std::string>(),
        metadata.value("CredentialSource", "imds") == "sp"
            ? AkvCredentialSource::EnvServicePrincipal : AkvCredentialSource::Imds);
}

void Util::EscrowKey(const std::string &attestation_url, const std::string &nonce,
                     const std::string &key_url, const std::string &identifier,
                     const AkvCredentialSource &credential_source)
{
    const auto name = wide(identifier);
    auto key = releaseKey(attestation_url, nonce, key_url, credential_source);
    StorageHandle provider, imported;
    // Do not overwrite an existing TPM key with the same name.
    importStorageKey(key.get(), MS_PLATFORM_CRYPTO_PROVIDER, name.c_str(), provider, imported);
}
#endif
