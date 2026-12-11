// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "AttestationUtil.h"
#include <gtest/gtest.h>
#include <openssl/rsa.h>
#include <array>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>

#ifdef _WIN32
// Exercise the private adapter without making its undocumented ABI public.
#include "FveApiLib.cpp"
#endif

std::string getResourceUrl(const std::string &, bool);
int rsa_encrypt(EVP_PKEY *, const PBYTE, size_t, PBYTE *, size_t *);
int rsa_decrypt(EVP_PKEY *, const PBYTE, size_t, PBYTE *, size_t *, const EVP_MD *, const EVP_MD *);

namespace
{
template<class F> void expectError(F action, int code)
{
    try
    {
        action();
        FAIL() << "Expected skr_error";
    }
    catch (const skr_error &error)
    {
        EXPECT_EQ(error.exit_code, code);
        EXPECT_STRNE(error.what(), "");
    }
}

int setEnvironment(const char *name, const char *value)
{
#ifdef _WIN32
    return _putenv_s(name, value ? value : "");
#else
    return value ? setenv(name, value, 1) : unsetenv(name);
#endif
}

std::optional<std::string> readEnvironment(const char *name)
{
#ifdef _WIN32
    char *value = nullptr;
    size_t size = 0;
    const int result = _dupenv_s(&value, &size, name);
    std::unique_ptr<char, decltype(&std::free)> guard(value, std::free);
    if (result != 0)
        throw std::runtime_error("Cannot snapshot identity environment variable");
#else
    const char *value = std::getenv(name);
#endif
    return value ? std::optional<std::string>(value) : std::nullopt;
}

class SkrTest : public testing::Test
{
    const std::array<const char *, 3> names{
        "IMDS_CLIENT_ID", "IMDS_OBJECT_ID", "IMDS_MSI_RES_ID"};
    std::array<std::optional<std::string>, 3> environment;

protected:
    void SetUp() override
    {
        for (size_t i = 0; i < names.size(); ++i)
            environment[i] = readEnvironment(names[i]);
        for (const char *name : names)
            ASSERT_EQ(setEnvironment(name, nullptr), 0);
        Util::set_managed_identity("");
        Util::set_padding_algorithm("RSA-OAEP");
    }

    void TearDown() override
    {
        Util::set_managed_identity("");
        Util::set_padding_algorithm("RSA-OAEP");
        for (size_t i = 0; i < names.size(); ++i)
            EXPECT_EQ(setEnvironment(names[i], environment[i] ? environment[i]->c_str() : nullptr), 0);
    }
};

class AudienceTest : public SkrTest, public testing::WithParamInterface<const char *> {};

TEST_P(AudienceTest, ImdsUsesCloudAndServiceAudience)
{
    const std::string suffix = GetParam();
    EXPECT_EQ(getResourceUrl("https://example." + suffix + "/keys/key/version", true),
              "https://" + suffix);
}

TEST_P(AudienceTest, ServicePrincipalUsesDefaultScope)
{
    const std::string suffix = GetParam();
    EXPECT_EQ(getResourceUrl("https://example." + suffix + "/keys/key/version", false),
              "https://" + suffix + "/.default");
}

INSTANTIATE_TEST_SUITE_P(SovereignClouds, AudienceTest, testing::Values(
    "vault.azure.net", "managedhsm.azure.net", "vault.azure.cn", "managedhsm.azure.cn",
    "vault.usgovcloudapi.net", "managedhsm.usgovcloudapi.net"));

TEST_F(SkrTest, AudienceIgnoresHostnameCaseAndUrlPath)
{
    EXPECT_EQ(getResourceUrl("https://EXAMPLE.VAULT.AZURE.CN", true), "https://vault.azure.cn");
    EXPECT_EQ(getResourceUrl("https://example.managedhsm.azure.net?api-version=7.3", true),
              "https://managedhsm.azure.net");
}

TEST_F(SkrTest, AudienceRejectsSpoofedOrUnsupportedHosts)
{
    for (const char *url : {
        "", "http://example.vault.azure.net/keys/key",
        "https://example.vault.azure.net.evil/keys/key",
        "https://evil/keys/vault.azure.net", "https://evil?vault.azure.net",
        "https://evil#example.vault.azure.net",
        "https://user@example.vault.azure.net/keys/key",
        "https://example.vault.azure.net@evil/keys/key",
        "https://example.vault.azure.net:443/keys/key",
        "https://vault.azure.net/keys/key", "https://notvault.azure.net/keys/key"})
    {
        SCOPED_TRACE(url);
        expectError([&] { getResourceUrl(url, true); }, EXIT_USAGE);
        expectError([&] { getResourceUrl(url, false); }, EXIT_USAGE);
    }
}

TEST_F(SkrTest, IdentityDefaultsToSystemAssigned)
{
    EXPECT_TRUE(Util::get_managed_identity().empty());
}

TEST_F(SkrTest, EnvironmentIdentityUsesClientThenObjectThenResourceId)
{
    ASSERT_EQ(setEnvironment("IMDS_MSI_RES_ID", "/subscriptions/test/identities/resource"), 0);
    EXPECT_EQ(Util::get_managed_identity(), "/subscriptions/test/identities/resource");
    ASSERT_EQ(setEnvironment("IMDS_OBJECT_ID", "object"), 0);
    EXPECT_EQ(Util::get_managed_identity(), "object_id=object");
    ASSERT_EQ(setEnvironment("IMDS_CLIENT_ID", "client"), 0);
    EXPECT_EQ(Util::get_managed_identity(), "client_id=client");
    ASSERT_EQ(setEnvironment("IMDS_CLIENT_ID", ""), 0);
    EXPECT_EQ(Util::get_managed_identity(), "object_id=object");
    ASSERT_EQ(setEnvironment("IMDS_OBJECT_ID", ""), 0);
    EXPECT_EQ(Util::get_managed_identity(), "/subscriptions/test/identities/resource");
}

TEST_F(SkrTest, ExplicitIdentityOverridesEnvironmentAndClearingRestoresFallback)
{
    ASSERT_EQ(setEnvironment("IMDS_CLIENT_ID", "environment"), 0);
    for (const char *identity : {"client_id=explicit", "object_id=explicit",
        "/subscriptions/test/resourceGroups/group/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id"})
    {
        SCOPED_TRACE(identity);
        Util::set_managed_identity(identity);
        EXPECT_EQ(Util::get_managed_identity(), identity);
    }
    Util::set_managed_identity("");
    EXPECT_EQ(Util::get_managed_identity(), "client_id=environment");
}

TEST_F(SkrTest, InvalidIdentityDoesNotReplacePreviousSelection)
{
    Util::set_managed_identity("client_id=original");
    for (const char *identity : {"client_id=", "object_id=", "unknown=test", "bare-guid"})
    {
        SCOPED_TRACE(identity);
        expectError([&] { Util::set_managed_identity(identity); }, EXIT_USAGE);
        EXPECT_EQ(Util::get_managed_identity(), "client_id=original");
    }
}

TEST_F(SkrTest, PaddingNamesAreCaseInsensitiveAndInvalidSelectionPreservesState)
{
    Util::set_padding_algorithm("rsa1.5");
    EXPECT_EQ(Util::get_padding_algorithm(), "RSA1.5");
    expectError([] { Util::set_padding_algorithm("RSA-PSS"); }, EXIT_USAGE);
    EXPECT_EQ(Util::get_padding_algorithm(), "RSA1.5");
    Util::set_padding_algorithm("rsa-oaep");
    EXPECT_EQ(Util::get_padding_algorithm(), "RSA-OAEP");
}

TEST_F(SkrTest, Base64PreservesBinaryDataAndTrailingZeroes)
{
    for (const std::vector<BYTE> bytes : {std::vector<BYTE>{}, {0}, {0, 0}, {0, 0, 0},
                                        {0xfb, 0xff, 0, 0}, {'t', 'e', 's', 't', 0, 0}})
    {
        EXPECT_EQ(Util::base64_to_binary(Util::binary_to_base64(bytes)), bytes);
        EXPECT_EQ(Util::base64url_to_binary(Util::binary_to_base64url(bytes)), bytes);
    }
    EXPECT_EQ(Util::binary_to_base64({0xfb, 0xff, 0}), "+/8A");
    EXPECT_EQ(Util::binary_to_base64url({0xfb, 0xff, 0}), "-_8A");
}

using EvpKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using EvpContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
const std::vector<BYTE> Plaintext{'t', 'e', 's', 't', 0, 0};

struct OpenSslBytes
{
    BYTE *data = nullptr;
    size_t size = 0;
    ~OpenSslBytes() { OPENSSL_free(data); }
};

class RsaTest : public SkrTest
{
protected:
    EvpKey key{nullptr, EVP_PKEY_free};

    void SetUp() override
    {
        SkrTest::SetUp();
        ASSERT_FALSE(HasFatalFailure());
        EvpContext generator(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr), EVP_PKEY_CTX_free);
        ASSERT_NE(generator, nullptr);
        ASSERT_GT(EVP_PKEY_keygen_init(generator.get()), 0);
        ASSERT_GT(EVP_PKEY_CTX_set_rsa_keygen_bits(generator.get(), 2048), 0);
        EVP_PKEY *raw = nullptr;
        const int result = EVP_PKEY_keygen(generator.get(), &raw);
        key.reset(raw);
        ASSERT_GT(result, 0);
    }
};

std::vector<BYTE> applicationEncrypt(EVP_PKEY *key, std::vector<BYTE> input)
{
    OpenSslBytes output;
    if (rsa_encrypt(key, input.data(), input.size(), &output.data, &output.size) != 0)
        throw std::runtime_error("Application RSA encryption failed");
    return {output.data, output.data + output.size};
}

std::vector<BYTE> applicationDecrypt(EVP_PKEY *key, std::vector<BYTE> input,
                                    const EVP_MD *oaep, const EVP_MD *mgf1)
{
    OpenSslBytes output;
    if (rsa_decrypt(key, input.data(), input.size(), &output.data, &output.size, oaep, mgf1) != 0)
        throw std::runtime_error("Application RSA decryption failed");
    return {output.data, output.data + output.size};
}

// Configure OpenSSL independently so a matching bug in both application paths
// cannot make a round-trip test pass with the wrong padding or hash.
std::vector<BYTE> referenceCrypt(EVP_PKEY *key, const std::vector<BYTE> &input,
                                 bool encrypt, int padding,
                                 const EVP_MD *oaep = EVP_sha256(),
                                 const EVP_MD *mgf1 = EVP_sha256())
{
    EvpContext context(EVP_PKEY_CTX_new(key, nullptr), EVP_PKEY_CTX_free);
    if (!context ||
        (encrypt ? EVP_PKEY_encrypt_init(context.get()) : EVP_PKEY_decrypt_init(context.get())) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(context.get(), padding) <= 0)
        throw std::runtime_error("Reference RSA setup failed");
    if (padding == RSA_PKCS1_OAEP_PADDING &&
        (EVP_PKEY_CTX_set_rsa_oaep_md(context.get(), oaep) <= 0 ||
         EVP_PKEY_CTX_set_rsa_mgf1_md(context.get(), mgf1) <= 0))
        throw std::runtime_error("Reference OAEP setup failed");
    const auto crypt = encrypt ? EVP_PKEY_encrypt : EVP_PKEY_decrypt;
    size_t size = 0;
    if (crypt(context.get(), nullptr, &size, input.data(), input.size()) <= 0)
        throw std::runtime_error("Reference RSA size query failed");
    std::vector<BYTE> output(size);
    if (crypt(context.get(), output.data(), &size, input.data(), input.size()) <= 0)
        throw std::runtime_error("Reference RSA operation failed");
    output.resize(size);
    return output;
}

class PaddingInteropTest : public RsaTest, public testing::WithParamInterface<int> {};

TEST_P(PaddingInteropTest, ApplicationEncryptionMatchesIndependentPaddingAndHash)
{
    Util::set_padding_algorithm(GetParam() == RSA_PKCS1_PADDING ? "RSA1.5" : "RSA-OAEP");
    const auto ciphertext = applicationEncrypt(key.get(), Plaintext);
    EXPECT_EQ(ciphertext.size(), 256u);
    EXPECT_EQ(referenceCrypt(key.get(), ciphertext, false, GetParam()), Plaintext);
}

TEST_P(PaddingInteropTest, DecryptsIndependentlyEncryptedCiphertext)
{
    Util::set_padding_algorithm(GetParam() == RSA_PKCS1_PADDING ? "RSA1.5" : "RSA-OAEP");
    const auto ciphertext = referenceCrypt(key.get(), Plaintext, true, GetParam());
    EXPECT_EQ(applicationDecrypt(key.get(), ciphertext, EVP_sha256(), nullptr), Plaintext);
}

INSTANTIATE_TEST_SUITE_P(SupportedPadding, PaddingInteropTest,
                        testing::Values(RSA_PKCS1_OAEP_PADDING, RSA_PKCS1_PADDING));

TEST_F(RsaTest, DecryptSupportsCustomOaepAndMgf1Hashes)
{
    for (const auto *oaep : {EVP_sha256(), EVP_sha384(), EVP_sha512()})
    {
        SCOPED_TRACE(EVP_MD_get0_name(oaep));
        const auto ciphertext = referenceCrypt(key.get(), Plaintext, true,
                                               RSA_PKCS1_OAEP_PADDING, oaep, oaep);
        EXPECT_EQ(applicationDecrypt(key.get(), ciphertext, oaep, nullptr), Plaintext);
        const auto mixed = referenceCrypt(key.get(), Plaintext, true,
                                          RSA_PKCS1_OAEP_PADDING, oaep, EVP_sha512());
        EXPECT_EQ(applicationDecrypt(key.get(), mixed, oaep, EVP_sha512()), Plaintext);
    }
}

#ifdef _WIN32
struct CngAlgorithm
{
    BCRYPT_ALG_HANDLE handle = nullptr;
    ~CngAlgorithm() { if (handle) BCryptCloseAlgorithmProvider(handle, 0); }
};

TEST_F(RsaTest, ConvertedPrivateBlobDecryptsOpenSslOaepCiphertext)
{
    auto blob = rsaBlob(key.get(), true);
    CngAlgorithm algorithm;
    ASSERT_GE(BCryptOpenAlgorithmProvider(&algorithm.handle, BCRYPT_RSA_ALGORITHM, nullptr, 0), 0);
    CngKey imported;
    ASSERT_GE(BCryptImportKeyPair(algorithm.handle, nullptr, BCRYPT_RSAPRIVATE_BLOB,
        &imported.key, blob.bytes.data(), static_cast<ULONG>(blob.bytes.size()), 0), 0);
    auto ciphertext = referenceCrypt(key.get(), Plaintext, true, RSA_PKCS1_OAEP_PADDING);
    BCRYPT_OAEP_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
    std::vector<BYTE> plaintext(256);
    ULONG size = 0;
    ASSERT_GE(BCryptDecrypt(imported.key, ciphertext.data(), static_cast<ULONG>(ciphertext.size()),
        &padding, nullptr, 0, plaintext.data(), static_cast<ULONG>(plaintext.size()),
        &size, BCRYPT_PAD_OAEP), 0);
    plaintext.resize(size);
    EXPECT_EQ(plaintext, Plaintext);
}

TEST_F(RsaTest, ConvertedPublicBlobEncryptsForOpenSslPrivateKey)
{
    auto blob = rsaBlob(key.get(), false);
    CngAlgorithm algorithm;
    ASSERT_GE(BCryptOpenAlgorithmProvider(&algorithm.handle, BCRYPT_RSA_ALGORITHM, nullptr, 0), 0);
    CngKey imported;
    ASSERT_GE(BCryptImportKeyPair(algorithm.handle, nullptr, BCRYPT_RSAPUBLIC_BLOB,
        &imported.key, blob.bytes.data(), static_cast<ULONG>(blob.bytes.size()), 0), 0);
    auto plaintext = Plaintext;
    BCRYPT_OAEP_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
    std::vector<BYTE> ciphertext(256);
    ULONG size = 0;
    ASSERT_GE(BCryptEncrypt(imported.key, plaintext.data(), static_cast<ULONG>(plaintext.size()),
        &padding, nullptr, 0, ciphertext.data(), static_cast<ULONG>(ciphertext.size()),
        &size, BCRYPT_PAD_OAEP), 0);
    ciphertext.resize(size);
    EXPECT_EQ(referenceCrypt(key.get(), ciphertext, false, RSA_PKCS1_OAEP_PADDING), Plaintext);
}

TEST_F(RsaTest, EphemeralSoftwareStorageImportCanDecrypt)
{
    StorageHandle provider, imported;
    importStorageKey(key.get(), MS_KEY_STORAGE_PROVIDER, nullptr, provider, imported);
    auto ciphertext = referenceCrypt(key.get(), Plaintext, true, RSA_PKCS1_OAEP_PADDING);
    BCRYPT_OAEP_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
    std::vector<BYTE> plaintext(256);
    DWORD size = 0;
    ASSERT_EQ(NCryptDecrypt(imported.handle, ciphertext.data(), static_cast<DWORD>(ciphertext.size()),
        &padding, plaintext.data(), static_cast<DWORD>(plaintext.size()), &size,
        NCRYPT_PAD_OAEP_FLAG), ERROR_SUCCESS);
    plaintext.resize(size);
    EXPECT_EQ(plaintext, Plaintext);
}

TEST_F(SkrTest, RsaBlobRejectsMissingOrNonRsaKey)
{
    expectError([] { rsaBlob(nullptr, true); }, EXIT_CRYPTO_FAIL);
    EvpContext generator(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr), EVP_PKEY_CTX_free);
    ASSERT_NE(generator, nullptr);
    ASSERT_GT(EVP_PKEY_keygen_init(generator.get()), 0);
    EVP_PKEY *raw = nullptr;
    const int result = EVP_PKEY_keygen(generator.get(), &raw);
    EvpKey key(raw, EVP_PKEY_free);
    ASSERT_GT(result, 0);
    expectError([&] { rsaBlob(key.get(), false); }, EXIT_CRYPTO_FAIL);
}

TEST_F(RsaTest, PrivateBlobRejectsPublicOnlyRsaKey)
{
    OpenSslBytes encoded;
    const int size = i2d_PUBKEY(key.get(), &encoded.data);
    ASSERT_GT(size, 0);
    const BYTE *cursor = encoded.data;
    EvpKey publicKey(d2i_PUBKEY(nullptr, &cursor, size), EVP_PKEY_free);
    ASSERT_NE(publicKey, nullptr);
    expectError([&] { rsaBlob(publicKey.get(), true); }, EXIT_CRYPTO_FAIL);
}

TEST_F(SkrTest, WideConversionPreservesUtf8AndRejectsInvalidIdentifiers)
{
    EXPECT_EQ(wide("E:\\test-\xc3\xa9"), L"E:\\test-\u00e9");
    for (const auto &value : {std::string{}, std::string("E:\0bad", 6),
                              std::string("\xc3", 1), std::string("\xff", 1)})
        expectError([&] { wide(value); }, EXIT_USAGE);
}

TEST_F(SkrTest, FveBufferBoundsRejectOutOfRangePointersAndLengths)
{
    const std::vector<BYTE> buffer(32);
    EXPECT_TRUE(inBuffer(buffer, buffer.data(), buffer.size()));
    EXPECT_TRUE(inBuffer(buffer, buffer.data() + buffer.size(), 0));
    EXPECT_FALSE(inBuffer(buffer, nullptr, 1));
    EXPECT_FALSE(inBuffer(buffer, buffer.data() + buffer.size(), 1));
    EXPECT_FALSE(inBuffer(buffer, buffer.data() + 1, buffer.size()));
    EXPECT_FALSE(inBuffer(buffer, buffer.data(), std::numeric_limits<size_t>::max()));
}

void writeUint32(std::vector<BYTE> &buffer, size_t offset, ULONG value)
{
    for (size_t i = 0; i < 4; ++i)
        buffer.at(offset + i) = static_cast<BYTE>(value >> (i * 8));
}

std::vector<BYTE> storedMetadata(const std::string &text)
{
    // Independent legacy wire fixture: 16-byte little-endian header, JSON,
    // and the historical trailing byte from FVE_CERT_INFO's one-byte array.
    std::vector<BYTE> stored(16 + text.size() + 1);
    writeUint32(stored, 0, 0x6e697367);
    writeUint32(stored, 4, static_cast<ULONG>(stored.size()));
    writeUint32(stored, 12, static_cast<ULONG>(text.size()));
    std::copy(text.begin(), text.end(), stored.begin() + 16);
    return stored;
}

class MetadataTest : public SkrTest
{
protected:
    json metadata{
        {"Type", "Azure_Disk_Encryption"}, {"Version", "1.0"},
        {"KeyEncryptionKeyUrl", "https://example.vault.azure.net/keys/key/version"},
        {"ManagedIdentity", ""}, {"AttestationUrl", "https://example.attest.azure.net"},
        {"NumericalPasswordWrapped", "dGVzdA=="}, {"PaddingAlgorithm", "RSA1.5"}};

    void expectInvalid(const json &value)
    {
        const auto stored = storedMetadata(value.dump());
        expectError([&] { decodeMetadata(stored.data(), stored.size()); }, EXIT_CRYPTO_FAIL);
    }
};

TEST_F(MetadataTest, LegacyMetadataRetainsFieldsWithoutCredentialSource)
{
    const auto stored = storedMetadata(metadata.dump() + "\n");
    EXPECT_EQ(decodeMetadata(stored.data(), stored.size()), metadata);
}

TEST_F(MetadataTest, CurrentMetadataPreservesNonceIdentityAndCredentialSource)
{
    metadata["ManagedIdentity"] = "object_id=identity";
    metadata["Nonce"] = "request-nonce";
    metadata["PaddingAlgorithm"] = "RSA-OAEP";
    for (const char *credentials : {"imds", "sp"})
    {
        metadata["CredentialSource"] = credentials;
        const auto stored = storedMetadata(metadata.dump());
        EXPECT_EQ(decodeMetadata(stored.data(), stored.size()), metadata);
    }
}

TEST_F(MetadataTest, TrimsLegacyNewlineAndNullTerminators)
{
    const auto stored = storedMetadata(metadata.dump() + std::string("\n\0\0", 3));
    EXPECT_EQ(decodeMetadata(stored.data(), stored.size()), metadata);
}

TEST_F(MetadataTest, RejectsTruncatedAndInconsistentHeaderSizes)
{
    const auto stored = storedMetadata(metadata.dump());
    for (const size_t size : {size_t(0), size_t(15), stored.size() - 1})
    {
        SCOPED_TRACE(size);
        expectError([&] { decodeMetadata(stored.data(), size); }, EXIT_CRYPTO_FAIL);
    }
    for (const ULONG size : {ULONG(0), ULONG(15), static_cast<ULONG>(stored.size() + 1)})
    {
        auto invalid = stored;
        writeUint32(invalid, 4, size);
        expectError([&] { decodeMetadata(invalid.data(), invalid.size()); }, EXIT_CRYPTO_FAIL);
    }
}

TEST_F(MetadataTest, RejectsWrongSignatureAndOversizedJsonLength)
{
    auto stored = storedMetadata(metadata.dump());
    stored[0] ^= 0xff;
    expectError([&] { decodeMetadata(stored.data(), stored.size()); }, EXIT_CRYPTO_FAIL);
    stored = storedMetadata(metadata.dump());
    writeUint32(stored, 12, std::numeric_limits<ULONG>::max());
    expectError([&] { decodeMetadata(stored.data(), stored.size()); }, EXIT_CRYPTO_FAIL);
}

TEST_F(MetadataTest, RejectsMalformedOrNonObjectJson)
{
    for (const char *text : {"", "{", "null", "[]", "\"text\""})
    {
        SCOPED_TRACE(text);
        const auto stored = storedMetadata(text);
        expectError([&] { decodeMetadata(stored.data(), stored.size()); }, EXIT_CRYPTO_FAIL);
    }
}

class MetadataFieldTest : public MetadataTest, public testing::WithParamInterface<const char *> {};

TEST_P(MetadataFieldTest, MissingRequiredFieldIsRejected)
{
    metadata.erase(GetParam());
    expectInvalid(metadata);
}

TEST_P(MetadataFieldTest, NonStringFieldIsRejected)
{
    metadata[GetParam()] = 123;
    expectInvalid(metadata);
}

INSTANTIATE_TEST_SUITE_P(RequiredFields, MetadataFieldTest, testing::Values(
    "Type", "Version", "KeyEncryptionKeyUrl", "ManagedIdentity",
    "AttestationUrl", "NumericalPasswordWrapped", "PaddingAlgorithm"));

TEST_F(MetadataTest, RejectsUnsupportedTypeVersionAndCredentialSource)
{
    auto invalid = metadata;
    invalid["Type"] = "Other_Encryption";
    expectInvalid(invalid);
    invalid = metadata;
    invalid["Version"] = "2.0";
    expectInvalid(invalid);
    for (const json credentials : {json("unknown"), json(123), json(nullptr)})
    {
        invalid = metadata;
        invalid["CredentialSource"] = credentials;
        expectInvalid(invalid);
    }
}

TEST_F(SkrTest, DiskSettingsAreRestoredWhenOperationThrows)
{
    Util::set_managed_identity("object_id=original");
    Util::set_padding_algorithm("RSA1.5");
    expectError([] {
        SettingsGuard guard;
        Util::set_managed_identity("client_id=temporary");
        Util::set_padding_algorithm("RSA-OAEP");
        throw skr_error(EXIT_SKR_FAIL, "Simulated key release failure");
    }, EXIT_SKR_FAIL);
    EXPECT_EQ(Util::get_managed_identity(), "object_id=original");
    EXPECT_EQ(Util::get_padding_algorithm(), "RSA1.5");
}
#endif
}
