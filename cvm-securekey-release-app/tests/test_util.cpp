// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
//
// Unit tests for the pure Util helpers used by AzureAttestSKR. None of these
// touch the TPM, IMDS, MAA, Key Vault or the network.
#include <gtest/gtest.h>
#include <string>
#include <vector>
#include "AttestationUtil.h"

namespace
{
    std::vector<BYTE> Bytes(const std::string &s)
    {
        return std::vector<BYTE>(s.begin(), s.end());
    }

    // RFC 4648 section 10 base64 test vectors.
    struct Base64Vector
    {
        const char *plain;
        const char *encoded;
    };
    const Base64Vector kRfc4648Vectors[] = {
        {"", ""},
        {"f", "Zg=="},
        {"fo", "Zm8="},
        {"foo", "Zm9v"},
        {"foob", "Zm9vYg=="},
        {"fooba", "Zm9vYmE="},
        {"foobar", "Zm9vYmFy"},
    };
}

// binary_to_base64 produces the wrapped symmetric key printed by the wrap (-w) command.
TEST(UtilBase64, EncodeMatchesRfc4648Vectors)
{
    for (const auto &v : kRfc4648Vectors)
    {
        SCOPED_TRACE(v.plain);
        EXPECT_EQ(Util::binary_to_base64(Bytes(v.plain)), v.encoded);
    }
}

// base64_to_binary decodes the wrapped key passed to unwrap (-s) and each batch (-B) entry.
TEST(UtilBase64, DecodeMatchesRfc4648Vectors)
{
    for (const auto &v : kRfc4648Vectors)
    {
        SCOPED_TRACE(v.encoded);
        EXPECT_EQ(Util::base64_to_binary(v.encoded), Bytes(v.plain));
    }
}

// Callers may pass base64 with the '=' padding removed; decoding must give the same bytes.
TEST(UtilBase64, DecodeAcceptsMissingPadding)
{
    EXPECT_EQ(Util::base64_to_binary("Zg"), Bytes("f"));
    EXPECT_EQ(Util::base64_to_binary("Zm8"), Bytes("fo"));
}

// Wrap output must unwrap to the identical bytes for every byte value and every padding case.
TEST(UtilBase64, RoundTripsAllByteValuesForEachPaddingLength)
{
    std::vector<BYTE> all;
    for (int i = 0; i < 256; ++i)
        all.push_back(static_cast<BYTE>(i));

    // Lengths 254, 255 and 256 leave remainders 2, 0 and 1 mod 3, i.e. one, zero and two '='.
    for (size_t len : {254u, 255u, 256u})
    {
        SCOPED_TRACE(len);
        std::vector<BYTE> data(all.begin(), all.begin() + len);
        EXPECT_EQ(Util::base64_to_binary(Util::binary_to_base64(data)), data);
    }
}

// Issue #92: decoding used to strip trailing 0x00 bytes, so an RSA-2048 ciphertext ending
// in 0x00 shrank from 256 to 255 bytes and OAEP decrypt failed.
TEST(UtilBase64, Issue92_KeepsTrailingZeroByteOfRsaCiphertext)
{
    std::vector<BYTE> ciphertext(256, 0xAB);
    ciphertext[255] = 0x00;

    std::vector<BYTE> decoded = Util::base64_to_binary(Util::binary_to_base64(ciphertext));
    EXPECT_EQ(decoded.size(), 256u);
    EXPECT_EQ(decoded, ciphertext);
}

// Issue #92: an input that decodes entirely to zero bytes used to come back empty.
TEST(UtilBase64, Issue92_DecodesAllZeroInputToZeroBytes)
{
    EXPECT_EQ(Util::base64_to_binary("AAAA"), std::vector<BYTE>(3, 0x00));
}

// base64_decode returns text (JWT claims, unwrapped key output), so unlike base64_to_binary
// it intentionally trims trailing NULs.
TEST(UtilBase64, DecodeToStringTrimsTrailingNulsButBinaryDecodeKeepsThem)
{
    EXPECT_EQ(Util::base64_decode("aGVsbG8="), "hello");
    EXPECT_EQ(Util::base64_decode("aGVsbG8A"), "hello");
    EXPECT_EQ(Util::base64_decode("AAAA"), "");

    std::vector<BYTE> withNul = Bytes("hello");
    withNul.push_back(0x00);
    EXPECT_EQ(Util::base64_to_binary("aGVsbG8A"), withNul);
}

// JWT segments use base64url: '-' and '_' instead of '+' and '/', and no padding.
TEST(UtilBase64Url, EncodeUsesUrlSafeAlphabetWithoutPadding)
{
    const std::vector<BYTE> data = {0xFB, 0xFF, 0xBF}; // "+/+/" in standard base64
    EXPECT_EQ(Util::binary_to_base64(data), "+/+/");
    EXPECT_EQ(Util::binary_to_base64url(data), "-_-_");
    EXPECT_EQ(Util::binary_to_base64url(Bytes("f")), "Zg");
}

// The SKR token payload is a base64url JWT segment and must decode with the URL-safe alphabet.
TEST(UtilBase64Url, DecodeAcceptsUrlSafeAlphabetWithoutPadding)
{
    const std::vector<BYTE> data = {0xFB, 0xFF, 0xBF};
    EXPECT_EQ(Util::base64url_to_binary("-_-_"), data);
    EXPECT_EQ(Util::base64url_to_binary("Zg"), Bytes("f"));
}

// SKR key_hsm and ciphertext are decoded through base64url_to_binary, so trailing 0x00
// bytes must survive here too (same failure mode as issue #92).
TEST(UtilBase64Url, RoundTripKeepsTrailingZeroBytes)
{
    const std::vector<BYTE> data = {0x01, 0xFE, 0x00, 0xFF, 0x00};
    EXPECT_EQ(Util::base64url_to_binary(Util::binary_to_base64url(data)), data);
}

// Hex output is lowercase and two digits per byte; decode accepts either case.
// Odd-length or non-hex input has no defined behaviour, so it is deliberately not pinned here.
TEST(UtilHex, RoundTripsLowercaseAndAcceptsUppercase)
{
    const std::vector<BYTE> data = {0x00, 0x0F, 0xA5, 0xFF};
    EXPECT_EQ(Util::binary_to_hex(data), "000fa5ff");
    EXPECT_EQ(Util::hex_to_binary("000fa5ff"), data);
    EXPECT_EQ(Util::hex_to_binary("000FA5FF"), data);
}

// Issue #94: url_encode returned its input unchanged, so the IMDS token request sent
// resource= and msi_res_id= values unescaped.
TEST(UtilUrlEncode, Issue94_ReturnsEscapedStringNotInput)
{
    EXPECT_EQ(Util::url_encode("https://vault.azure.net"), "https%3A%2F%2Fvault.azure.net");
    EXPECT_EQ(Util::url_encode("a b&c=d?e"), "a%20b%26c%3Dd%3Fe");
}

// RFC 3986 unreserved characters must pass through so resource URLs stay readable to IMDS.
TEST(UtilUrlEncode, LeavesUnreservedCharactersUnchanged)
{
    EXPECT_EQ(Util::url_encode("AZaz09-._~"), "AZaz09-._~");
    EXPECT_EQ(Util::url_encode(""), "");
}

// Non-ASCII input (e.g. in a managed identity resource ID) is percent-encoded byte by byte as UTF-8.
TEST(UtilUrlEncode, PercentEncodesUtf8MultiByteCharacters)
{
    EXPECT_EQ(Util::url_encode("\xC3\xA9"), "%C3%A9"); // U+00E9 'e acute'
}

// The SKR release request is POSTed to <key-url>/release with the pinned Key Vault API version.
TEST(UtilGetKeyVaultSKRurl, AppendsReleasePathAndApiVersion)
{
    EXPECT_EQ(Util::GetKeyVaultSKRurl("https://mykv.vault.azure.net/keys/mykey/0123abcd"),
              "https://mykv.vault.azure.net/keys/mykey/0123abcd/release?api-version=7.3");
}

// The SKR response token is split on '.', and the caller rejects anything that is not exactly 3 parts.
TEST(UtilSplitString, SplitsJwtIntoHeaderPayloadAndSignature)
{
    EXPECT_EQ(Util::SplitString("aGVhZA.cGF5bG9hZA.c2ln", '.'),
              (std::vector<std::string>{"aGVhZA", "cGF5bG9hZA", "c2ln"}));
}

// Malformed tokens must not look like 3-part JWTs, so the caller's size check rejects them.
TEST(UtilSplitString, MalformedTokensDoNotYieldThreeParts)
{
    EXPECT_EQ(Util::SplitString("no-delimiter", '.'), (std::vector<std::string>{"no-delimiter"}));
    EXPECT_TRUE(Util::SplitString("", '.').empty());
}

// Empty segments are preserved so an empty payload is reported, not silently shifted.
TEST(UtilSplitString, PreservesEmptyMiddleSegment)
{
    EXPECT_EQ(Util::SplitString("a..c", '.'), (std::vector<std::string>{"a", "", "c"}));
}

// curl calls this for each response chunk; it must append every byte (including NULs)
// and return the byte count, or curl aborts the transfer.
TEST(UtilCurlWriteCallback, AppendsChunksAndReturnsByteCount)
{
    std::string buffer = "ab";
    char chunk[] = {'c', '\0', 'd', 'e'};
    EXPECT_EQ(Util::CurlWriteCallback(chunk, 2, 2, &buffer), 4u);
    EXPECT_EQ(buffer, std::string("abc\0de", 6));
}

// A null buffer returns 0, which tells curl to abort rather than drop the response.
TEST(UtilCurlWriteCallback, ReturnsZeroForNullBuffer)
{
    char chunk[] = {'x'};
    EXPECT_EQ(Util::CurlWriteCallback(chunk, 1, 1, nullptr), 0u);
}

// traceLevel is process-global, so each test restores it to avoid leaking into other tests.
class UtilReductLog : public ::testing::Test
{
protected:
    void SetUp() override { savedLevel = Util::get_trace_level(); }
    void TearDown() override { Util::set_trace_level(savedLevel); }
    int savedLevel = 0;
};

// At trace level 1 (the default), traced tokens and keys are cut to their first 15% so
// secrets are not written to logs in full. 100 characters keeps 15.
TEST_F(UtilReductLog, Level1TruncatesToFirstFifteenPercent)
{
    Util::set_trace_level(1);
    const std::string secret(100, 'x');
    EXPECT_EQ(Util::reduct_log(secret), std::string(15, 'x') + "...");
}

// Messages that mention "error" in any case are logged in full so failures stay diagnosable.
TEST_F(UtilReductLog, Level1KeepsMessagesContainingErrorCaseInsensitive)
{
    Util::set_trace_level(1);
    for (const std::string msg : {"request failed: error 403", "Request failed: ERROR 403", "ErRoR"})
    {
        SCOPED_TRACE(msg);
        EXPECT_EQ(Util::reduct_log(msg), msg);
    }
}

// Empty input stays empty rather than becoming "...".
TEST_F(UtilReductLog, Level1LeavesEmptyStringEmpty)
{
    Util::set_trace_level(1);
    EXPECT_EQ(Util::reduct_log(""), "");
}

// Only level 1 redacts (see Util::traceLevel); any other level logs values in full.
TEST_F(UtilReductLog, OtherLevelsDoNotRedact)
{
    const std::string secret(100, 'x');
    for (int level : {0, 2})
    {
        SCOPED_TRACE(level);
        Util::set_trace_level(level);
        EXPECT_EQ(Util::reduct_log(secret), secret);
    }
}
