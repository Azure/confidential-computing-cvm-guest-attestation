// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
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
}

// ---------------------------------------------------------------------------
// base64
// ---------------------------------------------------------------------------

TEST(UtilBase64, EncodesWithPadding)
{
    EXPECT_EQ(Util::binary_to_base64(Bytes("")), "");
    EXPECT_EQ(Util::binary_to_base64(Bytes("f")), "Zg==");
    EXPECT_EQ(Util::binary_to_base64(Bytes("fo")), "Zm8=");
    EXPECT_EQ(Util::binary_to_base64(Bytes("foo")), "Zm9v");
    EXPECT_EQ(Util::binary_to_base64(Bytes("foobar")), "Zm9vYmFy");
}

TEST(UtilBase64, DecodesWithAndWithoutPadding)
{
    EXPECT_EQ(Util::base64_to_binary("Zg=="), Bytes("f"));
    EXPECT_EQ(Util::base64_to_binary("Zm8="), Bytes("fo"));
    EXPECT_EQ(Util::base64_to_binary("Zm9v"), Bytes("foo"));
    EXPECT_EQ(Util::base64_to_binary("Zg"), Bytes("f"));
    EXPECT_TRUE(Util::base64_to_binary("").empty());
}

TEST(UtilBase64, RoundTripsAllByteValues)
{
    std::vector<BYTE> data;
    for (int i = 0; i < 256; ++i)
        data.push_back(static_cast<BYTE>(i));

    // Exercise every padding length (0, 1 and 2 '=' characters).
    for (size_t len = data.size() - 3; len <= data.size(); ++len)
    {
        std::vector<BYTE> slice(data.begin(), data.begin() + len);
        EXPECT_EQ(Util::base64_to_binary(Util::binary_to_base64(slice)), slice) << "len=" << len;
    }
}

// Regression test for #92: trailing 0x00 bytes are real data and must survive
// decoding (e.g. an RSA-2048 ciphertext that ends in 0x00 must stay 256 bytes).
TEST(UtilBase64, PreservesTrailingNullBytes)
{
    std::vector<BYTE> ciphertext(256, 0xAB);
    ciphertext[254] = 0x00;
    ciphertext[255] = 0x00;

    std::vector<BYTE> decoded = Util::base64_to_binary(Util::binary_to_base64(ciphertext));
    EXPECT_EQ(decoded.size(), 256u);
    EXPECT_EQ(decoded, ciphertext);

    std::vector<BYTE> zeros(3, 0x00);
    EXPECT_EQ(Util::base64_to_binary("AAAA"), zeros);
}

TEST(UtilBase64, DecodeToStringTrimsTrailingNulls)
{
    EXPECT_EQ(Util::base64_decode("aGVsbG8="), "hello");
    EXPECT_EQ(Util::base64_decode("aGVsbG8gd29ybGQ="), "hello world");
}

// ---------------------------------------------------------------------------
// base64url
// ---------------------------------------------------------------------------

TEST(UtilBase64Url, EncodesUrlSafeWithoutPadding)
{
    // 0xFB 0xFF 0xBF encodes to "+/+/" in standard base64.
    std::vector<BYTE> data = {0xFB, 0xFF, 0xBF};
    EXPECT_EQ(Util::binary_to_base64(data), "+/+/");
    EXPECT_EQ(Util::binary_to_base64url(data), "-_-_");

    EXPECT_EQ(Util::binary_to_base64url(Bytes("f")), "Zg");
}

TEST(UtilBase64Url, DecodesUrlSafeAlphabet)
{
    std::vector<BYTE> data = {0xFB, 0xFF, 0xBF};
    EXPECT_EQ(Util::base64url_to_binary("-_-_"), data);
    EXPECT_EQ(Util::base64url_to_binary("Zg"), Bytes("f"));
}

TEST(UtilBase64Url, RoundTripsWithTrailingNull)
{
    std::vector<BYTE> data = {0x01, 0xFE, 0x00, 0xFF, 0x00};
    EXPECT_EQ(Util::base64url_to_binary(Util::binary_to_base64url(data)), data);
}

// ---------------------------------------------------------------------------
// hex
// ---------------------------------------------------------------------------

TEST(UtilHex, RoundTrips)
{
    std::vector<BYTE> data = {0x00, 0x0F, 0xA5, 0xFF};
    EXPECT_EQ(Util::binary_to_hex(data), "000fa5ff");
    EXPECT_EQ(Util::hex_to_binary("000fa5ff"), data);
    EXPECT_EQ(Util::hex_to_binary("000FA5FF"), data);
}

// ---------------------------------------------------------------------------
// url_encode
// ---------------------------------------------------------------------------

// Regression test for #94: url_encode must return the escaped string, not the
// original input.
TEST(UtilUrlEncode, EscapesReservedCharacters)
{
    EXPECT_EQ(Util::url_encode("https://vault.azure.net"), "https%3A%2F%2Fvault.azure.net");
    EXPECT_EQ(Util::url_encode("a b&c=d?e"), "a%20b%26c%3Dd%3Fe");
}

TEST(UtilUrlEncode, LeavesUnreservedCharactersUnchanged)
{
    EXPECT_EQ(Util::url_encode("AZaz09-._~"), "AZaz09-._~");
    EXPECT_EQ(Util::url_encode(""), "");
}

// ---------------------------------------------------------------------------
// reduct_log
// ---------------------------------------------------------------------------

class UtilReductLog : public ::testing::Test
{
protected:
    void SetUp() override { savedLevel = Util::get_trace_level(); }
    void TearDown() override { Util::set_trace_level(savedLevel); }
    int savedLevel = 0;
};

TEST_F(UtilReductLog, TruncatesToFifteenPercent)
{
    Util::set_trace_level(1);
    EXPECT_EQ(Util::reduct_log("abcdefghijklmnopqrst"), "abc...");
}

TEST_F(UtilReductLog, KeepsMessagesContainingError)
{
    Util::set_trace_level(1);
    const std::string msg = "Request failed: ERROR code 403 from server";
    EXPECT_EQ(Util::reduct_log(msg), msg);
}

TEST_F(UtilReductLog, NoRedactionWhenTraceLevelIsNotOne)
{
    Util::set_trace_level(2);
    const std::string secret = "abcdefghijklmnopqrst";
    EXPECT_EQ(Util::reduct_log(secret), secret);
}
