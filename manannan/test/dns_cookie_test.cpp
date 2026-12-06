//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// DNS cookies. Clauses proved:
// - SipHash-2-4 against the reference implementation's vectors (the paper's
//   appendix A, and vectors.h of the reference code).
// - RFC 9018 4: the server cookie's layout, its hash over the client cookie,
//   version, reserved octets, timestamp and client address; the reserved
//   octets hashed as received (4.2); valid from an hour before to five
//   minutes after (4.3), in serial arithmetic; renewed when over half an
//   hour old (4.3); and the four vectors of its appendix A.
// - RFC 7873 5.2.2: the lengths a COOKIE option may have.

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <numeric>
#include <vector>

#include "fixtures/dns_bytes.h"
#include "manannan/dns/cookie.h"

namespace {
using manannan::dns::check_cookie;
using manannan::dns::CookieCheck;
using manannan::dns::Cookies;
using manannan::dns::CookieSecret;
using manannan::dns::siphash24;
using manannan::test::hex;
using manannan::test::unhex;

CookieSecret secret_of(const char* text) {
  CookieSecret secret{};
  const auto octets = unhex(text);
  std::copy(octets.begin(), octets.end(), secret.begin());
  return secret;
}

const CookieSecret rfc9018_secret = secret_of("e5e973e5a6b2a43f48e7dc849e37bfcf");
const std::array<std::uint8_t, 4> resolver_a{198, 51, 100, 100};

TEST(DnsCookie, SipHash24ReferenceVectors) {
  std::array<std::uint8_t, 16> key{};
  std::iota(key.begin(), key.end(), 0);
  std::vector<std::uint8_t> message;
  // vectors.h: the empty message, and the paper's fifteen octets.
  EXPECT_EQ(hex(siphash24(key, message)), "310e0edd47db6f72");
  for (std::uint8_t i = 0; i < 15; ++i) message.push_back(i);
  EXPECT_EQ(hex(siphash24(key, message)), "e545be4961ca29a1");
  // Eight octets (one whole word) and sixty-three (several, with a tail).
  message.resize(8);
  EXPECT_EQ(hex(siphash24(key, message)), "6224939a79f5f593");
  message.clear();
  for (std::uint8_t i = 0; i < 63; ++i) message.push_back(i);
  EXPECT_EQ(hex(siphash24(key, message)), "724506eb4c328a95");
}

TEST(DnsCookie, LearnsANewServerCookieRfc9018A1) {
  const auto result = check_cookie(unhex("2464c4abcf10c957"), resolver_a, Cookies{rfc9018_secret, 1559731985});
  EXPECT_EQ(result.check, CookieCheck::client_only);
  EXPECT_EQ(hex(result.reply), "2464c4abcf10c957010000005cf79f111f8130c3eee29480");
}

TEST(DnsCookie, RenewsAnOldServerCookieRfc9018A2) {
  // Forty minutes on: still valid, but over half an hour old, so renewed.
  const auto result = check_cookie(unhex("2464c4abcf10c957010000005cf79f111f8130c3eee29480"), resolver_a, Cookies{rfc9018_secret, 1559734385});
  EXPECT_EQ(result.check, CookieCheck::valid);
  EXPECT_EQ(hex(result.reply), "2464c4abcf10c957010000005cf7a871d4a564a1442aca77");
}

TEST(DnsCookie, HashesTheReservedOctetsAsReceivedRfc9018A3) {
  const std::array<std::uint8_t, 4> resolver_b{203, 0, 113, 203};
  const auto sent = unhex("fc93fc62807ddb8601abcdef5cf78f71a314227b6679ebf5");
  // Its hash covers the reserved octets abcdef as sent: valid while young.
  EXPECT_EQ(check_cookie(sent, resolver_b, Cookies{rfc9018_secret, 1559727985 + 60}).check, CookieCheck::valid);
  // The vector's query comes nearly two hours later: a fresh cookie, reserved octets zero.
  const auto result = check_cookie(sent, resolver_b, Cookies{rfc9018_secret, 1559734700});
  EXPECT_EQ(hex(result.reply), "fc93fc62807ddb86010000005cf7a9acf73a7810aca2381e");
}

TEST(DnsCookie, ChecksAnIpv6ClientRfc9018A4) {
  const auto address = unhex("20010db80220000159ded0f4876982b8");
  const auto cookie = unhex("22681ab97d52c298010000005cf7c57926556bd0934c72f8");
  // Under the secret it was made with: valid, and young enough to keep.
  auto result = check_cookie(cookie, address, Cookies{secret_of("dd3bdf9344b678b185a6f5cb60fca715"), 1559741961});
  EXPECT_EQ(result.check, CookieCheck::valid);
  EXPECT_EQ(hex(result.reply), hex(cookie));
  // After the secret rolled over, it is not this server's: a fresh one is made.
  result = check_cookie(cookie, address, Cookies{rfc9018_secret, 1559741961});
  EXPECT_EQ(result.check, CookieCheck::client_only);
  EXPECT_NE(hex(result.reply), hex(cookie));
  EXPECT_EQ(hex(result.reply).substr(0, 32), "22681ab97d52c298010000005cf7c609");
}

TEST(DnsCookie, IsValidFromAnHourBeforeToFiveMinutesAfterRfc9018Section4_3) {
  const auto cookie = unhex("2464c4abcf10c957010000005cf79f111f8130c3eee29480");
  const auto at = [&](std::uint32_t now) { return check_cookie(cookie, resolver_a, Cookies{rfc9018_secret, now}).check; };
  EXPECT_EQ(at(1559731985 + 3600), CookieCheck::valid);
  EXPECT_EQ(at(1559731985 + 3601), CookieCheck::client_only);
  EXPECT_EQ(at(1559731985 - 300), CookieCheck::valid);
  EXPECT_EQ(at(1559731985 - 301), CookieCheck::client_only);
  // Serial arithmetic: across the wrap of the 32-bit counter.
  const std::array<std::uint8_t, 8> client{1, 2, 3, 4, 5, 6, 7, 8};
  const auto late = manannan::dns::server_cookie(client, resolver_a, 0xfffffff0u, rfc9018_secret);
  std::vector<std::uint8_t> option(client.begin(), client.end());
  option.insert(option.end(), late.begin(), late.end());
  EXPECT_EQ(check_cookie(option, resolver_a, Cookies{rfc9018_secret, 0x10}).check, CookieCheck::valid);
  // Another address, another cookie.
  const std::array<std::uint8_t, 4> other{198, 51, 100, 101};
  EXPECT_EQ(check_cookie(cookie, other, Cookies{rfc9018_secret, 1559731985}).check, CookieCheck::client_only);
}

TEST(DnsCookie, RefusesLengthsRfc7873Section5_2_2) {
  const Cookies cookies{rfc9018_secret, 1559731985};
  for (const std::size_t size : {0u, 7u, 9u, 15u, 41u})
    EXPECT_EQ(check_cookie(std::vector<std::uint8_t>(size, 1), resolver_a, cookies).check, CookieCheck::malformed) << size;
  // Lengths 7873 admits but RFC 9018 does not make: a client cookie alone.
  for (const std::size_t size : {16u, 23u, 25u, 40u})
    EXPECT_EQ(check_cookie(std::vector<std::uint8_t>(size, 1), resolver_a, cookies).check, CookieCheck::client_only) << size;
  // A version other than 1: not this server's.
  auto cookie = unhex("2464c4abcf10c957010000005cf79f111f8130c3eee29480");
  cookie[8] = 2;
  EXPECT_EQ(check_cookie(cookie, resolver_a, cookies).check, CookieCheck::client_only);
}

}  // namespace
