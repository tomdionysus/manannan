//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// TSIG with HMAC-SHA256, -SHA384 and -SHA512. Clauses proved:
// - RFC 8945 4.3: the MAC over the message without its TSIG and the TSIG
//   variables in canonical form, checked against an HMAC computed here from
//   octets laid out by hand (with OpenSSL's HMAC directly, independent of
//   the port the code is handed); a response's MAC over the request's MAC
//   too.
// - RFC 8945 5.2: one TSIG, last in the additional section, or FORMERR;
//   the key, the MAC, then the time checked, in that order; a MAC longer
//   than the hash, or shorter than half of it, FORMERR; a MAC truncated to
//   no less than half of it checked over the octets sent (5.2.2.1).
// - RFC 8945 5.3.2: an unsigned error TSIG carries the error and no MAC.
// - RFC 8945 6: HMAC-SHA384 and HMAC-SHA512 signed and checked as SHA-256
//   is; a key is its name and its algorithm, so a MAC under another
//   algorithm is BADKEY; HMAC-SHA1 and HMAC-MD5 are not taken (BADKEY).

#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <string>
#include <vector>

#include "fixtures/crypto.h"
#include "fixtures/dns_bytes.h"
#include "fixtures/dns_zone.h"
#include "manannan/dns/message.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/writer.h"

namespace {
using namespace manannan::dns;
using manannan::test::dns_name;
using manannan::test::DnsBytes;

const TsigKey key{dns_name("update.example.com"), std::vector<std::uint8_t>(32, 0x5a)};
const auto find_key = [](const Name& name) -> const TsigKey* { return name.lowered() == key.name ? &key : nullptr; };

// The code under test computes its MACs with the real HMAC-SHA256 port.
class DnsTsig : public ::testing::Test {
 protected:
  const dannan::crypto::Mac& mac() const { return ports.hmac_sha256; }
  const TsigMacs& macs() const { return ports.tsig; }
  manannan::test::Sha256Ports ports;
};

std::vector<std::uint8_t> query() {
  Writer writer;
  writer.header().id = 0x4242;
  writer.header().opcode = 5;
  EXPECT_TRUE(writer.add_question({dns_name("example.com"), rr_type::soa, rr_class::in}));
  return writer.finish();
}

std::vector<std::uint8_t> hmac(const std::vector<std::uint8_t>& data) {
  std::vector<std::uint8_t> out(32);
  unsigned int length = 0;
  HMAC(EVP_sha256(), key.secret.data(), static_cast<int>(key.secret.size()), data.data(), data.size(), out.data(), &length);
  return out;
}

// An HMAC computed here with OpenSSL directly, under `md`.
std::vector<std::uint8_t> hmac_with(const EVP_MD* md, const std::vector<std::uint8_t>& secret, const std::vector<std::uint8_t>& data) {
  std::vector<std::uint8_t> out(EVP_MAX_MD_SIZE);
  unsigned int length = 0;
  HMAC(md, secret.data(), static_cast<int>(secret.size()), data.data(), data.size(), out.data(), &length);
  out.resize(length);
  return out;
}

// The MAC of the TSIG a signed message ends with.
std::vector<std::uint8_t> mac_of(const std::vector<std::uint8_t>& signed_message) {
  Message m;
  EXPECT_EQ(parse_message(signed_message, m), ParseError::none);
  const auto& r = m.additionals.back().rdata;
  const std::size_t at = hmac_sha256().wire().size() + 8;
  const std::size_t size = std::size_t{r[at]} << 8 | r[at + 1];
  return {r.begin() + static_cast<std::ptrdiff_t>(at + 2), r.begin() + static_cast<std::ptrdiff_t>(at + 2 + size)};
}

TEST_F(DnsTsig, SignsAsRfc8945Section4_3LaysItOut) {
  const auto message = query();
  const auto signed_message = append_tsig(message, key, mac(), 1700000000, 300, {});
  // By hand: the message, then key name, class ANY, TTL 0, algorithm, time, fudge, error, other length.
  std::vector<std::uint8_t> data = message;
  DnsBytes v;
  v.name("update.example.com").u16(255).u32(0).name("hmac-sha256").u16(0).u32(1700000000).u16(300).u16(0).u16(0);
  data.insert(data.end(), v.bytes().begin(), v.bytes().end());
  EXPECT_EQ(mac_of(signed_message), hmac(data));
  // ARCOUNT counts it, and the check takes it.
  EXPECT_EQ(signed_message[11], 1);
  const TsigCheck check = check_tsig(signed_message, find_key, 1700000100, macs());
  EXPECT_EQ(check.outcome, TsigCheck::Outcome::verified);
  EXPECT_EQ(check.length, message.size());

  // A response's MAC covers the request's MAC first (4.3.1).
  const auto request_mac = mac_of(signed_message);
  const auto response = append_tsig(message, key, mac(), 1700000001, 300, request_mac);
  std::vector<std::uint8_t> response_data{0, 32};
  response_data.insert(response_data.end(), request_mac.begin(), request_mac.end());
  response_data.insert(response_data.end(), message.begin(), message.end());
  DnsBytes rv;
  rv.name("update.example.com").u16(255).u32(0).name("hmac-sha256").u16(0).u32(1700000001).u16(300).u16(0).u16(0);
  response_data.insert(response_data.end(), rv.bytes().begin(), rv.bytes().end());
  EXPECT_EQ(mac_of(response), hmac(response_data));
}

TEST_F(DnsTsig, SignsAndChecksHmacSha384AndSha512Rfc8945Section6) {
  struct Case {
    const char* algorithm;
    const EVP_MD* md;
    const dannan::crypto::Mac& mac;
    std::size_t size;
  };
  const Case cases[] = {{"hmac-sha384", EVP_sha384(), ports.hmac_sha384, 48}, {"hmac-sha512", EVP_sha512(), ports.hmac_sha512, 64}};
  for (const auto& c : cases) {
    const TsigKey k{key.name, std::vector<std::uint8_t>(c.size, 0x5a), dns_name(c.algorithm)};
    const auto find = [&](const Name& name) -> const TsigKey* { return name.lowered() == k.name ? &k : nullptr; };
    const auto message = query();
    const auto signed_message = append_tsig(message, k, c.mac, 1700000000, 300, {});
    std::vector<std::uint8_t> data = message;
    DnsBytes v;
    v.name("update.example.com").u16(255).u32(0).name(c.algorithm).u16(0).u32(1700000000).u16(300).u16(0).u16(0);
    data.insert(data.end(), v.bytes().begin(), v.bytes().end());
    EXPECT_EQ(mac_of(signed_message), hmac_with(c.md, k.secret, data)) << c.algorithm;
    EXPECT_EQ(check_tsig(signed_message, find, 1700000100, macs()).outcome, TsigCheck::Outcome::verified) << c.algorithm;
    // The key's name and secret under another algorithm: not the key (5.2.1), BADKEY.
    const TsigKey under_sha256{k.name, k.secret};
    const auto other = check_tsig(append_tsig(message, under_sha256, mac(), 1700000000, 300, {}), find, 1700000000, macs());
    EXPECT_EQ(other.outcome, TsigCheck::Outcome::refused) << c.algorithm;
    EXPECT_EQ(other.error, tsig_error::badkey) << c.algorithm;
  }
  // HMAC-SHA1 is not taken, whatever its MAC: BADKEY.
  const TsigKey sha1{key.name, key.secret, dns_name("hmac-sha1")};
  const auto refused = check_tsig(append_tsig(query(), sha1, mac(), 1700000000, 300, {}), find_key, 1700000000, macs());
  EXPECT_EQ(refused.outcome, TsigCheck::Outcome::refused);
  EXPECT_EQ(refused.error, tsig_error::badkey);
  // The names, in any case, the root optional; the Mac each finds.
  EXPECT_EQ(tsig_algorithm("HMAC-SHA512"), hmac_sha512());
  EXPECT_EQ(tsig_algorithm("hmac-sha384."), hmac_sha384());
  EXPECT_EQ(tsig_algorithm("hmac-sha256"), hmac_sha256());
  EXPECT_FALSE(tsig_algorithm("hmac-sha1"));
  EXPECT_FALSE(tsig_algorithm("hmac-md5.sig-alg.reg.int"));
  EXPECT_FALSE(tsig_algorithm("a..b"));
  EXPECT_EQ(macs().find(dns_name("HMAC-SHA256")), &ports.hmac_sha256);
  EXPECT_EQ(macs().find(hmac_sha384()), &ports.hmac_sha384);
  EXPECT_EQ(macs().find(hmac_sha512()), &ports.hmac_sha512);
  EXPECT_EQ(macs().find(dns_name("hmac-sha224")), nullptr);
}

TEST_F(DnsTsig, ChecksKeyMacAndTimeInOrderRfc8945Section5_2) {
  const auto signed_message = append_tsig(query(), key, mac(), 1700000000, 300, {});
  // No TSIG: not signed.
  EXPECT_EQ(check_tsig(query(), find_key, 1700000000, macs()).outcome, TsigCheck::Outcome::unsigned_message);
  // A key not known: BADKEY, before anything else.
  const TsigKey other{dns_name("other.example.com"), key.secret};
  auto check = check_tsig(append_tsig(query(), other, mac(), 1, 300, {}), find_key, 1700000000, macs());
  EXPECT_EQ(check.outcome, TsigCheck::Outcome::refused);
  EXPECT_EQ(check.error, tsig_error::badkey);
  // An altered message: BADSIG. (Not its ID: the check puts the original ID back, 4.3.2.)
  auto altered = signed_message;
  altered[13] ^= 1;  // a letter of the question's name
  auto id_only = signed_message;
  id_only[1] ^= 1;
  EXPECT_EQ(check_tsig(id_only, find_key, 1700000000, macs()).outcome, TsigCheck::Outcome::verified);
  check = check_tsig(altered, find_key, 1700000000, macs());
  EXPECT_EQ(check.error, tsig_error::badsig);
  // The wrong secret: BADSIG too.
  const TsigKey wrong{key.name, std::vector<std::uint8_t>(32, 0x5b)};
  EXPECT_EQ(check_tsig(append_tsig(query(), wrong, mac(), 1700000000, 300, {}), find_key, 1700000000, macs()).error, tsig_error::badsig);
  // Outside the fudge: BADTIME, either way.
  EXPECT_EQ(check_tsig(signed_message, find_key, 1700000301, macs()).error, tsig_error::badtime);
  EXPECT_EQ(check_tsig(signed_message, find_key, 1699999699, macs()).error, tsig_error::badtime);
  EXPECT_EQ(check_tsig(signed_message, find_key, 1700000300, macs()).outcome, TsigCheck::Outcome::verified);
}

TEST_F(DnsTsig, ChecksATruncatedMacOverTheOctetsSentRfc8945Section5_2_2_1) {
  const auto message = query();
  const auto full = mac_of(append_tsig(message, key, mac(), 1700000000, 300, {}));
  // The same TSIG by hand, its MAC cut to `size` octets (the MAC is not among the variables it covers).
  const auto truncated = [&](std::size_t size, std::uint8_t flip) {
    std::vector<std::uint8_t> rdata;
    DnsBytes head;
    head.name("hmac-sha256").u16(0).u32(1700000000).u16(300).u16(static_cast<std::uint16_t>(size));
    rdata = head.bytes();
    rdata.insert(rdata.end(), full.begin(), full.begin() + static_cast<std::ptrdiff_t>(size));
    rdata.back() ^= flip;
    DnsBytes tail;
    tail.u16(0x4242).u16(0).u16(0);
    rdata.insert(rdata.end(), tail.bytes().begin(), tail.bytes().end());
    DnsBytes rr;
    rr.name("update.example.com").u16(rr_type_tsig).u16(rr_class_any).u32(0).u16(static_cast<std::uint16_t>(rdata.size()));
    std::vector<std::uint8_t> out = message;
    out.insert(out.end(), rr.bytes().begin(), rr.bytes().end());
    out.insert(out.end(), rdata.begin(), rdata.end());
    out[11] = 1;
    return out;
  };
  EXPECT_EQ(check_tsig(truncated(16, 0), find_key, 1700000000, macs()).outcome, TsigCheck::Outcome::verified);
  EXPECT_EQ(check_tsig(truncated(20, 0), find_key, 1700000000, macs()).outcome, TsigCheck::Outcome::verified);
  // Its last octet sent altered: BADSIG.
  EXPECT_EQ(check_tsig(truncated(16, 1), find_key, 1700000000, macs()).error, tsig_error::badsig);
  // Shorter than half the hash: FORMERR.
  EXPECT_EQ(check_tsig(truncated(15, 0), find_key, 1700000000, macs()).outcome, TsigCheck::Outcome::malformed);
}

TEST_F(DnsTsig, RefusesWhatIsMisplacedOrMalformedRfc8945Section5_2) {
  const auto signed_message = append_tsig(query(), key, mac(), 1700000000, 300, {});
  // Two TSIGs.
  const auto twice = append_tsig(signed_message, key, mac(), 1700000000, 300, {});
  EXPECT_EQ(check_tsig(twice, find_key, 1700000000, macs()).outcome, TsigCheck::Outcome::malformed);
  // A TSIG then another record after it.
  DnsBytes after;
  after.name("x.example.com").u16(rr_type::a).u16(1).u32(0).u16(4).raw({192, 0, 2, 1});
  auto misplaced = signed_message;
  misplaced.insert(misplaced.end(), after.bytes().begin(), after.bytes().end());
  misplaced[11] = 2;
  EXPECT_EQ(check_tsig(misplaced, find_key, 1700000000, macs()).outcome, TsigCheck::Outcome::malformed);
  // Cut short, and a MAC shorter than half the hash.
  EXPECT_EQ(check_tsig(std::vector<std::uint8_t>(signed_message.begin(), signed_message.end() - 3), find_key, 1700000000, macs()).outcome,
            TsigCheck::Outcome::malformed);
  Message parsed;
  ASSERT_EQ(parse_message(signed_message, parsed), ParseError::none);
  TsigRecord record;
  record.key = key.name;
  record.algorithm = hmac_sha256();
  record.time_signed = 1700000000;
  record.fudge = 300;
  const auto short_mac = append_error_tsig(query(), record, 0);  // a MAC of no octets
  EXPECT_EQ(check_tsig(short_mac, find_key, 1700000000, macs()).outcome, TsigCheck::Outcome::malformed);
  EXPECT_EQ(check_tsig(std::vector<std::uint8_t>(5, 0), find_key, 1, macs()).outcome, TsigCheck::Outcome::malformed);
}

TEST_F(DnsTsig, RefusesANameThatRunsOffTheEnd) {
  // One question whose name's last label is not followed by the root.
  const std::vector<std::uint8_t> cut{0x42, 0x42, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'a', 'b', 'c'};
  EXPECT_EQ(check_tsig(cut, find_key, 1700000000, macs()).outcome, TsigCheck::Outcome::malformed);
}

TEST_F(DnsTsig, RefusesATsigWithATtlRfc8945Section4_2) {
  const auto message = query();
  auto signed_message = append_tsig(message, key, mac(), 1700000000, 300, {});
  ASSERT_EQ(check_tsig(signed_message, find_key, 1700000000, macs()).outcome, TsigCheck::Outcome::verified);
  // The TSIG's TTL follows its owner (update.example.com, 20 octets), type and class.
  const std::size_t ttl_at = message.size() + 20 + 4;
  signed_message[ttl_at + 3] = 1;
  const TsigCheck check = check_tsig(signed_message, find_key, 1700000000, macs());
  EXPECT_EQ(check.outcome, TsigCheck::Outcome::malformed);
  EXPECT_FALSE(check.record.has_value());
}

TEST_F(DnsTsig, SendsAnUnsignedErrorRfc8945Section5_3_2) {
  TsigRecord request;
  request.key = key.name;
  request.algorithm = hmac_sha256();
  request.time_signed = 7;
  request.fudge = 300;
  request.original_id = 0x4242;
  const auto response = append_error_tsig(query(), request, tsig_error::badkey);
  Message m;
  ASSERT_EQ(parse_message(response, m), ParseError::none);
  const auto& r = m.additionals.back().rdata;
  const std::size_t at = hmac_sha256().wire().size() + 8;
  EXPECT_EQ(r[at], 0);
  EXPECT_EQ(r[at + 1], 0);  // no MAC
  EXPECT_EQ(std::uint16_t(r[at + 4] << 8 | r[at + 5]), tsig_error::badkey);
}

}  // namespace
