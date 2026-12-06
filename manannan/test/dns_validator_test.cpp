//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// DNSSEC validation of other people's zones, from published vectors:
// - the root's trust anchors against IANA's own KSK-2017 and KSK-2024 keys
//   (root-anchors.xml): key tags and SHA-256 digests;
// - RFC 5702 6.2 (RSA/SHA-512), its signature verified; 6.1's 512-bit key
//   refused as too weak (RFC 8624 3.1);
// - RFC 6605 6.1 and 6.2 (ECDSA P-256 and P-384), DS digests (SHA-256 and
//   SHA-384) and signatures;
// - RFC 4034 3.1.5: a signature outside its window, or by a key without the
//   zone flag, does not verify. RSA is verified here alone (Decision 31).

#include <gtest/gtest.h>
#include <openssl/evp.h>

#include <algorithm>
#include <string>
#include <vector>

#include "fixtures/dns_bytes.h"
#include "fixtures/dns_zone.h"
#include "manannan/dns/dnssec.h"
#include "manannan/dns/validator.h"

namespace {
using namespace manannan::dns;
using manannan::test::dns_name;
using manannan::test::unhex;

std::vector<std::uint8_t> base64(const std::string& text) {
  std::vector<std::uint8_t> out(text.size());
  const int length = EVP_DecodeBlock(out.data(), reinterpret_cast<const unsigned char*>(text.data()), static_cast<int>(text.size()));
  out.resize(static_cast<std::size_t>(length) - static_cast<std::size_t>(std::count(text.end() - 2, text.end(), '=')));
  return out;
}

std::vector<std::uint8_t> dnskey(std::uint16_t flags, std::uint8_t algorithm, const std::string& key) { return dnskey_rdata(flags, algorithm, base64(key)); }

Record rrsig_record(const std::string& owner, std::uint16_t covered, std::uint8_t algorithm, std::uint32_t expiration, std::uint32_t inception,
                    std::uint16_t tag, const std::string& signer, const std::string& signature) {
  const Rrsig rrsig{covered, algorithm, rrsig_labels(dns_name(owner)), 3600, expiration, inception, tag, dns_name(signer), base64(signature)};
  return Record{dns_name(owner), rr_type::rrsig, rr_class::in, 3600, rrsig_rdata(rrsig)};
}

const std::vector<Record> www{Record{dns_name("www.example.net"), rr_type::a, rr_class::in, 3600, {192, 0, 2, 91}}};

TEST(DnsValidator, MatchesTheRootTrustAnchorsToIanasKeys) {
  const auto ksk2017 =
      dnskey(257, 8,
             "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWb"
             "Rd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuD"
             "WfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=");
  const auto ksk2024 =
      dnskey(257, 8,
             "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6ir"
             "wCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBu"
             "zZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=");
  EXPECT_EQ(key_tag(ksk2017), 20326);
  EXPECT_EQ(key_tag(ksk2024), 38696);
  const auto anchors = root_trust_anchors();
  ASSERT_EQ(anchors.size(), 2u);
  const Name root;
  EXPECT_TRUE(ds_matches(root, ksk2017, anchors[0]));
  EXPECT_TRUE(ds_matches(root, ksk2024, anchors[1]));
  EXPECT_FALSE(ds_matches(root, ksk2017, anchors[1]));
  EXPECT_FALSE(ds_matches(dns_name("example.net"), ksk2017, anchors[0]));  // the owner is in the digest
}

TEST(DnsValidator, VerifiesRsaSha512Rfc5702Section6_2) {
  const auto key =
      dnskey(256, 10,
             "AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFDxj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8gpMpztNFLp"
             "PBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL");
  EXPECT_EQ(key_tag(key), 3740);
  const auto sig = rrsig_record("www.example.net", rr_type::a, 10, 1893456000, 946684800, 3740, "example.net",
                                "tsb4wnjRUDnB1BUi+t6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDtsuJRaeUw1ep94PzEWzr0iGYgZBWm/zpq+9fOuagYJRfDqfReKBzMweOL"
                                "DiNa8iP5g9vMhpuv6OPlvpXwm9Sa9ZXIbNl1MBGk0fthPgxdDLw=");
  EXPECT_TRUE(rrset_verifies(www, {sig}, {key}, dns_name("example.net"), 1700000000));
  // Altered data, the wrong signer, outside the window: no.
  auto altered = www;
  altered.front().rdata = {192, 0, 2, 92};
  EXPECT_FALSE(rrset_verifies(altered, {sig}, {key}, dns_name("example.net"), 1700000000));
  EXPECT_FALSE(rrset_verifies(www, {sig}, {key}, dns_name("example.org"), 1700000000));
  EXPECT_FALSE(rrset_verifies(www, {sig}, {key}, dns_name("example.net"), 1900000000));
  // A key without the zone flag (RFC 4034 2.1.1).
  EXPECT_FALSE(rrset_verifies(www, {sig},
                              {dnskey(0, 10,
                                      "AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFDxj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/"
                                      "D7QNPsgVsMu1J2Q8gpMpztNFLpPBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL")},
                              dns_name("example.net"), 1700000000));
}

TEST(DnsValidator, RefusesAnRsaKeyTooWeakRfc8624Section3_1) {
  const auto weak = dnskey(256, 8, "AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=");
  EXPECT_EQ(key_tag(weak), 9033);
  const auto sig = rrsig_record("www.example.net", rr_type::a, 8, 1893456000, 946684800, 9033, "example.net",
                                "kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEacFYK/lPtPiVYP4bwg==");
  EXPECT_FALSE(rrset_verifies(www, {sig}, {weak}, dns_name("example.net"), 1700000000));
}

TEST(DnsValidator, VerifiesEcdsaRfc6605Section6) {
  const std::vector<Record> www1{Record{dns_name("www.example.net"), rr_type::a, rr_class::in, 3600, {192, 0, 2, 1}}};
  const auto p256 = dnskey(257, 13, "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==");
  EXPECT_EQ(key_tag(p256), 55648);
  std::vector<std::uint8_t> ds256{0xd9, 0x60, 13, 2};
  const auto d256 = unhex("b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17");
  ds256.insert(ds256.end(), d256.begin(), d256.end());
  EXPECT_TRUE(ds_matches(dns_name("example.net"), p256, ds256));
  const auto sig256 = rrsig_record("www.example.net", rr_type::a, 13, 1284026679, 1281607479, 55648, "example.net",
                                   "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==");
  EXPECT_TRUE(rrset_verifies(www1, {sig256}, {p256}, dns_name("example.net"), 1282000000));

  const auto p384 =
      dnskey(257, 14, "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40");
  EXPECT_EQ(key_tag(p384), 10771);
  std::vector<std::uint8_t> ds384{0x2a, 0x13, 14, 4};
  const auto d384 = unhex("72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6");
  ds384.insert(ds384.end(), d384.begin(), d384.end());
  EXPECT_TRUE(ds_matches(dns_name("example.net"), p384, ds384));
  const auto sig384 =
      rrsig_record("www.example.net", rr_type::a, 14, 1284027625, 1281608425, 10771, "example.net",
                   "/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuzWTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm");
  EXPECT_TRUE(rrset_verifies(www1, {sig384}, {p384}, dns_name("example.net"), 1282000000));
  // Each key verifies only its own algorithm's signature.
  EXPECT_FALSE(rrset_verifies(www1, {sig384}, {p256}, dns_name("example.net"), 1282000000));
}

TEST(DnsValidator, VerifiesEd25519AndKnowsItsAlgorithms) {
  const Ed25519Key key = Ed25519Key::generate();
  const auto rdata = dnskey_rdata(256, algorithm_ed25519, key.public_key());
  const RRset set{dns_name("www.example.net"), rr_type::a, rr_class::in, 3600, {{192, 0, 2, 91}}};
  const auto sig = sign_rrset(set, key, key_tag(rdata), dns_name("example.net"), {1000, 2000000000});
  EXPECT_TRUE(
      rrset_verifies(www, {Record{dns_name("www.example.net"), rr_type::rrsig, rr_class::in, 3600, sig}}, {rdata}, dns_name("example.net"), 1700000000));
  for (const int a : {8, 10, 13, 14, 15, 16}) EXPECT_TRUE(validator_supports(static_cast<std::uint8_t>(a))) << a;
  for (const int a : {1, 5, 7, 3, 6, 12, 17}) EXPECT_FALSE(validator_supports(static_cast<std::uint8_t>(a))) << a;
  EXPECT_TRUE(validator_supports_digest(2));
  EXPECT_FALSE(validator_supports_digest(1));
  // A DNSKEY of an algorithm not supported, or of the wrong protocol, verifies nothing.
  EXPECT_FALSE(verify_signature(dnskey_rdata(256, 3, std::vector<std::uint8_t>(20, 1)), std::vector<std::uint8_t>{1}, std::vector<std::uint8_t>{1}));
}

TEST(DnsValidator, ReadsAnRsaExponentLengthInThreeOctetsRfc3110Section2) {
  // RFC 5702 6.2's key, its exponent length written as zero then two octets.
  const auto one_octet = base64(
      "AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFDxj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8gpMpztNFLp"
      "PBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL");
  ASSERT_EQ(one_octet.front(), 3);
  std::vector<std::uint8_t> three_octets{0, 0, 3};
  three_octets.insert(three_octets.end(), one_octet.begin() + 1, one_octet.end());
  const auto key = dnskey_rdata(256, 10, three_octets);
  const auto sig = rrsig_record("www.example.net", rr_type::a, 10, 1893456000, 946684800, 3740, "example.net",
                                "tsb4wnjRUDnB1BUi+t6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDtsuJRaeUw1ep94PzEWzr0iGYgZBWm/zpq+9fOuagYJRfDqfReKBzMweOL"
                                "DiNa8iP5g9vMhpuv6OPlvpXwm9Sa9ZXIbNl1MBGk0fthPgxdDLw=");
  const auto rrsig = parse_rrsig(sig.rdata);
  ASSERT_TRUE(rrsig.has_value());
  const auto data = signed_data(*rrsig, www.front().name, rr_class::in, {www.front().rdata});
  // The same public key, so the same signature verifies.
  EXPECT_TRUE(verify_signature(key, data, rrsig->signature));
  auto altered = data;
  altered.back() ^= 1;
  EXPECT_FALSE(verify_signature(key, altered, rrsig->signature));
  // Zero, then fewer than two octets of length: no key.
  EXPECT_FALSE(verify_signature(dnskey_rdata(256, 10, std::vector<std::uint8_t>{0, 1}), data, rrsig->signature));
}

TEST(DnsValidator, VerifiesEd448Rfc8080) {
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED448, nullptr);
  ASSERT_NE(ctx, nullptr);
  EVP_PKEY* pkey = nullptr;
  ASSERT_EQ(EVP_PKEY_keygen_init(ctx), 1);
  ASSERT_EQ(EVP_PKEY_keygen(ctx, &pkey), 1);
  EVP_PKEY_CTX_free(ctx);
  std::vector<std::uint8_t> public_key(57);
  std::size_t public_length = public_key.size();
  ASSERT_EQ(EVP_PKEY_get_raw_public_key(pkey, public_key.data(), &public_length), 1);
  ASSERT_EQ(public_length, 57u);
  const std::vector<std::uint8_t> data{'s', 'i', 'g', 'n', 'e', 'd'};
  std::vector<std::uint8_t> signature(114);
  std::size_t signature_length = signature.size();
  EVP_MD_CTX* md = EVP_MD_CTX_new();
  ASSERT_EQ(EVP_DigestSignInit(md, nullptr, nullptr, nullptr, pkey), 1);
  ASSERT_EQ(EVP_DigestSign(md, signature.data(), &signature_length, data.data(), data.size()), 1);
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(pkey);
  signature.resize(signature_length);

  const auto key = dnskey_rdata(257, 16, public_key);
  EXPECT_TRUE(verify_signature(key, data, signature));
  auto altered = signature;
  altered.front() ^= 1;
  EXPECT_FALSE(verify_signature(key, data, altered));
  // An Ed448 key is 57 octets (RFC 8080 3).
  EXPECT_FALSE(verify_signature(dnskey_rdata(257, 16, std::vector<std::uint8_t>(public_key.begin(), public_key.end() - 1)), data, signature));
}

TEST(DnsValidator, RefusesADsDigestTypeNotSupported) {
  const auto p256 = dnskey(257, 13, "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==");
  std::vector<std::uint8_t> ds{0xd9, 0x60, 13, 2};
  const auto digest = unhex("b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17");
  ds.insert(ds.end(), digest.begin(), digest.end());
  ASSERT_TRUE(ds_matches(dns_name("example.net"), p256, ds));
  // The same octets under SHA-1 (digest type 1), which is not taken.
  ds[3] = 1;
  EXPECT_FALSE(ds_matches(dns_name("example.net"), p256, ds));
}

}  // namespace
