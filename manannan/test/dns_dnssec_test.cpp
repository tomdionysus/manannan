//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The DNSSEC core, against the RFCs' own examples where they give them.
// Clauses proved:
// - RFC 8080 6.1, with erratum 4935: Ed25519 DNSKEY, DS and RRSIG, octet
//   for octet (Ed25519 signatures are deterministic).
// - RFC 4034 Appendix B: the key tag; RFC 4509: the SHA-256 DS digest.
// - RFC 8624 3.1: the RSA algorithms, refused.
// - RFC 4034 3.1.3 and 3.1.8.1: RRSIG labels and the data signed; RFC 4035
//   5.3.2: a wildcard expansion verifies under the wildcard.
// - RFC 4034 4.1.2 and 4.3: the type bitmap.
// - RFC 4034 6.1, 6.2 and 6.3: canonical order, form and RRset order.
// - RFC 5155 Appendix A: NSEC3 hashes; RFC 4648 10: base32hex.
// - RFC 4035 2.2 and 2.3, RFC 5155 7.1: what a signed zone signs, and its
//   NSEC and NSEC3 chains.

#include <gtest/gtest.h>

#include <algorithm>
#include <initializer_list>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#include "fixtures/dns_zone.h"
#include "manannan/dns/dnssec.h"
#include "manannan/dns/validator.h"
#include "manannan/dns/zone.h"
#include "manannan/test/fixtures/crypto.h"

namespace {
using namespace manannan::dns;
using manannan::test::a_rdata;
using manannan::test::dns_name;
using manannan::test::mx_rdata;
using manannan::test::name_rdata;
using manannan::test::record;
using manannan::test::soa_rdata;

std::vector<std::uint8_t> base64(const std::string& text) {
  static const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::vector<std::uint8_t> out;
  std::uint32_t buffer = 0;
  int bits = 0;
  for (const char c : text) {
    if (c == '=') break;
    buffer = buffer << 6 | static_cast<std::uint32_t>(alphabet.find(c));
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<std::uint8_t>(buffer >> bits));
    }
  }
  return out;
}

std::vector<std::uint8_t> hex(const std::string& text) {
  std::vector<std::uint8_t> out;
  for (std::size_t i = 0; i + 1 < text.size(); i += 2) out.push_back(static_cast<std::uint8_t>(std::stoi(text.substr(i, 2), nullptr, 16)));
  return out;
}

struct Rfc8080Key {
  const char* seed;
  const char* public_key;
  std::uint16_t tag;
  const char* ds_digest;
  const char* signature;  // as corrected by erratum 4935
};

const Rfc8080Key rfc8080_keys[] = {
    {"ODIyNjAzODQ2MjgwODAxMjI2NDUxOTAyMDQxNDIyNjI=", "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=", 3613,
     "3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b",
     "oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg=="},
    {"DSSF3o0s0f+ElWzj9E/Osxw8hLpk55chkmx0LYN5WiY=", "zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=", 35217,
     "401781b934e392de492ec77ae2e15d70f6575a1c0bc59c5275c04ebe80c6614c",
     "zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg=="},
};

class DnsDnssec : public ::testing::Test {
 protected:
  const manannan::test::DnssecAdapters dnssec;
};

TEST_F(DnsDnssec, Ed25519ExamplesRfc8080Section6_1) {
  const RRset mx{dns_name("example.com"), rr_type::mx, rr_class::in, 3600, {mx_rdata(10, "mail.example.com")}};
  for (const Rfc8080Key& vector : rfc8080_keys) {
    const Ed25519Key key = Ed25519Key::from_seed(dnssec.ed25519_signer, base64(vector.seed));
    const auto public_key = key.public_key();
    EXPECT_EQ(std::vector<std::uint8_t>(public_key.begin(), public_key.end()), base64(vector.public_key));
    const std::vector<std::uint8_t> dnskey = dnskey_rdata(dnskey_zone_key | dnskey_sep, algorithm_ed25519, public_key);
    EXPECT_EQ(key_tag(dnskey), vector.tag);

    std::vector<std::uint8_t> ds{static_cast<std::uint8_t>(vector.tag >> 8), static_cast<std::uint8_t>(vector.tag), 15, 2};
    const std::vector<std::uint8_t> digest = hex(vector.ds_digest);
    ds.insert(ds.end(), digest.begin(), digest.end());
    EXPECT_EQ(ds_rdata(dns_name("example.com"), dnskey, dnssec.sha256), ds);

    const std::vector<std::uint8_t> rrsig = sign_rrset(mx, key, vector.tag, dns_name("example.com"), SignatureWindow{1438207200, 1440021600});
    const Rrsig expected{rr_type::mx, 15, 2, 3600, 1440021600, 1438207200, vector.tag, dns_name("example.com"), base64(vector.signature)};
    EXPECT_EQ(*parse_rrsig(rrsig), expected);
    EXPECT_EQ(rrsig, rrsig_rdata(expected));
    EXPECT_TRUE(verify_rrsig(mx, rrsig, dnskey, dnssec.ed25519));
  }
}

TEST_F(DnsDnssec, RefusesRsaKeys) {
  for (const std::uint8_t algorithm : std::initializer_list<std::uint8_t>{1, 5, 7, 8, 10}) {
    EXPECT_TRUE(is_rsa_algorithm(algorithm)) << int{algorithm};
    EXPECT_THROW((void)ds_rdata(dns_name("example.com"), dnskey_rdata(257, algorithm, std::vector<std::uint8_t>(64, 1)), dnssec.sha256), std::invalid_argument)
        << int{algorithm};
  }
  for (const std::uint8_t algorithm : std::initializer_list<std::uint8_t>{3, 6, 12, 13, 14, 15, 16})
    EXPECT_FALSE(is_rsa_algorithm(algorithm)) << int{algorithm};
  EXPECT_THROW((void)ds_rdata(dns_name("example.com"), std::vector<std::uint8_t>{1, 2, 3}, dnssec.sha256), std::invalid_argument);
  // The DS digest takes the owner in any case.
  const std::vector<std::uint8_t> dnskey = dnskey_rdata(257, algorithm_ed25519, base64(rfc8080_keys[0].public_key));
  EXPECT_EQ(ds_rdata(dns_name("EXAMPLE.com"), dnskey, dnssec.sha256), ds_rdata(dns_name("example.com"), dnskey, dnssec.sha256));
}

TEST_F(DnsDnssec, Nsec3HashesRfc5155AppendixA) {
  const std::vector<std::uint8_t> salt{0xaa, 0xbb, 0xcc, 0xdd};
  const std::map<std::string, std::string> hashes{
      {"example", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"},     {"a.example", "35mthgpgcu1qg68fab165klnsnk3dpvl"},
      {"ai.example", "gjeqe526plbf1g8mklp59enfd789njgi"},  {"ns1.example", "2t7b4g4vsa5smi47k61mv5bv1a22bojr"},
      {"ns2.example", "q04jkcevqvmu85r014c7dkba38o0ji5r"}, {"w.example", "k8udemvp1j2f7eg6jebps17vp3n8i58h"},
      {"*.w.example", "r53bq7cc2uvmubfu5ocmm6pers9tk9en"}, {"x.w.example", "b4um86eghhds6nea196smvmlo4ors995"},
      {"y.w.example", "ji6neoaepv8b5o6k4ev33abha8ht9fgc"}, {"x.y.w.example", "2vptu5timamqttgl4luu9kg21e0aor3s"},
      {"xx.example", "t644ebqk9bibcna874givr6joj62mlhv"},  {"2t7b4g4vsa5smi47k61mv5bv1a22bojr.example", "kohar7mbb8dc2ce8a9qvl8hon4k53uhi"},
      {"A.EXAMPLE", "35mthgpgcu1qg68fab165klnsnk3dpvl"},  // hashed lowered
  };
  for (const auto& [name, hash] : hashes) EXPECT_EQ(base32hex(nsec3_hash(dns_name(name), salt, 12, dnssec.sha1)), hash) << name;
}

TEST_F(DnsDnssec, Base32HexRfc4648Section10) {
  const std::map<std::string, std::string> vectors{
      {"", ""}, {"f", "co"}, {"fo", "cpng"}, {"foo", "cpnmu"}, {"foob", "cpnmuog"}, {"fooba", "cpnmuoj1"}, {"foobar", "cpnmuoj1e8"}};
  for (const auto& [in, out] : vectors) EXPECT_EQ(base32hex(std::vector<std::uint8_t>(in.begin(), in.end())), out) << in;
}

TEST_F(DnsDnssec, CanonicalOrderRfc4034Section6_1) {
  const std::vector<std::string> ordered{"example",   "a.example",       "yljkjljk.a.example", "Z.a.example",    "zABC.a.EXAMPLE",
                                         "z.example", "\\001.z.example", "*.z.example",        "\\200.z.example"};
  for (std::size_t i = 0; i < ordered.size(); ++i) {
    for (std::size_t j = 0; j < ordered.size(); ++j) {
      EXPECT_EQ(canonical_less(dns_name(ordered[i]), dns_name(ordered[j])), i < j) << ordered[i] << " " << ordered[j];
    }
  }
}

TEST_F(DnsDnssec, CanonicalRdataRfc4034Section6_2) {
  EXPECT_EQ(canonical_rdata(rr_type::mx, mx_rdata(10, "MAIL.Example.com")), mx_rdata(10, "mail.example.com"));
  EXPECT_EQ(canonical_rdata(rr_type::ns, name_rdata("NS.EXAMPLE")), name_rdata("ns.example"));
  const std::vector<std::uint8_t> txt{2, 'A', 'B'};
  EXPECT_EQ(canonical_rdata(rr_type::txt, txt), txt);
  const std::vector<std::uint8_t> malformed{3, 'A', 'B'};
  EXPECT_EQ(canonical_rdata(rr_type::ns, malformed), malformed);
  const Rrsig upper{rr_type::a, 15, 1, 60, 2, 1, 7, dns_name("EXAMPLE"), {9, 9}};
  Rrsig lower = upper;
  lower.signer = dns_name("example");
  EXPECT_EQ(canonical_rdata(rr_type::rrsig, rrsig_rdata(upper)), rrsig_rdata(lower));
  EXPECT_EQ(canonical_rdata(rr_type::rrsig, std::vector<std::uint8_t>{1, 2}), (std::vector<std::uint8_t>{1, 2}));
}

TEST_F(DnsDnssec, TypeBitmapRfc4034Section4_3) {
  std::vector<std::uint8_t> expected{0x00, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03, 0x04, 0x1b};
  expected.resize(expected.size() + 26, 0);
  expected.push_back(0x20);
  EXPECT_EQ(type_bitmap({rr_type::a, rr_type::mx, rr_type::rrsig, rr_type::nsec, 1234, rr_type::a}), expected);
  EXPECT_TRUE(type_bitmap({}).empty());
}

TEST_F(DnsDnssec, RrsigLabelsRfc4034Section3_1_3) {
  EXPECT_EQ(rrsig_labels(Name()), 0);
  EXPECT_EQ(rrsig_labels(dns_name("www.example.com")), 3);
  EXPECT_EQ(rrsig_labels(dns_name("*.example.com")), 2);
  EXPECT_EQ(rrsig_labels(dns_name("a*.example.com")), 3);
}

TEST_F(DnsDnssec, GeneratedKeysSignAndVerify) {
  const Ed25519Key key = Ed25519Key::generate(dnssec.ed25519_signer);
  const Ed25519Key other = Ed25519Key::generate(dnssec.ed25519_signer);
  EXPECT_NE(key.public_key(), other.public_key());
  const std::vector<std::uint8_t> message{1, 2, 3};
  const auto signature = key.sign(message);
  const auto spki = dnskey_spki(algorithm_ed25519, key.public_key());
  ASSERT_TRUE(spki);
  EXPECT_TRUE(dnssec.ed25519.verify(*spki, message, signature));
  EXPECT_FALSE(dnssec.ed25519.verify(*spki, std::vector<std::uint8_t>{1, 2, 4}, signature));
  EXPECT_FALSE(dnssec.ed25519.verify(*dnskey_spki(algorithm_ed25519, other.public_key()), message, signature));
  EXPECT_FALSE(dnssec.ed25519.verify(*spki, message, std::vector<std::uint8_t>(63, 0)));
  // A seed gives the same key each time; only 32 octets, and only through an Ed25519 signer.
  const std::vector<std::uint8_t> seed(32, 7);
  EXPECT_EQ(Ed25519Key::from_seed(dnssec.ed25519_signer, seed).public_key(), Ed25519Key::from_seed(dnssec.ed25519_signer, seed).public_key());
  EXPECT_THROW((void)Ed25519Key::from_seed(dnssec.ed25519_signer, std::vector<std::uint8_t>(31, 0)), std::invalid_argument);
}

TEST_F(DnsDnssec, VerificationRefusesWhatDoesNotMatch) {
  const Ed25519Key key = Ed25519Key::from_seed(dnssec.ed25519_signer, base64(rfc8080_keys[0].seed));
  const Ed25519Key other = Ed25519Key::from_seed(dnssec.ed25519_signer, base64(rfc8080_keys[1].seed));
  const std::vector<std::uint8_t> dnskey = dnskey_rdata(257, algorithm_ed25519, key.public_key());
  const std::uint16_t tag = key_tag(dnskey);
  const RRset a{dns_name("www.example.com"), rr_type::a, rr_class::in, 60, {a_rdata(1), a_rdata(2)}};
  const SignatureWindow window{1, 2};
  const std::vector<std::uint8_t> good = sign_rrset(a, key, tag, dns_name("example.com"), window);
  ASSERT_TRUE(verify_rrsig(a, good, dnskey, dnssec.ed25519));
  // The same RRset in another order, and with a record repeated, is the same RRset (RFC 4034 6.3).
  EXPECT_TRUE(verify_rrsig(RRset{a.owner, a.type, a.klass, a.ttl, {a_rdata(2), a_rdata(1), a_rdata(2)}}, good, dnskey, dnssec.ed25519));
  EXPECT_FALSE(verify_rrsig(RRset{a.owner, a.type, a.klass, a.ttl, {a_rdata(1)}}, good, dnskey, dnssec.ed25519));
  EXPECT_FALSE(verify_rrsig(RRset{a.owner, rr_type::aaaa, a.klass, a.ttl, a.rdatas}, good, dnskey, dnssec.ed25519));
  EXPECT_FALSE(verify_rrsig(a, sign_rrset(a, other, tag, dns_name("example.com"), window), dnskey, dnssec.ed25519));
  EXPECT_FALSE(verify_rrsig(a, sign_rrset(a, key, static_cast<std::uint16_t>(tag + 1), dns_name("example.com"), window), dnskey, dnssec.ed25519));
  EXPECT_FALSE(verify_rrsig(a, sign_rrset(a, key, tag, dns_name("example.net"), window), dnskey, dnssec.ed25519));  // signer above the owner
  EXPECT_FALSE(verify_rrsig(a, good, dnskey_rdata(257, 13, key.public_key()), dnssec.ed25519));
  EXPECT_FALSE(verify_rrsig(a, good, std::vector<std::uint8_t>(dnskey.begin(), dnskey.end() - 1), dnssec.ed25519));
  std::vector<std::uint8_t> protocol = dnskey;
  protocol[2] = 2;
  EXPECT_FALSE(verify_rrsig(a, good, protocol, dnssec.ed25519));
  Rrsig changed = *parse_rrsig(good);
  changed.algorithm = 13;
  EXPECT_FALSE(verify_rrsig(a, rrsig_rdata(changed), dnskey, dnssec.ed25519));
  changed = *parse_rrsig(good);
  changed.labels = 4;
  EXPECT_FALSE(verify_rrsig(a, rrsig_rdata(changed), dnskey, dnssec.ed25519));
  changed = *parse_rrsig(good);
  changed.original_ttl = 61;
  EXPECT_FALSE(verify_rrsig(a, rrsig_rdata(changed), dnskey, dnssec.ed25519));
  EXPECT_FALSE(verify_rrsig(a, std::vector<std::uint8_t>{1, 2, 3}, dnskey, dnssec.ed25519));
}

TEST_F(DnsDnssec, WildcardExpansionsVerifyRfc4035Section5_3_2) {
  const Ed25519Key key = Ed25519Key::from_seed(dnssec.ed25519_signer, base64(rfc8080_keys[0].seed));
  const std::vector<std::uint8_t> dnskey = dnskey_rdata(257, algorithm_ed25519, key.public_key());
  const RRset wildcard{dns_name("*.w.example.com"), rr_type::a, rr_class::in, 60, {a_rdata(1)}};
  const std::vector<std::uint8_t> rrsig = sign_rrset(wildcard, key, key_tag(dnskey), dns_name("example.com"), {1, 2});
  EXPECT_EQ(parse_rrsig(rrsig)->labels, 3);
  for (const char* expansion : {"x.w.example.com", "a.b.w.example.com"}) {
    EXPECT_TRUE(verify_rrsig(RRset{dns_name(expansion), rr_type::a, rr_class::in, 60, {a_rdata(1)}}, rrsig, dnskey, dnssec.ed25519)) << expansion;
  }
  EXPECT_FALSE(verify_rrsig(RRset{dns_name("x.v.example.com"), rr_type::a, rr_class::in, 60, {a_rdata(1)}}, rrsig, dnskey, dnssec.ed25519));
}

TEST_F(DnsDnssec, ParsesRrsigs) {
  EXPECT_FALSE(parse_rrsig(std::vector<std::uint8_t>(18, 0)));
  std::vector<std::uint8_t> unterminated(18, 0);
  unterminated.insert(unterminated.end(), {3, 'a', 'b', 'c'});
  EXPECT_FALSE(parse_rrsig(unterminated));
  std::vector<std::uint8_t> bad_label(18, 0);
  bad_label.insert(bad_label.end(), {64, 0});
  EXPECT_FALSE(parse_rrsig(bad_label));
  std::vector<std::uint8_t> root(18, 0);
  root.push_back(0);
  ASSERT_TRUE(parse_rrsig(root));
  EXPECT_TRUE(parse_rrsig(root)->signer.is_root());
  EXPECT_TRUE(parse_rrsig(root)->signature.empty());
}

// A DS for an Ed25519 key: tag, algorithm 15, SHA-256, digest.
std::vector<std::uint8_t> ed25519_ds() {
  std::vector<std::uint8_t> ds{0, 1, algorithm_ed25519, digest_sha256};
  ds.resize(36, 1);
  return ds;
}

// A zone to sign: a CNAME, a wildcard, an empty non-terminal, a secure and
// an insecure delegation with glue.
std::vector<Record> unsigned_zone(const std::vector<std::uint8_t>& dnskey) {
  return {
      record("example.com", rr_type::soa, 3600, soa_rdata("ns1.example.com", "admin.example.com", 300)),
      record("example.com", rr_type::ns, 3600, name_rdata("ns1.example.com")),
      record("example.com", rr_type::dnskey, 3600, dnskey),
      record("ns1.example.com", rr_type::a, 3600, a_rdata(1)),
      record("www.example.com", rr_type::a, 60, a_rdata(10)),
      record("alias.example.com", rr_type::cname, 60, name_rdata("www.example.com")),
      record("*.wild.example.com", rr_type::a, 60, a_rdata(30)),
      record("deep.a.b.example.com", rr_type::a, 60, a_rdata(31)),
      record("secure.example.com", rr_type::ns, 3600, name_rdata("ns.secure.example.com")),
      record("secure.example.com", rr_type::ds, 3600, ed25519_ds()),
      record("ns.secure.example.com", rr_type::a, 3600, a_rdata(40)),
      record("insecure.example.com", rr_type::ns, 3600, name_rdata("ns.insecure.example.com")),
      record("ns.insecure.example.com", rr_type::a, 3600, a_rdata(41)),
  };
}

struct Signed {
  std::map<std::pair<std::string, std::uint16_t>, RRset> rrsets;
  std::vector<Record> rrsigs;
  std::vector<Record> all;
};

Signed sign(const manannan::test::DnssecAdapters& dnssec, Denial denial, bool sign_dnskey = true, const std::vector<Record>& extra = {}) {
  const Ed25519Key key = Ed25519Key::from_seed(dnssec.ed25519_signer, base64(rfc8080_keys[0].seed));
  const std::vector<std::uint8_t> dnskey = dnskey_rdata(257, algorithm_ed25519, key.public_key());
  std::vector<Record> records = unsigned_zone(dnskey);
  records.insert(records.end(), extra.begin(), extra.end());
  Signed out;
  out.all = sign_zone(dns_name("example.com"), records, key, key_tag(dnskey), ZoneSigning{{1438207200, 1440021600}, denial, sign_dnskey, &dnssec.sha1});
  for (const Record& r : out.all) {
    if (r.type == rr_type::rrsig) {
      out.rrsigs.push_back(r);
      continue;
    }
    RRset& rrset = out.rrsets.try_emplace({r.name.lowered().to_text(), r.type}, RRset{r.name, r.type, r.klass, r.ttl, {}}).first->second;
    rrset.rdatas.push_back(r.rdata);
  }
  // Every RRSIG made verifies, against the zone's DNSKEY.
  for (const Record& r : out.rrsigs) {
    const Rrsig rrsig = *parse_rrsig(r.rdata);
    const RRset& rrset = out.rrsets.at({r.name.lowered().to_text(), rrsig.type_covered});
    if (rrsig.key_tag == key_tag(dnskey)) {
      EXPECT_TRUE(verify_rrsig(rrset, r.rdata, dnskey, dnssec.ed25519)) << r.name.to_text() << " " << rrsig.type_covered;
    }
  }
  // And the result loads as a zone.
  const Zone zone(dns_name("example.com"), out.all, &dnssec.sha1);
  return out;
}

std::vector<std::string> signed_types(const Signed& s, const char* owner) {
  std::vector<std::string> types;
  for (const Record& r : s.rrsigs) {
    if (r.name == dns_name(owner)) types.push_back(std::to_string(parse_rrsig(r.rdata)->type_covered));
  }
  std::sort(types.begin(), types.end());
  return types;
}

TEST_F(DnsDnssec, SignsAuthoritativeDataRfc4035Section2_2) {
  const Signed s = sign(dnssec, Denial::nsec);
  EXPECT_EQ(signed_types(s, "example.com"), (std::vector<std::string>{"2", "47", "48", "6"}));  // NS, NSEC, DNSKEY, SOA
  EXPECT_EQ(signed_types(s, "alias.example.com"), (std::vector<std::string>{"47", "5"}));
  EXPECT_EQ(signed_types(s, "*.wild.example.com"), (std::vector<std::string>{"1", "47"}));
  // At a cut, only DS and NSEC; glue never.
  EXPECT_EQ(signed_types(s, "secure.example.com"), (std::vector<std::string>{"43", "47"}));
  EXPECT_EQ(signed_types(s, "insecure.example.com"), (std::vector<std::string>{"47"}));
  EXPECT_TRUE(signed_types(s, "ns.secure.example.com").empty());
  EXPECT_TRUE(signed_types(s, "ns.insecure.example.com").empty());
  // Every RRSIG has the zone as signer, the window given, and the RRset's TTL.
  for (const Record& r : s.rrsigs) {
    const Rrsig rrsig = *parse_rrsig(r.rdata);
    EXPECT_EQ(rrsig.signer, dns_name("example.com"));
    EXPECT_EQ(rrsig.inception, 1438207200u);
    EXPECT_EQ(rrsig.expiration, 1440021600u);
    EXPECT_EQ(rrsig.original_ttl, r.ttl);
  }
}

// An NSEC RDATA's next name and type bitmap.
std::pair<Name, std::vector<std::uint8_t>> split_nsec(const std::vector<std::uint8_t>& rdata) {
  std::size_t pos = 0;
  while (rdata[pos] != 0) pos += 1 + rdata[pos];
  const auto end = rdata.begin() + static_cast<std::ptrdiff_t>(pos + 1);
  return {*Name::from_wire(std::vector<std::uint8_t>(rdata.begin(), end)), std::vector<std::uint8_t>(end, rdata.end())};
}

TEST_F(DnsDnssec, NsecChainRfc4035Section2_3) {
  const Signed s = sign(dnssec, Denial::nsec);
  // Canonical order over the authoritative names: no glue, no empty non-terminals.
  const std::vector<std::string> chain{"example.com.",     "alias.example.com.",  "deep.a.b.example.com.", "insecure.example.com.",
                                       "ns1.example.com.", "secure.example.com.", "*.wild.example.com.",   "www.example.com."};
  for (std::size_t i = 0; i < chain.size(); ++i) {
    const RRset& nsec = s.rrsets.at({chain[i], rr_type::nsec});
    ASSERT_EQ(nsec.rdatas.size(), 1u);
    EXPECT_EQ(nsec.ttl, 300u);  // the lower of the SOA's TTL and MINIMUM
    EXPECT_EQ(split_nsec(nsec.rdatas[0]).first, dns_name(chain[(i + 1) % chain.size()])) << chain[i];
  }
  std::size_t nsecs = 0;
  for (const auto& [k, rrset] : s.rrsets) nsecs += rrset.type == rr_type::nsec;
  EXPECT_EQ(nsecs, chain.size());
  // Bitmaps: the apex's types; at a cut, NS (and DS) with RRSIG and NSEC.
  auto bitmap_of = [&](const std::string& owner) { return split_nsec(s.rrsets.at({owner, rr_type::nsec}).rdatas[0]).second; };
  EXPECT_EQ(bitmap_of("example.com."), type_bitmap({rr_type::soa, rr_type::ns, rr_type::dnskey, rr_type::rrsig, rr_type::nsec}));
  EXPECT_EQ(bitmap_of("insecure.example.com."), type_bitmap({rr_type::ns, rr_type::rrsig, rr_type::nsec}));
  EXPECT_EQ(bitmap_of("secure.example.com."), type_bitmap({rr_type::ns, rr_type::ds, rr_type::rrsig, rr_type::nsec}));
}

TEST_F(DnsDnssec, Nsec3ChainRfc5155Section7_1) {
  const Signed s = sign(dnssec, Denial::nsec3);
  // NSEC3PARAM at the apex: SHA-1, no flags, no extra iterations, no salt (RFC 9276).
  EXPECT_EQ(s.rrsets.at({"example.com.", rr_type::nsec3param}).rdatas[0], (std::vector<std::uint8_t>{1, 0, 0, 0, 0}));
  EXPECT_EQ(signed_types(s, "example.com"), (std::vector<std::string>{"2", "48", "51", "6"}));
  // One NSEC3 per authoritative name and per empty non-terminal (b and a.b, wild).
  std::map<std::string, std::string> expected;
  for (const char* name : {"example.com", "*.wild.example.com", "wild.example.com", "alias.example.com", "deep.a.b.example.com", "a.b.example.com",
                           "b.example.com", "insecure.example.com", "ns1.example.com", "secure.example.com", "www.example.com"}) {
    expected[base32hex(nsec3_hash(dns_name(name), {}, 0, dnssec.sha1)) + ".example.com."] = name;
  }
  std::vector<std::string> owners;
  for (const auto& [k, rrset] : s.rrsets) {
    if (rrset.type == rr_type::nsec3) owners.push_back(k.first);
  }
  ASSERT_EQ(owners.size(), expected.size());
  for (const std::string& owner : owners) EXPECT_EQ(expected.count(owner), 1u) << owner;
  // Each points to the next hash, the last to the first; the bitmap is the original name's types.
  std::vector<std::string> sorted(owners);
  std::sort(sorted.begin(), sorted.end());
  for (std::size_t i = 0; i < sorted.size(); ++i) {
    const std::vector<std::uint8_t>& rdata = s.rrsets.at({sorted[i], rr_type::nsec3}).rdatas[0];
    ASSERT_GE(rdata.size(), 26u);
    EXPECT_EQ(std::vector<std::uint8_t>(rdata.begin(), rdata.begin() + 6), (std::vector<std::uint8_t>{1, 0, 0, 0, 0, 20}));
    EXPECT_EQ(base32hex(std::vector<std::uint8_t>(rdata.begin() + 6, rdata.begin() + 26)) + ".example.com.", sorted[(i + 1) % sorted.size()]);
    const std::vector<std::uint8_t> bitmap(rdata.begin() + 26, rdata.end());
    const std::string& original = expected[sorted[i]];
    if (original == "b.example.com" || original == "a.b.example.com" || original == "wild.example.com") {
      EXPECT_TRUE(bitmap.empty()) << original;
    }
    if (original == "insecure.example.com") {
      EXPECT_EQ(bitmap, type_bitmap({rr_type::ns})) << original;
    }
    if (original == "secure.example.com") {
      EXPECT_EQ(bitmap, type_bitmap({rr_type::ns, rr_type::ds, rr_type::rrsig})) << original;
    }
    if (original == "example.com") {
      EXPECT_EQ(bitmap, type_bitmap({rr_type::soa, rr_type::ns, rr_type::dnskey, rr_type::nsec3param, rr_type::rrsig})) << original;
    }
    EXPECT_EQ(signed_types(s, sorted[i].c_str()), (std::vector<std::string>{"50"})) << sorted[i];
  }
}

TEST_F(DnsDnssec, KeySigningKeyRrsigsAreKept) {
  // Not signing the DNSKEY RRset leaves it to the key-signing key, whose RRSIG comes in with the records.
  Signed s = sign(dnssec, Denial::nsec, false);
  EXPECT_EQ(signed_types(s, "example.com"), (std::vector<std::string>{"2", "47", "6"}));
  Rrsig given{rr_type::dnskey, 15, 2, 3600, 2, 1, 4242, dns_name("example.com"), std::vector<std::uint8_t>(64, 7)};
  s = sign(dnssec, Denial::nsec, true, {Record{dns_name("example.com"), rr_type::rrsig, rr_class::in, 3600, rrsig_rdata(given)}});
  EXPECT_EQ(signed_types(s, "example.com"), (std::vector<std::string>{"2", "47", "48", "6"}));  // the given one, not a second
  std::size_t dnskey_sigs = 0;
  for (const Record& r : s.rrsigs) dnskey_sigs += parse_rrsig(r.rdata)->type_covered == rr_type::dnskey;
  EXPECT_EQ(dnskey_sigs, 1u);
}

TEST_F(DnsDnssec, SigningRefusesAZoneWithoutItsSoa) {
  const Ed25519Key key = Ed25519Key::generate(dnssec.ed25519_signer);
  EXPECT_THROW((void)sign_zone(dns_name("example.com"), {record("www.example.com", rr_type::a, 60, a_rdata(1))}, key, 1,
                               ZoneSigning{{}, Denial::nsec3, false, &dnssec.sha1}),
               std::invalid_argument);
  const std::string long_label(63, 'a');
  const Name long_origin = dns_name(long_label + "." + long_label + "." + long_label + "." + std::string(30, 'a'));
  EXPECT_THROW((void)sign_zone(long_origin,
                               {Record{long_origin, rr_type::soa, rr_class::in, 60, soa_rdata("ns.example", "admin.example", 60)},
                                Record{long_origin, rr_type::ns, rr_class::in, 60, name_rdata("ns.example")}},
                               key, 1, ZoneSigning{{}, Denial::nsec3, false, &dnssec.sha1}),
               std::invalid_argument);
}

// Decision 40: NSEC3 without SHA-1, where the root refuses it, is refused
// rather than signed with something else; NSEC needs none.
TEST_F(DnsDnssec, SigningRefusesNsec3WithoutSha1) {
  const Ed25519Key key = Ed25519Key::from_seed(dnssec.ed25519_signer, base64(rfc8080_keys[0].seed));
  const std::vector<std::uint8_t> dnskey = dnskey_rdata(257, algorithm_ed25519, key.public_key());
  EXPECT_THROW((void)sign_zone(dns_name("example.com"), unsigned_zone(dnskey), key, key_tag(dnskey), ZoneSigning{{1, 2}, Denial::nsec3, true}),
               std::invalid_argument);
  EXPECT_NO_THROW((void)sign_zone(dns_name("example.com"), unsigned_zone(dnskey), key, key_tag(dnskey), ZoneSigning{{1, 2}, Denial::nsec, true}));
}
}  // namespace
