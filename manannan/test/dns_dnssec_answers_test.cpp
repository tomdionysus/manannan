//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The engine's DNSSEC answers, from a zone signed by sign_zone. Clauses
// proved:
// - RFC 3225 3: DNSSEC records only to a query with DO set.
// - RFC 4035 3.1.1: each RRset with the RRSIGs that cover it, which verify.
// - RFC 4035 3.1.3.1 and RFC 5155 7.2.3: NODATA with the NSEC or NSEC3 of
//   the name.
// - RFC 4035 3.1.3.2 and RFC 5155 7.2.2: NXDOMAIN with the closest encloser
//   proof and the denial of the wildcard.
// - RFC 4035 3.1.3.3 and RFC 5155 7.2.6: a wildcard answer with the denial
//   of the name asked.
// - RFC 4035 3.1.4 and RFC 5155 7.2.7: a referral with the DS and its RRSIG,
//   or the proof that there is no DS.
// - RFC 4035 3.1.4.1: the DS at a cut answered by the parent.
// Each proof is checked against the hashes and the canonical order, not
// against what the engine would make.

#include <gtest/gtest.h>

#include <algorithm>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "fixtures/dns_zone.h"
#include "manannan/dns/dnssec.h"
#include "manannan/dns/engine.h"
#include "manannan/dns/writer.h"
#include "manannan/test/fixtures/crypto.h"

namespace {
using namespace manannan::dns;
using manannan::test::a_rdata;
using manannan::test::dns_name;
using manannan::test::name_rdata;
using manannan::test::record;
using manannan::test::soa_rdata;

struct SignedZone {
  std::vector<std::uint8_t> dnskey;
  std::shared_ptr<Catalog> catalog;
};

// A zone signed by a new key, through `dnssec`.
SignedZone signed_zone(Denial denial, const manannan::test::DnssecAdapters& dnssec) {
  const Ed25519Key key = Ed25519Key::generate(dnssec.ed25519_signer);
  SignedZone out;
  out.dnskey = dnskey_rdata(257, algorithm_ed25519, key.public_key());
  const Ed25519Key child = Ed25519Key::generate(dnssec.ed25519_signer);
  const std::vector<Record> records{
      record("example.com", rr_type::soa, 3600, soa_rdata("ns1.example.com", "admin.example.com", 300)),
      record("example.com", rr_type::ns, 3600, name_rdata("ns1.example.com")),
      record("example.com", rr_type::dnskey, 3600, out.dnskey),
      record("ns1.example.com", rr_type::a, 3600, a_rdata(1)),
      record("www.example.com", rr_type::a, 60, a_rdata(10)),
      record("*.wild.example.com", rr_type::a, 60, a_rdata(30)),
      record("deep.a.b.example.com", rr_type::a, 60, a_rdata(31)),
      record("secure.example.com", rr_type::ns, 3600, name_rdata("ns.secure.example.com")),
      record("secure.example.com", rr_type::ds, 3600,
             ds_rdata(dns_name("secure.example.com"), dnskey_rdata(257, algorithm_ed25519, child.public_key()), dnssec.sha256)),
      record("ns.secure.example.com", rr_type::a, 3600, a_rdata(40)),
      record("insecure.example.com", rr_type::ns, 3600, name_rdata("ns.insecure.example.com")),
      record("ns.insecure.example.com", rr_type::a, 3600, a_rdata(41)),
  };
  const auto signed_records = sign_zone(dns_name("example.com"), records, key, key_tag(out.dnskey), ZoneSigning{{1, 0xffffffffu}, denial, true, &dnssec.sha1});
  out.catalog = std::make_shared<Catalog>();
  out.catalog->add(std::make_shared<const Zone>(dns_name("example.com"), signed_records, &dnssec.sha1));
  return out;
}

Message ask(const Catalog& catalog, const std::string& name, std::uint16_t type, bool dnssec_ok = true) {
  Writer writer;
  writer.header().id = 9;
  EXPECT_TRUE(writer.add_question({dns_name(name), type, rr_class::in}));
  EXPECT_TRUE(writer.add_edns(Edns{.udp_payload_size = 4096, .dnssec_ok = dnssec_ok}));
  Message message;
  EXPECT_EQ(parse_message(respond(catalog, writer.finish(), Transport::tcp), message), ParseError::none);
  return message;
}

std::vector<const Record*> of_type(const std::vector<Record>& records, std::uint16_t type) {
  std::vector<const Record*> found;
  for (const auto& r : records)
    if (r.type == type) found.push_back(&r);
  return found;
}

// Every RRSIG in a section verifies against the zone's key, and every other
// RRset there has one.
void expect_signed(const std::vector<Record>& section, const std::vector<std::uint8_t>& dnskey, const dannan::crypto::Verifier& ed25519) {
  std::map<std::pair<std::string, std::uint16_t>, RRset> rrsets;
  for (const auto& r : section) {
    if (r.type == rr_type::rrsig) continue;
    rrsets.try_emplace({r.name.lowered().to_text(), r.type}, RRset{r.name, r.type, r.klass, r.ttl, {}}).first->second.rdatas.push_back(r.rdata);
  }
  std::set<std::pair<std::string, std::uint16_t>> covered;
  for (const auto& r : section) {
    if (r.type != rr_type::rrsig) continue;
    const Rrsig rrsig = *parse_rrsig(r.rdata);
    const auto key = std::make_pair(r.name.lowered().to_text(), rrsig.type_covered);
    ASSERT_TRUE(rrsets.count(key)) << "an RRSIG for an RRset not sent: " << key.first << " " << key.second;
    EXPECT_TRUE(verify_rrsig(rrsets.at(key), r.rdata, dnskey, ed25519)) << key.first << " " << key.second;
    covered.insert(key);
  }
  for (const auto& [key, rrset] : rrsets) EXPECT_TRUE(covered.count(key)) << "no RRSIG for " << key.first << " " << key.second;
}

// An NSEC3's owner hash and next hash, as base32hex.
std::pair<std::string, std::string> nsec3_span(const Record& r) {
  const std::string owner = r.name.lowered().to_text();
  const std::size_t salt = r.rdata[4];
  const std::size_t length = r.rdata[5 + salt];
  const std::vector<std::uint8_t> next(r.rdata.begin() + 6 + static_cast<std::ptrdiff_t>(salt),
                                       r.rdata.begin() + 6 + static_cast<std::ptrdiff_t>(salt + length));
  return {owner.substr(0, owner.find('.')), base32hex(next)};
}

std::string hashed(const std::string& name, const dannan::crypto::Hash& sha1) { return base32hex(nsec3_hash(dns_name(name), {}, 0, sha1)); }

bool nsec3_matches(const std::vector<Record>& authority, const std::string& name, const dannan::crypto::Hash& sha1) {
  for (const auto* r : of_type(authority, rr_type::nsec3))
    if (nsec3_span(*r).first == hashed(name, sha1)) return true;
  return false;
}

bool nsec3_covers(const std::vector<Record>& authority, const std::string& name, const dannan::crypto::Hash& sha1) {
  const std::string hash = hashed(name, sha1);
  for (const auto* r : of_type(authority, rr_type::nsec3)) {
    const auto [owner, next] = nsec3_span(*r);
    if (owner < next ? (owner < hash && hash < next) : (hash > owner || hash < next)) return true;
  }
  return false;
}

class DnsDnssecAnswers : public ::testing::Test {
 protected:
  const manannan::test::DnssecAdapters dnssec;
};

TEST_F(DnsDnssecAnswers, SignsEachAnswerOnlyWhenAskedRfc4035Section3_1_1) {
  const SignedZone zone = signed_zone(Denial::nsec3, dnssec);
  Message m = ask(*zone.catalog, "www.example.com", rr_type::a);
  EXPECT_EQ(of_type(m.answers, rr_type::a).size(), 1u);
  EXPECT_EQ(of_type(m.answers, rr_type::rrsig).size(), 1u);
  expect_signed(m.answers, zone.dnskey, dnssec.ed25519);
  EXPECT_FALSE(m.header.ad);  // an authoritative server never sets AD
  // The DNSKEY RRset, signed.
  m = ask(*zone.catalog, "example.com", rr_type::dnskey);
  EXPECT_EQ(of_type(m.answers, rr_type::dnskey).size(), 1u);
  expect_signed(m.answers, zone.dnskey, dnssec.ed25519);
  // Without DO, no DNSSEC records (RFC 3225 3).
  m = ask(*zone.catalog, "www.example.com", rr_type::a, false);
  EXPECT_TRUE(of_type(m.answers, rr_type::rrsig).empty());
  m = ask(*zone.catalog, "nothing.example.com", rr_type::a, false);
  EXPECT_TRUE(of_type(m.authorities, rr_type::nsec3).empty());
}

TEST_F(DnsDnssecAnswers, ProvesNoDataRfc5155Section7_2_3) {
  const SignedZone zone = signed_zone(Denial::nsec3, dnssec);
  const Message m = ask(*zone.catalog, "www.example.com", rr_type::txt);
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_TRUE(m.answers.empty());
  EXPECT_TRUE(nsec3_matches(m.authorities, "www.example.com", dnssec.sha1));
  expect_signed(m.authorities, zone.dnskey, dnssec.ed25519);
}

TEST_F(DnsDnssecAnswers, ProvesANameDoesNotExistRfc5155Section7_2_2) {
  const SignedZone zone = signed_zone(Denial::nsec3, dnssec);
  // The closest encloser of x.y.www is www: it matches, y.www (the next closer) and *.www are covered.
  const Message m = ask(*zone.catalog, "x.y.www.example.com", rr_type::a);
  EXPECT_EQ(m.header.rcode, rcode::nxdomain);
  EXPECT_TRUE(nsec3_matches(m.authorities, "www.example.com", dnssec.sha1));
  EXPECT_TRUE(nsec3_covers(m.authorities, "y.www.example.com", dnssec.sha1));
  EXPECT_TRUE(nsec3_covers(m.authorities, "*.www.example.com", dnssec.sha1));
  EXPECT_EQ(of_type(m.authorities, rr_type::soa).size(), 1u);
  expect_signed(m.authorities, zone.dnskey, dnssec.ed25519);
}

TEST_F(DnsDnssecAnswers, ProvesAWildcardAnswerRfc5155Section7_2_6) {
  const SignedZone zone = signed_zone(Denial::nsec3, dnssec);
  const Message m = ask(*zone.catalog, "host.wild.example.com", rr_type::a);
  ASSERT_EQ(of_type(m.answers, rr_type::a).size(), 1u);
  // The RRSIG's labels say it was synthesized from *.wild (RFC 4035 5.3.2).
  const auto sigs = of_type(m.answers, rr_type::rrsig);
  ASSERT_EQ(sigs.size(), 1u);
  EXPECT_EQ(parse_rrsig(sigs.front()->rdata)->labels, 3);
  EXPECT_TRUE(nsec3_covers(m.authorities, "host.wild.example.com", dnssec.sha1));
  expect_signed(m.authorities, zone.dnskey, dnssec.ed25519);
  // A wildcard without the type: the closest encloser, the next closer, and the wildcard's own NSEC3 (7.2.5).
  const Message nodata = ask(*zone.catalog, "host.wild.example.com", rr_type::txt);
  EXPECT_EQ(nodata.header.rcode, rcode::noerror);
  EXPECT_TRUE(nsec3_matches(nodata.authorities, "wild.example.com", dnssec.sha1));
  EXPECT_TRUE(nsec3_covers(nodata.authorities, "host.wild.example.com", dnssec.sha1));
  EXPECT_TRUE(nsec3_matches(nodata.authorities, "*.wild.example.com", dnssec.sha1));
}

TEST_F(DnsDnssecAnswers, RefersWithTheDsOrItsAbsenceRfc4035Section3_1_4) {
  const SignedZone zone = signed_zone(Denial::nsec3, dnssec);
  Message m = ask(*zone.catalog, "host.secure.example.com", rr_type::a);
  EXPECT_FALSE(m.header.aa);
  EXPECT_EQ(of_type(m.authorities, rr_type::ds).size(), 1u);
  // The NS at a cut is not signed (RFC 4035 2.2); the DS is.
  bool ds_signed = false;
  for (const auto* r : of_type(m.authorities, rr_type::rrsig)) ds_signed |= parse_rrsig(r->rdata)->type_covered == rr_type::ds;
  EXPECT_TRUE(ds_signed);
  // An unsigned delegation: the NSEC3 of the cut, without DS in its bitmap (7.2.7).
  m = ask(*zone.catalog, "host.insecure.example.com", rr_type::a);
  EXPECT_TRUE(of_type(m.authorities, rr_type::ds).empty());
  EXPECT_TRUE(nsec3_matches(m.authorities, "insecure.example.com", dnssec.sha1));
  // The DS itself is the parent's to answer, authoritatively (RFC 4035 3.1.4.1).
  m = ask(*zone.catalog, "secure.example.com", rr_type::ds);
  EXPECT_TRUE(m.header.aa);
  EXPECT_EQ(of_type(m.answers, rr_type::ds).size(), 1u);
  expect_signed(m.answers, zone.dnskey, dnssec.ed25519);
  m = ask(*zone.catalog, "insecure.example.com", rr_type::ds);
  EXPECT_TRUE(m.header.aa);
  EXPECT_TRUE(m.answers.empty());
  EXPECT_TRUE(nsec3_matches(m.authorities, "insecure.example.com", dnssec.sha1));
}

TEST_F(DnsDnssecAnswers, ProvesDenialByNsecRfc4035Section3_1_3) {
  const SignedZone zone = signed_zone(Denial::nsec, dnssec);
  // NXDOMAIN: an NSEC covering the name, and one covering the wildcard.
  Message m = ask(*zone.catalog, "nothing.example.com", rr_type::a);
  EXPECT_EQ(m.header.rcode, rcode::nxdomain);
  const auto nsecs = of_type(m.authorities, rr_type::nsec);
  ASSERT_FALSE(nsecs.empty());
  const auto covers = [&](const std::string& name) {
    for (const auto* r : nsecs) {
      // The NSEC's next name is the RDATA's first name.
      const auto end = std::find(r->rdata.begin(), r->rdata.end(), 0);
      const Name next = *Name::from_wire(std::vector<std::uint8_t>(r->rdata.begin(), end + 1));
      const Name target = dns_name(name);
      const bool after_owner = canonical_less(r->name, target);
      const bool before_next = canonical_less(target, next) || next == dns_name("example.com");
      if (after_owner && before_next) return true;
    }
    return false;
  };
  EXPECT_TRUE(covers("nothing.example.com"));
  EXPECT_TRUE(covers("*.example.com"));
  expect_signed(m.authorities, zone.dnskey, dnssec.ed25519);
  // NODATA: the NSEC at the name itself.
  m = ask(*zone.catalog, "www.example.com", rr_type::txt);
  ASSERT_EQ(of_type(m.authorities, rr_type::nsec).size(), 1u);
  EXPECT_EQ(of_type(m.authorities, rr_type::nsec).front()->name, dns_name("www.example.com"));
}

TEST_F(DnsDnssecAnswers, LeavesAnUnsignedZoneAsItWas) {
  Catalog catalog;
  catalog.add(std::make_shared<const Zone>(dns_name("example.org"),
                                           std::vector<Record>{record("example.org", rr_type::soa, 600, soa_rdata("ns.example.org", "admin.example.org", 60)),
                                                               record("example.org", rr_type::ns, 600, name_rdata("ns.example.org"))},
                                           nullptr));
  const Message m = ask(catalog, "nothing.example.org", rr_type::a);
  EXPECT_EQ(m.header.rcode, rcode::nxdomain);
  EXPECT_EQ(m.authorities.size(), 1u);
}

}  // namespace
