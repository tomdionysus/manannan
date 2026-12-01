//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The recursor validating (RFC 4035 5) over an in-memory signed hierarchy:
// a root and a top-level domain signed with NSEC, a leaf signed with NSEC3,
// an unsigned delegation proven so by the parent's NSEC, and a zone whose
// DS names a key it does not sign with. Clauses proved: the chain of trust
// from a trust anchor down through DS and DNSKEY (5.1 to 5.3); AD on what is
// secure when the client asks with DO or AD (RFC 6840 5.8), RRSIGs given
// back with DO; secure denials by NSEC3 (RFC 5155 8.4, 8.5); an insecure
// delegation answered plainly (5.2); bogus data, altered in flight or
// signed by a key the parent does not name, answered SERVFAIL (5.5).

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "fixtures/dns_zone.h"
#include "manannan/dns/dnssec.h"
#include "manannan/dns/engine.h"
#include "manannan/dns/recursor.h"
#include "manannan/dns/writer.h"

namespace {
using namespace manannan::dns;
using manannan::test::a_rdata;
using manannan::test::dns_name;
using manannan::test::name_rdata;
using manannan::test::record;
using manannan::test::soa_rdata;

const ServerAddress root_server{10, 0, 0, 1};
const ServerAddress tld_server{10, 0, 0, 2};
const ServerAddress leaf_server{10, 0, 0, 3};

std::string key(const ServerAddress& a) { return std::string(a.begin(), a.end()); }
std::vector<std::uint8_t> v4(ServerAddress a) { return a; }

std::uint32_t now() {
  return static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

struct Signer {
  Ed25519Key key = Ed25519Key::generate();
  std::vector<std::uint8_t> dnskey() const { return dnskey_rdata(257, algorithm_ed25519, key.public_key()); }
};

std::shared_ptr<const Zone> zone(const std::string& origin, std::vector<Record> records, const Signer* signer, Denial denial) {
  const std::string under = origin == "." ? "root." : origin;
  records.push_back(record(origin, rr_type::soa, 3600, soa_rdata("ns." + under, "h." + under, 300)));
  if (signer) {
    records.push_back(record(origin, rr_type::dnskey, 3600, signer->dnskey()));
    records = sign_zone(dns_name(origin), records, signer->key, key_tag(signer->dnskey()), ZoneSigning{{now() - 3600, now() + 30 * 86400}, denial, true});
  }
  return std::make_shared<const Zone>(dns_name(origin), records);
}

struct Signed {
  Signer root, tld, leaf, named, other;
  std::map<std::string, std::shared_ptr<Catalog>> servers;
  bool tamper = false;
  bool strip_proofs = false;

  Signed() {
    auto r = std::make_shared<Catalog>();
    r->add(zone(".",
                {record(".", rr_type::ns, 3600, name_rdata("a.root.")), record("a.root.", rr_type::a, 3600, v4(root_server)),
                 record("test.", rr_type::ns, 3600, name_rdata("ns.test.")), record("ns.test.", rr_type::a, 3600, v4(tld_server)),
                 record("test.", rr_type::ds, 3600, ds_rdata(dns_name("test."), tld.dnskey()))},
                &root, Denial::nsec));
    auto t = std::make_shared<Catalog>();
    t->add(
        zone("test.",
             {record("test.", rr_type::ns, 3600, name_rdata("ns.test.")), record("ns.test.", rr_type::a, 3600, v4(tld_server)),
              record("example.test.", rr_type::ns, 3600, name_rdata("ns.example.test.")), record("ns.example.test.", rr_type::a, 3600, v4(leaf_server)),
              record("example.test.", rr_type::ds, 3600, ds_rdata(dns_name("example.test."), leaf.dnskey())),
              record("insecure.test.", rr_type::ns, 3600, name_rdata("ns.insecure.test.")), record("ns.insecure.test.", rr_type::a, 3600, v4(leaf_server)),
              // Its DS names one key; the zone signs with another.
              record("bogus.test.", rr_type::ns, 3600, name_rdata("ns.bogus.test.")), record("ns.bogus.test.", rr_type::a, 3600, v4(leaf_server)),
              record("bogus.test.", rr_type::ds, 3600, ds_rdata(dns_name("bogus.test."), named.dnskey())), record("*.wild.test.", rr_type::a, 60, a_rdata(90))},
             &tld, Denial::nsec));
    auto l = std::make_shared<Catalog>();
    l->add(zone("example.test.",
                {record("example.test.", rr_type::ns, 3600, name_rdata("ns.example.test.")), record("ns.example.test.", rr_type::a, 3600, v4(leaf_server)),
                 record("www.example.test.", rr_type::a, 60, a_rdata(80)), record("alias.example.test.", rr_type::cname, 60, name_rdata("www.example.test.")),
                 record("*.wild.example.test.", rr_type::a, 60, a_rdata(91))},
                &leaf, Denial::nsec3));
    l->add(zone("insecure.test.",
                {record("insecure.test.", rr_type::ns, 3600, name_rdata("ns.insecure.test.")), record("www.insecure.test.", rr_type::a, 60, a_rdata(81))},
                nullptr, Denial::nsec));
    l->add(zone("bogus.test.", {record("bogus.test.", rr_type::ns, 3600, name_rdata("ns.bogus.test.")), record("www.bogus.test.", rr_type::a, 60, a_rdata(82))},
                &other, Denial::nsec3));
    servers = {{key(root_server), r}, {key(tld_server), t}, {key(leaf_server), l}};
  }

  Exchange exchange() {
    return [this](const ServerAddress& address, std::span<const std::uint8_t> query) -> std::optional<std::vector<std::uint8_t>> {
      if (!servers.count(key(address))) return std::nullopt;
      auto response = respond(*servers.at(key(address)), query, Transport::tcp);
      if (tamper) {
        // An answer altered in flight: its signature no longer holds.
        Message m;
        if (parse_message(response, m) == ParseError::none) {
          for (auto& r : m.answers)
            if (r.type == rr_type::a && r.name == dns_name("www.example.test.")) r.rdata = a_rdata(66);
          response = *write_message(m);
        }
      }
      if (strip_proofs) {
        // An answer stripped of the proof beside it: a wildcard expansion with no proof the name is absent.
        Message m;
        if (parse_message(response, m) == ParseError::none && !m.answers.empty()) {
          std::erase_if(m.authorities, [](const Record& r) { return r.type == rr_type::nsec || r.type == rr_type::nsec3 || r.type == rr_type::rrsig; });
          response = *write_message(m);
        }
      }
      return response;
    };
  }

  std::unique_ptr<Recursor> recursor(bool validate = true) {
    auto out = std::make_unique<Recursor>(std::vector<ServerAddress>{root_server}, exchange(), RecursorLimits{.validate = validate});
    out->trust({ds_rdata(Name(), root.dnskey())});
    return out;
  }
};

Message ask(Recursor& recursor, const std::string& name, std::uint16_t type = rr_type::a, bool dnssec_ok = true) {
  Writer writer;
  writer.header().id = 0x4242;
  writer.header().rd = true;
  EXPECT_TRUE(writer.add_question({dns_name(name), type, rr_class::in}));
  if (dnssec_ok) {
    EXPECT_TRUE(writer.add_edns(Edns{.udp_payload_size = 1232, .dnssec_ok = true}));
  }
  Message m;
  EXPECT_EQ(parse_message(recursor.resolve(writer.finish()), m), ParseError::none);
  return m;
}

std::size_t count(const std::vector<Record>& records, std::uint16_t type) {
  return static_cast<std::size_t>(std::count_if(records.begin(), records.end(), [&](const Record& r) { return r.type == type; }));
}

TEST(DnsValidation, AnswersSecureDataWithADRfc4035Section5) {
  Signed s;
  auto recursor_ = s.recursor();
  Recursor& recursor = *recursor_;
  Message m = ask(recursor, "www.example.test");
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_TRUE(m.header.ad);
  EXPECT_EQ(count(m.answers, rr_type::a), 1u);
  EXPECT_EQ(count(m.answers, rr_type::rrsig), 1u);  // given back with DO
  // A CNAME chain, each link signed.
  m = ask(recursor, "alias.example.test");
  EXPECT_TRUE(m.header.ad);
  EXPECT_EQ(count(m.answers, rr_type::cname), 1u);
  EXPECT_EQ(count(m.answers, rr_type::a), 1u);
  // Without DO or AD asked: no AD, no RRSIGs (RFC 6840 5.8).
  m = ask(recursor, "www.example.test", rr_type::a, false);
  EXPECT_FALSE(m.header.ad);
  EXPECT_EQ(count(m.answers, rr_type::rrsig), 0u);
}

TEST(DnsValidation, ProvesDenialsByNsec3Rfc5155Section8) {
  Signed s;
  auto recursor_ = s.recursor();
  Recursor& recursor = *recursor_;
  Message m = ask(recursor, "nothing.example.test");
  EXPECT_EQ(m.header.rcode, rcode::nxdomain);
  EXPECT_TRUE(m.header.ad);
  EXPECT_GT(count(m.authorities, rr_type::nsec3), 0u);
  m = ask(recursor, "www.example.test", rr_type::aaaa);
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_TRUE(m.answers.empty());
  EXPECT_TRUE(m.header.ad);
}

TEST(DnsValidation, ProvesWildcardExpansionsRfc4035Section5_3_4) {
  Signed s;
  auto recursor_ = s.recursor();
  Recursor& recursor = *recursor_;
  // Under NSEC3 (RFC 5155 8.8) and under NSEC: answered, secure, the proof given back with DO.
  for (const auto& [name, octet] : {std::pair{"x.wild.example.test", 91}, std::pair{"x.wild.test", 90}}) {
    const Message m = ask(recursor, name);
    EXPECT_EQ(m.header.rcode, rcode::noerror) << name;
    EXPECT_TRUE(m.header.ad) << name;
    ASSERT_EQ(count(m.answers, rr_type::a), 1u) << name;
    EXPECT_EQ(m.answers.front().rdata, a_rdata(static_cast<std::uint8_t>(octet))) << name;
    EXPECT_GT(count(m.authorities, rr_type::nsec3) + count(m.authorities, rr_type::nsec), 0u) << name;
  }
  // The proof stripped away: a signature alone does not show the name is absent.
  Signed t;
  t.strip_proofs = true;
  auto stripped = t.recursor();
  EXPECT_EQ(ask(*stripped, "x.wild.example.test").header.rcode, rcode::servfail);
  EXPECT_EQ(ask(*stripped, "x.wild.test").header.rcode, rcode::servfail);
  // Names that are not expansions need no proof.
  EXPECT_EQ(ask(*stripped, "www.example.test").header.rcode, rcode::noerror);
}

TEST(DnsValidation, AnswersAnInsecureDelegationPlainlyRfc4035Section5_2) {
  Signed s;
  auto recursor_ = s.recursor();
  Recursor& recursor = *recursor_;
  const Message m = ask(recursor, "www.insecure.test");
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_FALSE(m.header.ad);
  ASSERT_EQ(count(m.answers, rr_type::a), 1u);
}

TEST(DnsValidation, AnswersBogusDataSERVFAILRfc4035Section5_5) {
  Signed s;
  auto recursor_ = s.recursor();
  Recursor& recursor = *recursor_;
  // Signed by a key its parent's DS does not name.
  EXPECT_EQ(ask(recursor, "www.bogus.test").header.rcode, rcode::servfail);
  // Not validating: answered as it came.
  auto trusting = s.recursor(false);
  EXPECT_EQ(ask(*trusting, "www.bogus.test").header.rcode, rcode::noerror);
  // Altered in flight.
  Signed t;
  t.tamper = true;
  auto tampered = t.recursor();
  EXPECT_EQ(ask(*tampered, "www.example.test").header.rcode, rcode::servfail);
  // A trust anchor the root does not match: everything below it is bogus.
  Signed u;
  Recursor wrong({root_server}, u.exchange(), RecursorLimits{.validate = true});
  wrong.trust({ds_rdata(Name(), u.other.dnskey())});
  EXPECT_EQ(ask(wrong, "www.example.test").header.rcode, rcode::servfail);
}

}  // namespace
