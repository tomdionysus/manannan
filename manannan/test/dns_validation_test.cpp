//
// Manannan - distributed DNS backend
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
#include <array>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "fixtures/clocks.h"
#include "fixtures/crypto.h"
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
const ServerAddress child_server{10, 0, 0, 4};

std::string key(const ServerAddress& a) { return std::string(a.begin(), a.end()); }
std::vector<std::uint8_t> v4(ServerAddress a) { return a; }

std::uint32_t now() {
  return static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

struct Signer {
  explicit Signer(const dannan::crypto::Signer& ed25519) : key(Ed25519Key::generate(ed25519)) {}
  Ed25519Key key;
  std::vector<std::uint8_t> dnskey() const { return dnskey_rdata(257, algorithm_ed25519, key.public_key()); }
};

std::shared_ptr<const Zone> zone(const std::string& origin, std::vector<Record> records, const Signer* signer, Denial denial,
                                 const dannan::crypto::Hash& sha1) {
  const std::string under = origin == "." ? "root." : origin;
  records.push_back(record(origin, rr_type::soa, 3600, soa_rdata("ns." + under, "h." + under, 300)));
  if (signer) {
    records.push_back(record(origin, rr_type::dnskey, 3600, signer->dnskey()));
    records =
        sign_zone(dns_name(origin), records, signer->key, key_tag(signer->dnskey()), ZoneSigning{{now() - 3600, now() + 30 * 86400}, denial, true, &sha1});
  }
  return std::make_shared<const Zone>(dns_name(origin), records, &sha1);
}

struct Signed {
  const manannan::test::ValidatorAdapters adapters;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  const manannan::test::DnssecAdapters dnssec;
  Signer root{dnssec.ed25519_signer}, tld{dnssec.ed25519_signer}, leaf{dnssec.ed25519_signer}, named{dnssec.ed25519_signer}, other{dnssec.ed25519_signer},
      shared{dnssec.ed25519_signer};
  std::map<std::string, std::shared_ptr<Catalog>> servers;
  bool tamper = false;
  bool strip_proofs = false;
  // Asked first: a response of its own making, or nothing to let the server answer.
  std::function<std::optional<std::vector<std::uint8_t>>(const ServerAddress&, const Message&)> intercept;

  Signed() {
    auto r = std::make_shared<Catalog>();
    r->add(zone(".",
                {record(".", rr_type::ns, 3600, name_rdata("a.root.")), record("a.root.", rr_type::a, 3600, v4(root_server)),
                 record("test.", rr_type::ns, 3600, name_rdata("ns.test.")), record("ns.test.", rr_type::a, 3600, v4(tld_server)),
                 record("test.", rr_type::ds, 3600, ds_rdata(dns_name("test."), tld.dnskey(), dnssec.sha256))},
                &root, Denial::nsec, dnssec.sha1));
    auto t = std::make_shared<Catalog>();
    t->add(zone("test.",
                {record("test.", rr_type::ns, 3600, name_rdata("ns.test.")), record("ns.test.", rr_type::a, 3600, v4(tld_server)),
                 record("example.test.", rr_type::ns, 3600, name_rdata("ns.example.test.")), record("ns.example.test.", rr_type::a, 3600, v4(leaf_server)),
                 record("example.test.", rr_type::ds, 3600, ds_rdata(dns_name("example.test."), leaf.dnskey(), dnssec.sha256)),
                 record("insecure.test.", rr_type::ns, 3600, name_rdata("ns.insecure.test.")), record("ns.insecure.test.", rr_type::a, 3600, v4(leaf_server)),
                 // Its DS names one key; the zone signs with another.
                 record("bogus.test.", rr_type::ns, 3600, name_rdata("ns.bogus.test.")), record("ns.bogus.test.", rr_type::a, 3600, v4(leaf_server)),
                 record("bogus.test.", rr_type::ds, 3600, ds_rdata(dns_name("bogus.test."), named.dnskey(), dnssec.sha256)),
                 // Two zones on the TLD's own server: one signed, one not.
                 record("shared.test.", rr_type::ns, 3600, name_rdata("ns.test.")),
                 record("shared.test.", rr_type::ds, 3600, ds_rdata(dns_name("shared.test."), shared.dnskey(), dnssec.sha256)),
                 record("open.test.", rr_type::ns, 3600, name_rdata("ns.test.")), record("host.test.", rr_type::a, 60, a_rdata(92)),
                 record("*.wild.test.", rr_type::a, 60, a_rdata(90)), record("real.wild.test.", rr_type::aaaa, 60, std::vector<std::uint8_t>(16, 1))},
                &tld, Denial::nsec, dnssec.sha1));
    t->add(zone("shared.test.", {record("shared.test.", rr_type::ns, 3600, name_rdata("ns.test.")), record("www.shared.test.", rr_type::a, 60, a_rdata(93))},
                &shared, Denial::nsec, dnssec.sha1));
    t->add(zone("open.test.", {record("open.test.", rr_type::ns, 3600, name_rdata("ns.test.")), record("www.open.test.", rr_type::a, 60, a_rdata(94))}, nullptr,
                Denial::nsec, dnssec.sha1));
    auto l = std::make_shared<Catalog>();
    l->add(zone("example.test.",
                {record("example.test.", rr_type::ns, 3600, name_rdata("ns.example.test.")), record("ns.example.test.", rr_type::a, 3600, v4(leaf_server)),
                 record("www.example.test.", rr_type::a, 60, a_rdata(80)), record("alias.example.test.", rr_type::cname, 60, name_rdata("www.example.test.")),
                 record("*.wild.example.test.", rr_type::a, 60, a_rdata(91))},
                &leaf, Denial::nsec3, dnssec.sha1));
    l->add(zone("insecure.test.",
                {record("insecure.test.", rr_type::ns, 3600, name_rdata("ns.insecure.test.")), record("www.insecure.test.", rr_type::a, 60, a_rdata(81))},
                nullptr, Denial::nsec, dnssec.sha1));
    l->add(zone("bogus.test.", {record("bogus.test.", rr_type::ns, 3600, name_rdata("ns.bogus.test.")), record("www.bogus.test.", rr_type::a, 60, a_rdata(82))},
                &other, Denial::nsec3, dnssec.sha1));
    servers = {{key(root_server), r}, {key(tld_server), t}, {key(leaf_server), l}};
  }

  Exchange exchange() {
    return [this](const ServerAddress& address, std::span<const std::uint8_t> query) -> std::optional<std::vector<std::uint8_t>> {
      if (intercept) {
        Message asked;
        if (parse_message(query, asked) == ParseError::none)
          if (auto made = intercept(address, asked)) return made;
      }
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
    auto out = std::make_unique<Recursor>(std::vector<ServerAddress>{root_server}, exchange(), adapters.ports(), entropy, clocks.time, clocks.wall,
                                          RecursorLimits{.validate = validate});
    out->trust({ds_rdata(Name(), root.dnskey(), dnssec.sha256)});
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

// A record and its RRSIG by `signer`, the key of the zone `zone`.
std::vector<Record> signed_record(const std::string& owner, std::uint16_t type, std::vector<std::uint8_t> rdata, const Signer& signer,
                                  const std::string& zone) {
  const Record r = record(owner, type, 3600, std::move(rdata));
  const auto rrsig =
      sign_rrset(RRset{r.name, r.type, r.klass, r.ttl, {r.rdata}}, signer.key, key_tag(signer.dnskey()), dns_name(zone), {now() - 3600, now() + 86400});
  return {r, record(owner, rr_type::rrsig, 3600, rrsig)};
}

// An apex's NSEC3 RDATA (RFC 5155 3.2): SHA-1, no salt, no extra iterations, the next hash given.
std::vector<std::uint8_t> nsec3_rdata(const std::array<std::uint8_t, 20>& next, bool opt_out) {
  std::vector<std::uint8_t> rdata{1, static_cast<std::uint8_t>(opt_out ? 1 : 0), 0, 0, 0, 20};
  rdata.insert(rdata.end(), next.begin(), next.end());
  const auto bitmap = type_bitmap({rr_type::ns, rr_type::soa});
  rdata.insert(rdata.end(), bitmap.begin(), bitmap.end());
  return rdata;
}

// A referral to `child`, served at child_server, from a server of the zone
// above it, with `authority` beside its NS record.
std::vector<std::uint8_t> referral(const Message& asked, const std::string& child, const std::vector<Record>& authority) {
  Writer writer;
  writer.header().id = asked.header.id;
  writer.header().qr = true;
  EXPECT_TRUE(writer.add_question(asked.questions.front()));
  EXPECT_TRUE(writer.add_record(Writer::Section::authority, record(child, rr_type::ns, 3600, name_rdata("ns." + child))));
  for (const auto& r : authority) EXPECT_TRUE(writer.add_record(Writer::Section::authority, r));
  EXPECT_TRUE(writer.add_record(Writer::Section::additional, record("ns." + child, rr_type::a, 3600, v4(child_server))));
  return writer.finish();
}

// An unsigned zone `origin` holding www, served at child_server.
void serve_child(Signed& s, const std::string& origin) {
  auto c = std::make_shared<Catalog>();
  c->add(zone(origin, {record(origin, rr_type::ns, 3600, name_rdata("ns." + origin)), record("www." + origin, rr_type::a, 60, a_rdata(84))}, nullptr,
              Denial::nsec, s.dnssec.sha1));
  s.servers[key(child_server)] = c;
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

// Decision 40: each NSEC3 proof is admitted by the root first, which logs
// it; one it does not admit, or any with SHA-1 refused, proves nothing, and
// NSEC's still do.
TEST(DnsValidation, AdmitsEachNsec3ProofAndTakesNoneWithSha1Refused) {
  Signed s;
  std::vector<std::string> told;
  Recursor telling({root_server}, s.exchange(), s.adapters.ports([&](const Name& zone) {
    told.push_back(zone.to_text());
    return true;
  }),
                   s.entropy, s.clocks.time, s.clocks.wall, RecursorLimits{.validate = true});
  telling.trust({ds_rdata(Name(), s.root.dnskey(), s.dnssec.sha256)});
  const Message m = ask(telling, "nothing.example.test");
  EXPECT_EQ(m.header.rcode, rcode::nxdomain);
  EXPECT_TRUE(m.header.ad);
  ASSERT_FALSE(told.empty());
  EXPECT_EQ(told.front(), "example.test.");
  told.clear();
  EXPECT_TRUE(ask(telling, "nothing.test").header.ad);  // NSEC: nothing told
  EXPECT_TRUE(told.empty());

  // Not admitted (its WARN line could not be written): bogus, as refused.
  Recursor unlogged({root_server}, s.exchange(), s.adapters.ports([](const Name&) { return false; }), s.entropy, s.clocks.time, s.clocks.wall,
                    RecursorLimits{.validate = true});
  unlogged.trust({ds_rdata(Name(), s.root.dnskey(), s.dnssec.sha256)});
  EXPECT_EQ(ask(unlogged, "nothing.example.test").header.rcode, rcode::servfail);
  EXPECT_TRUE(ask(unlogged, "nothing.test").header.ad);

  Recursor refusing({root_server}, s.exchange(), s.adapters.ports_without_nsec3(), s.entropy, s.clocks.time, s.clocks.wall, RecursorLimits{.validate = true});
  refusing.trust({ds_rdata(Name(), s.root.dnskey(), s.dnssec.sha256)});
  EXPECT_EQ(ask(refusing, "nothing.example.test").header.rcode, rcode::servfail);
  const Message nsec = ask(refusing, "nothing.test");
  EXPECT_EQ(nsec.header.rcode, rcode::nxdomain);
  EXPECT_TRUE(nsec.header.ad);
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
  Recursor wrong({root_server}, u.exchange(), u.adapters.ports(), u.entropy, u.clocks.time, u.clocks.wall, RecursorLimits{.validate = true});
  wrong.trust({ds_rdata(Name(), u.other.dnskey(), u.dnssec.sha256)});
  EXPECT_EQ(ask(wrong, "www.example.test").header.rcode, rcode::servfail);
}

TEST(DnsValidation, ProvesNoDataForATypeOutsideTheBitmapsWindowsRfc4034Section4_1_2) {
  Signed s;
  auto recursor_ = s.recursor();
  // CAA (257) is in window 1; the apex NSEC's bitmap has window 0 alone.
  const Message m = ask(*recursor_, "test", 257);
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_TRUE(m.answers.empty());
  EXPECT_TRUE(m.header.ad);
  EXPECT_GT(count(m.authorities, rr_type::nsec), 0u);
}

TEST(DnsValidation, TakesNoNsecThatShowsTheTypeAsProofOfNoDataRfc4035Section5_4) {
  Signed s;
  auto honest = s.recursor();
  Message m = ask(*honest, "test", rr_type::soa);
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_TRUE(m.header.ad);
  EXPECT_EQ(count(m.answers, rr_type::soa), 1u);
  // The TLD's NODATA for TXT given as the answer to SOA: the apex NSEC lists SOA, so it proves nothing.
  Signed t;
  t.intercept = [&t](const ServerAddress& address, const Message& asked) -> std::optional<std::vector<std::uint8_t>> {
    if (key(address) != key(tld_server) || asked.questions.front().type != rr_type::soa) return std::nullopt;
    Message txt = asked;
    txt.questions.front().type = rr_type::txt;
    Message response;
    if (parse_message(respond(*t.servers.at(key(tld_server)), *write_message(txt), Transport::tcp), response) != ParseError::none) return std::nullopt;
    EXPECT_TRUE(response.answers.empty());
    response.questions.front().type = rr_type::soa;
    return write_message(response);
  };
  auto misled = t.recursor();
  m = ask(*misled, "test", rr_type::soa);
  EXPECT_EQ(m.header.rcode, rcode::servfail);
  EXPECT_TRUE(m.answers.empty());
}

TEST(DnsValidation, AnswersAZoneWhoseDsNamesNoAlgorithmItSpeaksPlainlyRfc4035Section5_2) {
  Signed s;
  serve_child(s, "oldalg.test.");
  // A signed DS for RSA/SHA-1 (algorithm 5), which this validator does not speak.
  auto ds = ds_rdata(dns_name("oldalg.test."), s.other.dnskey(), s.dnssec.sha256);
  ds[2] = 5;
  const auto authority = signed_record("oldalg.test.", rr_type::ds, ds, s.tld, "test.");
  s.intercept = [&](const ServerAddress& address, const Message& asked) -> std::optional<std::vector<std::uint8_t>> {
    if (key(address) != key(tld_server) || !asked.questions.front().name.is_subdomain_of(dns_name("oldalg.test."))) return std::nullopt;
    return referral(asked, "oldalg.test.", authority);
  };
  auto recursor_ = s.recursor();
  const Message m = ask(*recursor_, "www.oldalg.test");
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_FALSE(m.header.ad);
  ASSERT_EQ(count(m.answers, rr_type::a), 1u);
  EXPECT_EQ(m.answers.front().rdata, a_rdata(84));
}

TEST(DnsValidation, ProvesNoDsByNsec3OptOutRfc5155Section8_6) {
  const manannan::test::DnssecAdapters dnssec;
  const std::array<std::uint8_t, 20> apex = nsec3_hash(dns_name("example.test."), {}, 0, dnssec.sha1);
  const std::array<std::uint8_t, 20> child = nsec3_hash(dns_name("child.example.test."), {}, 0, dnssec.sha1);
  std::array<std::uint8_t, 20> lowest{};
  std::array<std::uint8_t, 20> highest{};
  highest.fill(0xff);
  std::array<std::uint8_t, 20> just_above_lowest{};
  just_above_lowest[19] = 1;
  // The apex's NSEC3, its span stopping short of the child's hash.
  const auto apex_span = [&](const Signed& s) {
    return signed_record(base32hex(apex) + ".example.test.", rr_type::nsec3, nsec3_rdata(base32hex(child) > base32hex(apex) ? child : highest, false), s.leaf,
                         "example.test.");
  };
  // A span over nearly every hash, the child's among them.
  const auto wide_span = [&](const Signed& s, bool opt_out) {
    return signed_record(base32hex(lowest) + ".example.test.", rr_type::nsec3, nsec3_rdata(highest, opt_out), s.leaf, "example.test.");
  };
  // www.child.example.test, the delegation's referral carrying `proof` of its having no DS.
  const auto asked_with = [&](Signed& s, const std::vector<Record>& proof) {
    serve_child(s, "child.example.test.");
    s.intercept = [&s, proof](const ServerAddress& address, const Message& asked) -> std::optional<std::vector<std::uint8_t>> {
      if (key(address) != key(leaf_server) || !asked.questions.front().name.is_subdomain_of(dns_name("child.example.test."))) return std::nullopt;
      return referral(asked, "child.example.test.", proof);
    };
    auto recursor_ = s.recursor();
    return ask(*recursor_, "www.child.example.test");
  };

  // The closest encloser matched and the child covered by an opt-out span: an unsigned delegation, insecure.
  {
    Signed s;
    std::vector<Record> proof = wide_span(s, true);
    const auto own = apex_span(s);
    proof.insert(proof.end(), own.begin(), own.end());
    const Message m = asked_with(s, proof);
    EXPECT_EQ(m.header.rcode, rcode::noerror);
    EXPECT_FALSE(m.header.ad);
    ASSERT_EQ(count(m.answers, rr_type::a), 1u);
    EXPECT_EQ(m.answers.front().rdata, a_rdata(84));
  }
  // Covered by a span without opt-out: the delegation should have had its own NSEC3, so bogus.
  {
    Signed s;
    std::vector<Record> proof = wide_span(s, false);
    const auto own = apex_span(s);
    proof.insert(proof.end(), own.begin(), own.end());
    EXPECT_EQ(asked_with(s, proof).header.rcode, rcode::servfail);
  }
  // The closest encloser matched, but nothing covers the child: bogus.
  {
    Signed s;
    EXPECT_EQ(asked_with(s, apex_span(s)).header.rcode, rcode::servfail);
  }
  // No closest encloser matched at all: bogus.
  {
    Signed s;
    const auto narrow = signed_record(base32hex(lowest) + ".example.test.", rr_type::nsec3, nsec3_rdata(just_above_lowest, true), s.leaf, "example.test.");
    EXPECT_EQ(asked_with(s, narrow).header.rcode, rcode::servfail);
  }
}

// A wildcard's answer turned into a denial of the name: its proof shows the
// name is absent, and not that no wildcard stands in for it.
TEST(DnsValidation, TakesNoNxdomainWithoutProofOfNoWildcardRfc4035Section5_4) {
  for (const auto& [name, server] : {std::pair{"x.wild.test", tld_server}, std::pair{"x.wild.example.test", leaf_server}}) {
    Signed s;
    s.intercept = [&, server = server](const ServerAddress& address, const Message& asked) -> std::optional<std::vector<std::uint8_t>> {
      Message m;
      if (key(address) != key(server) || parse_message(respond(*s.servers.at(key(server)), *write_message(asked), Transport::tcp), m) != ParseError::none ||
          m.answers.empty() || asked.questions.front().type != rr_type::a)
        return std::nullopt;
      m.answers.clear();
      m.header.rcode = rcode::nxdomain;
      return write_message(m);
    };
    auto recursor_ = s.recursor();
    EXPECT_EQ(ask(*recursor_, name).header.rcode, rcode::servfail) << name;
  }
}

// The parent's NSEC at a cut denies nothing below the cut.
TEST(DnsValidation, TakesNoDenialFromTheParentsSideOfACutRfc6840Section4_1) {
  Signed s;
  s.intercept = [&](const ServerAddress& address, const Message& asked) -> std::optional<std::vector<std::uint8_t>> {
    if (key(address) != key(tld_server) || !(asked.questions.front().name.lowered() == dns_name("www.insecure.test."))) return std::nullopt;
    Message ds = asked;
    ds.questions.front() = {dns_name("insecure.test."), rr_type::ds, rr_class::in};
    Message m;
    if (parse_message(respond(*s.servers.at(key(tld_server)), *write_message(ds), Transport::tcp), m) != ParseError::none) return std::nullopt;
    EXPECT_GT(count(m.authorities, rr_type::nsec), 0u);
    m.questions = asked.questions;
    m.header.rcode = rcode::nxdomain;
    return write_message(m);
  };
  auto recursor_ = s.recursor();
  EXPECT_EQ(ask(*recursor_, "www.insecure.test").header.rcode, rcode::servfail);
}

// A referral forged for a name that is no cut, with the name's own NSEC as
// the proof it has no DS: without NS in the bitmap there is no delegation.
TEST(DnsValidation, TakesNoInsecureDelegationWithoutNsInItsNsecRfc6840Section4_4) {
  Signed s;
  auto forged = std::make_shared<Catalog>();
  forged->add(zone("host.test.", {record("host.test.", rr_type::ns, 3600, name_rdata("ns.host.test.")), record("host.test.", rr_type::a, 60, a_rdata(66))},
                   nullptr, Denial::nsec, s.dnssec.sha1));
  s.servers[key(child_server)] = forged;
  Message txt;
  txt.questions.push_back({dns_name("host.test."), rr_type::txt, rr_class::in});
  txt.edns = Edns{.udp_payload_size = 1232, .dnssec_ok = true};
  Message denial;
  ASSERT_EQ(parse_message(respond(*s.servers.at(key(tld_server)), *write_message(txt), Transport::tcp), denial), ParseError::none);
  std::erase_if(denial.authorities, [](const Record& r) { return r.type == rr_type::soa; });
  ASSERT_GT(count(denial.authorities, rr_type::nsec), 0u);
  s.intercept = [&](const ServerAddress& address, const Message& asked) -> std::optional<std::vector<std::uint8_t>> {
    if (key(address) != key(tld_server) || !(asked.questions.front().name.lowered() == dns_name("host.test."))) return std::nullopt;
    return referral(asked, "host.test.", denial.authorities);
  };
  auto recursor_ = s.recursor();
  EXPECT_EQ(ask(*recursor_, "host.test").header.rcode, rcode::servfail);
}

TEST(DnsValidation, ProvesNoDataAtAnEmptyNonTerminalAndFromAWildcardRfc4035Section5_4) {
  Signed s;
  auto recursor_ = s.recursor();
  // wild.test and wild.example.test hold nothing but the wildcard below them.
  for (const auto& [name, type] : {std::pair{"wild.test", rr_type::a}, std::pair{"wild.example.test", rr_type::a}, std::pair{"x.wild.test", rr_type::aaaa},
                                   std::pair{"x.wild.example.test", rr_type::aaaa}}) {
    const Message m = ask(*recursor_, name, type);
    EXPECT_EQ(m.header.rcode, rcode::noerror) << name;
    EXPECT_TRUE(m.header.ad) << name;
    EXPECT_TRUE(m.answers.empty()) << name;
  }
}

// A server of both a zone and its child answers for the child at once, with no referral between.
TEST(DnsValidation, ValidatesAChildOnItsParentsServersByItsOwnKeys) {
  Signed s;
  auto recursor_ = s.recursor();
  Message m = ask(*recursor_, "www.shared.test");
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_TRUE(m.header.ad);
  EXPECT_EQ(count(m.answers, rr_type::a), 1u);
  m = ask(*recursor_, "nothing.shared.test");
  EXPECT_EQ(m.header.rcode, rcode::nxdomain);
  EXPECT_TRUE(m.header.ad);
  // The unsigned one: answered plainly, its denials too.
  m = ask(*recursor_, "www.open.test");
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_FALSE(m.header.ad);
  EXPECT_EQ(count(m.answers, rr_type::a), 1u);
  m = ask(*recursor_, "nothing.open.test");
  EXPECT_EQ(m.header.rcode, rcode::nxdomain);
  EXPECT_FALSE(m.header.ad);
  // Signatures stripped from a signed zone's answer stay bogus.
  Signed t;
  t.intercept = [&](const ServerAddress& address, const Message& asked) -> std::optional<std::vector<std::uint8_t>> {
    Message stripped;
    if (key(address) != key(tld_server) || asked.questions.front().type != rr_type::a ||
        parse_message(respond(*t.servers.at(key(tld_server)), *write_message(asked), Transport::tcp), stripped) != ParseError::none)
      return std::nullopt;
    std::erase_if(stripped.answers, [](const Record& r) { return r.type == rr_type::rrsig; });
    return write_message(stripped);
  };
  auto misled = t.recursor();
  EXPECT_EQ(ask(*misled, "www.shared.test").header.rcode, rcode::servfail);
  EXPECT_EQ(ask(*misled, "host.test").header.rcode, rcode::servfail);
}

// A DS is the parent's to give, also by a server that holds the child.
TEST(DnsValidation, AnswersADsFromTheParentWhenItHoldsBothRfc4035Section3_1_4_1) {
  Signed s;
  Message query;
  query.questions.push_back({dns_name("shared.test."), rr_type::ds, rr_class::in});
  Message m;
  ASSERT_EQ(parse_message(respond(*s.servers.at(key(tld_server)), *write_message(query), Transport::tcp), m), ParseError::none);
  EXPECT_TRUE(m.header.aa);
  EXPECT_EQ(count(m.answers, rr_type::ds), 1u);
}

TEST(DnsValidation, GivesWhatItCannotValidateToAClientThatSetsCDRfc4035Section3_2_2) {
  Signed s;
  auto recursor_ = s.recursor();
  Message query;
  query.header.id = 7;
  query.header.cd = true;
  query.questions.push_back({dns_name("www.bogus.test."), rr_type::a, rr_class::in});
  query.edns = Edns{.udp_payload_size = 1232, .dnssec_ok = true};
  Message m;
  ASSERT_EQ(parse_message(recursor_->resolve(*write_message(query)), m), ParseError::none);
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_FALSE(m.header.ad);
  EXPECT_TRUE(m.header.cd);
  EXPECT_EQ(count(m.answers, rr_type::a), 1u);
}

// The root has no parent to give a DS: its own denial stands, and an answer forged there is bogus.
TEST(DnsValidation, AnswersForADsAtTheRoot) {
  Signed s;
  auto recursor_ = s.recursor();
  const Message m = ask(*recursor_, ".", rr_type::ds);
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_TRUE(m.header.ad);
  Signed t;
  t.intercept = [&](const ServerAddress&, const Message& asked) -> std::optional<std::vector<std::uint8_t>> {
    if (asked.questions.front().type != rr_type::ds) return std::nullopt;
    Message forged = asked;
    forged.header.qr = true;
    forged.header.aa = true;
    forged.answers = {record(".", rr_type::ds, 60, ds_rdata(Name(), t.other.dnskey(), t.dnssec.sha256))};
    return write_message(forged);
  };
  auto misled = t.recursor();
  EXPECT_EQ(ask(*misled, ".", rr_type::ds).header.rcode, rcode::servfail);
}

// A parent's server that answers a DS question with a bare referral to the child: the child's word is no proof.
TEST(DnsValidation, TakesNoDenialOfADsFromTheChild) {
  Signed s;
  serve_child(s, "insecure.test.");
  s.intercept = [&](const ServerAddress& address, const Message& asked) -> std::optional<std::vector<std::uint8_t>> {
    if (key(address) != key(tld_server) || !asked.questions.front().name.is_subdomain_of(dns_name("insecure.test."))) return std::nullopt;
    return referral(asked, "insecure.test.", {});
  };
  auto recursor_ = s.recursor();
  EXPECT_EQ(ask(*recursor_, "insecure.test", rr_type::ds).header.rcode, rcode::servfail);
  EXPECT_EQ(ask(*recursor_, "www.insecure.test").header.rcode, rcode::servfail);
}

// A wildcard's NSEC verifies under any name it could expand to; it is no word of theirs.
TEST(DnsValidation, TakesNoNsecExpandedFromAWildcardRfc4035Section5_3_4) {
  Signed s;
  auto honest = s.recursor();
  const Message real = ask(*honest, "real.wild.test", rr_type::aaaa);
  EXPECT_TRUE(real.header.ad);
  EXPECT_EQ(count(real.answers, rr_type::aaaa), 1u);
  s.intercept = [&](const ServerAddress& address, const Message& asked) -> std::optional<std::vector<std::uint8_t>> {
    if (key(address) != key(tld_server) || asked.questions.front().type != rr_type::aaaa) return std::nullopt;
    Message wild = asked;
    wild.questions.front().name = dns_name("*.wild.test.");
    Message m;
    if (parse_message(respond(*s.servers.at(key(tld_server)), *write_message(wild), Transport::tcp), m) != ParseError::none) return std::nullopt;
    EXPECT_GT(count(m.authorities, rr_type::nsec), 0u);
    m.questions = asked.questions;
    for (auto& r : m.authorities)
      if (r.name == dns_name("*.wild.test.")) r.name = dns_name("real.wild.test.");
    return write_message(m);
  };
  auto misled = s.recursor();
  EXPECT_EQ(ask(*misled, "real.wild.test", rr_type::aaaa).header.rcode, rcode::servfail);
}

// Under opt-out an unsigned delegation may hide in the span that proves the expansion: answered, without AD.
TEST(DnsValidation, GivesNoADForAnExpansionProvedByAnOptOutSpanRfc5155Section9_2) {
  Signed s;
  std::array<std::uint8_t, 20> last{};
  last.fill(0xff);
  const auto span = signed_record(std::string(32, '0') + ".example.test.", rr_type::nsec3, nsec3_rdata(last, true), s.leaf, "example.test.");
  s.intercept = [&](const ServerAddress& address, const Message& asked) -> std::optional<std::vector<std::uint8_t>> {
    Message m;
    if (key(address) != key(leaf_server) || asked.questions.front().type != rr_type::a ||
        parse_message(respond(*s.servers.at(key(leaf_server)), *write_message(asked), Transport::tcp), m) != ParseError::none || m.answers.empty())
      return std::nullopt;
    m.authorities = span;
    return write_message(m);
  };
  auto recursor_ = s.recursor();
  const Message m = ask(*recursor_, "x.wild.example.test");
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_EQ(count(m.answers, rr_type::a), 1u);
  EXPECT_FALSE(m.header.ad);
}

}  // namespace
