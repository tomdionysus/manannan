//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Full recursion over an in-memory hierarchy of authoritative servers (the
// engine answering real catalogs): a root, a top-level domain and leaf
// zones. Clauses proved: RFC 1034 5.3.3 (referrals followed from the
// roots, CNAMEs followed, the name servers' addresses resolved when no glue
// is given); RFC 2308 (NXDOMAIN and NODATA with the SOA, cached for the
// negative TTL); answers cached; a server's records taken only within its
// zone; and the limits that end a delegation loop or a dead hierarchy in
// SERVFAIL.

#include <gtest/gtest.h>

#include <chrono>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "fixtures/clocks.h"
#include "fixtures/crypto.h"
#include "fixtures/dns_zone.h"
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

std::vector<std::uint8_t> v4(ServerAddress a) { return a; }

std::shared_ptr<const Zone> make_zone(const std::string& origin, std::vector<Record> records) {
  // The root's own names: "ns." + "." is no name.
  const std::string under = origin == "." ? "root." : origin;
  records.push_back(record(origin, rr_type::soa, 3600, soa_rdata("ns." + under, "h." + under, 300)));
  return std::make_shared<const Zone>(dns_name(origin), records, nullptr);
}

// Addresses as map keys, as text: GCC 14 warns falsely on byte vectors compared.
std::string key(const ServerAddress& a) { return std::string(a.begin(), a.end()); }

struct Hierarchy {
  const manannan::test::ValidatorAdapters adapters;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  std::map<std::string, std::shared_ptr<Catalog>> servers;
  std::set<std::string> down;
  int exchanges = 0;
  bool poison = false;

  Hierarchy() {
    auto root = std::make_shared<Catalog>();
    root->add(make_zone(".", {record(".", rr_type::ns, 3600, name_rdata("a.root.")), record("a.root.", rr_type::a, 3600, v4(root_server)),
                              record("test.", rr_type::ns, 3600, name_rdata("ns.test.")), record("ns.test.", rr_type::a, 3600, v4(tld_server))}));
    auto tld = std::make_shared<Catalog>();
    tld->add(make_zone(
        "test.",
        {record("test.", rr_type::ns, 3600, name_rdata("ns.test.")), record("ns.test.", rr_type::a, 3600, v4(tld_server)),
         record("example.test.", rr_type::ns, 3600, name_rdata("ns.example.test.")), record("ns.example.test.", rr_type::a, 3600, v4(leaf_server)),
         // Glueless: its name server's address only the leaf zone holds.
         record("glueless.test.", rr_type::ns, 3600, name_rdata("ns1.example.test.")),
         // A loop: each name server named in the other zone, no glue.
         record("loop-a.test.", rr_type::ns, 3600, name_rdata("ns.loop-b.test.")), record("loop-b.test.", rr_type::ns, 3600, name_rdata("ns.loop-a.test."))}));
    auto leaf = std::make_shared<Catalog>();
    leaf->add(
        make_zone("example.test.",
                  {record("example.test.", rr_type::ns, 3600, name_rdata("ns.example.test.")), record("ns.example.test.", rr_type::a, 3600, v4(leaf_server)),
                   record("ns1.example.test.", rr_type::a, 3600, v4(leaf_server)), record("www.example.test.", rr_type::a, 60, a_rdata(80)),
                   record("alias.example.test.", rr_type::cname, 60, name_rdata("www.example.test.")),
                   record("out.example.test.", rr_type::cname, 60, name_rdata("www.glueless.test."))}));
    leaf->add(make_zone("glueless.test.", {record("glueless.test.", rr_type::ns, 3600, name_rdata("ns1.example.test.")),
                                           record("www.glueless.test.", rr_type::a, 60, a_rdata(81))}));
    servers = {{key(root_server), root}, {key(tld_server), tld}, {key(leaf_server), leaf}};
  }

  Exchange exchange() {
    return [this](const ServerAddress& address, std::span<const std::uint8_t> query) -> std::optional<std::vector<std::uint8_t>> {
      ++exchanges;
      if (down.count(key(address)) || !servers.count(key(address))) return std::nullopt;
      auto response = respond(*servers.at(key(address)), query, Transport::tcp);
      if (poison && key(address) == key(tld_server)) {
        // A server adding a record for a name outside its zone: never to be believed.
        Message m;
        if (parse_message(response, m) == ParseError::none) {
          m.additionals.push_back(record("www.elsewhere.", rr_type::a, 3600, a_rdata(66)));
          response = *write_message(m);
        }
      }
      return response;
    };
  }
};

Message ask(Recursor& recursor, const std::string& name, std::uint16_t type = rr_type::a) {
  Writer writer;
  writer.header().id = 0x3131;
  writer.header().rd = true;
  EXPECT_TRUE(writer.add_question({dns_name(name), type, rr_class::in}));
  Message m;
  EXPECT_EQ(parse_message(recursor.resolve(writer.finish()), m), ParseError::none);
  return m;
}

TEST(DnsRecursor, FollowsReferralsFromTheRootsRfc1034Section5_3_3) {
  Hierarchy h;
  Recursor recursor({root_server}, h.exchange(), h.adapters.ports(), h.entropy, h.clocks.time, h.clocks.wall);
  Message m = ask(recursor, "www.example.test");
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_TRUE(m.header.ra);
  EXPECT_FALSE(m.header.aa);
  EXPECT_EQ(m.header.id, 0x3131);
  ASSERT_EQ(m.answers.size(), 1u);
  EXPECT_EQ(m.answers.front().rdata, a_rdata(80));
  EXPECT_EQ(h.exchanges, 3);  // the root, the TLD, the leaf
  // Asked again: from the cache.
  ask(recursor, "www.example.test");
  EXPECT_EQ(h.exchanges, 3);
}

// Each query's ID is drawn from the Entropy port: an off-path forger must
// guess it (RFC 5452 4.3).
TEST(DnsRecursor, DrawsEachQueryIdFromTheEntropyPort) {
  Hierarchy h;
  const Exchange inner = h.exchange();
  std::vector<std::uint16_t> ids;
  const Exchange exchange = [&](const ServerAddress& address, std::span<const std::uint8_t> query) -> std::optional<std::vector<std::uint8_t>> {
    ids.push_back(static_cast<std::uint16_t>(query[0] << 8 | query[1]));
    return inner(address, query);
  };
  Recursor recursor({root_server}, exchange, h.adapters.ports(), h.entropy, h.clocks.time, h.clocks.wall);
  EXPECT_EQ(ask(recursor, "www.example.test").answers.front().rdata, a_rdata(80));
  // The counter's octets, two to a query: the root, the TLD, the leaf.
  EXPECT_EQ(ids, (std::vector<std::uint16_t>{0x0102, 0x0304, 0x0506}));
  EXPECT_EQ(h.entropy.calls(), 3);
}

TEST(DnsRecursor, FollowsCnamesAndResolvesGluelessServers) {
  Hierarchy h;
  Recursor recursor({root_server}, h.exchange(), h.adapters.ports(), h.entropy, h.clocks.time, h.clocks.wall);
  Message m = ask(recursor, "alias.example.test");
  ASSERT_EQ(m.answers.size(), 2u);
  EXPECT_EQ(m.answers[0].type, rr_type::cname);
  EXPECT_EQ(m.answers[1].rdata, a_rdata(80));
  // Into a zone whose name server has no glue: its address is resolved first.
  m = ask(recursor, "out.example.test");
  ASSERT_EQ(m.answers.size(), 2u);
  EXPECT_EQ(m.answers[1].rdata, a_rdata(81));
  // Asked again: the CNAME and its target both from the cache.
  const int before = h.exchanges;
  m = ask(recursor, "alias.example.test");
  ASSERT_EQ(m.answers.size(), 2u);
  EXPECT_EQ(m.answers[0].type, rr_type::cname);
  EXPECT_EQ(m.answers[1].rdata, a_rdata(80));
  EXPECT_EQ(h.exchanges, before);
}

TEST(DnsRecursor, AsksAgainOnceWhatItCachedHasExpired) {
  Hierarchy h;
  // Expiry follows the injected time, not the process's clock.
  manannan::test::SteppedTime time;
  Recursor recursor({root_server}, h.exchange(), h.adapters.ports(), h.entropy, time, h.clocks.wall, RecursorLimits{.max_ttl = 1});
  EXPECT_EQ(ask(recursor, "www.example.test").answers.front().rdata, a_rdata(80));
  EXPECT_EQ(h.exchanges, 3);
  time.advance(std::chrono::milliseconds(999));
  ask(recursor, "www.example.test");
  EXPECT_EQ(h.exchanges, 3);
  // Kept a second at most: past it, from the roots again.
  time.advance(std::chrono::milliseconds(1));
  EXPECT_EQ(ask(recursor, "www.example.test").answers.front().rdata, a_rdata(80));
  EXPECT_EQ(h.exchanges, 6);
}

TEST(DnsRecursor, ForgetsTheOldestBeyondItsEntries) {
  Hierarchy h;
  Recursor recursor({root_server}, h.exchange(), h.adapters.ports(), h.entropy, h.clocks.time, h.clocks.wall, RecursorLimits{.cache_entries = 1});
  ask(recursor, "www.example.test");
  EXPECT_EQ(h.exchanges, 3);
  // The last kept, the answer, is all that is left.
  ask(recursor, "www.example.test");
  EXPECT_EQ(h.exchanges, 3);
  // Another name takes its place, and the delegations above it are gone: from the roots each time.
  EXPECT_EQ(ask(recursor, "ns1.example.test").answers.front().rdata, v4(leaf_server));
  EXPECT_EQ(h.exchanges, 6);
  EXPECT_EQ(ask(recursor, "www.example.test").answers.front().rdata, a_rdata(80));
  EXPECT_EQ(h.exchanges, 9);
}

TEST(DnsRecursor, TakesNoResponseThatDoesNotAnswerItsQuery) {
  Hierarchy h;
  const ServerAddress wrong_root{10, 0, 0, 9};
  int wrong = 0;
  const Exchange inner = h.exchange();
  // A server answering with another ID, as a spoofer guessing would.
  const Exchange exchange = [&](const ServerAddress& address, std::span<const std::uint8_t> query) -> std::optional<std::vector<std::uint8_t>> {
    if (key(address) != key(wrong_root)) return inner(address, query);
    ++wrong;
    auto response = inner(root_server, query);
    if (response) (*response)[0] ^= 0xff;
    return response;
  };
  Recursor recursor({wrong_root, root_server}, exchange, h.adapters.ports(), h.entropy, h.clocks.time, h.clocks.wall);
  const Message m = ask(recursor, "www.example.test");
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  ASSERT_EQ(m.answers.size(), 1u);
  EXPECT_EQ(m.answers.front().rdata, a_rdata(80));
  EXPECT_EQ(wrong, 1);
}

TEST(DnsRecursor, CachesDenialsRfc2308) {
  Hierarchy h;
  Recursor recursor({root_server}, h.exchange(), h.adapters.ports(), h.entropy, h.clocks.time, h.clocks.wall);
  Message m = ask(recursor, "nothing.example.test");
  EXPECT_EQ(m.header.rcode, rcode::nxdomain);
  ASSERT_EQ(m.authorities.size(), 1u);
  EXPECT_EQ(m.authorities.front().type, rr_type::soa);
  const int after = h.exchanges;
  EXPECT_EQ(ask(recursor, "nothing.example.test").header.rcode, rcode::nxdomain);
  EXPECT_EQ(h.exchanges, after);
  // No data of the type: NOERROR, no answer, the SOA.
  m = ask(recursor, "www.example.test", rr_type::aaaa);
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  EXPECT_TRUE(m.answers.empty());
  EXPECT_EQ(m.authorities.size(), 1u);
}

TEST(DnsRecursor, BelievesNothingOutsideAServersZone) {
  Hierarchy h;
  h.poison = true;
  Recursor recursor({root_server}, h.exchange(), h.adapters.ports(), h.entropy, h.clocks.time, h.clocks.wall);
  EXPECT_EQ(ask(recursor, "www.example.test").answers.front().rdata, a_rdata(80));
  // The TLD's stray record was not kept: the name is asked of the root, which has no such zone.
  const Message m = ask(recursor, "www.elsewhere");
  EXPECT_EQ(m.header.rcode, rcode::nxdomain);
  EXPECT_TRUE(m.answers.empty());
}

TEST(DnsRecursor, EndsWhatCannotBeResolvedInSERVFAIL) {
  Hierarchy h;
  Recursor recursor({root_server}, h.exchange(), h.adapters.ports(), h.entropy, h.clocks.time, h.clocks.wall, RecursorLimits{.queries = 32});
  // A delegation loop: bounded, then SERVFAIL.
  EXPECT_EQ(ask(recursor, "www.loop-a.test").header.rcode, rcode::servfail);
  EXPECT_LE(h.exchanges, 32);
  // A dead TLD.
  Hierarchy dead;
  dead.down.insert(key(tld_server));
  Recursor alone({root_server}, dead.exchange(), dead.adapters.ports(), dead.entropy, dead.clocks.time, dead.clocks.wall);
  EXPECT_EQ(ask(alone, "www.example.test").header.rcode, rcode::servfail);
  // Not IN: refused; a message that cannot be read: nothing.
  Writer chaos;
  EXPECT_TRUE(chaos.add_question({dns_name("version.bind"), rr_type::txt, 3}));
  Message m;
  ASSERT_EQ(parse_message(recursor.resolve(chaos.finish()), m), ParseError::none);
  EXPECT_EQ(m.header.rcode, rcode::refused);
  EXPECT_TRUE(recursor.resolve(std::vector<std::uint8_t>(5, 0)).empty());
  EXPECT_EQ(Recursor::root_hints().size(), 13u);
}

}  // namespace
