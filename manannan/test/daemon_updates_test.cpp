//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Signed dynamic update into the store (spec 8.4) on a node on loopback: a
// key sealed to the node, an update signed with it written and served, its
// record set expiring after the key's lifetime; and what is refused: an
// unsigned update (REFUSED), an unknown key or a bad MAC (NOTAUTH with an
// unsigned TSIG), a time out of the fudge (NOTAUTH, signed), a name outside
// the key's subtree (REFUSED), another zone (NOTAUTH), a record set the
// store cannot hold (REFUSED, tested at the bound).

#include <dagda/heads/register_map.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <functional>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "dannan/test/fixtures/stepped_time.h"
#include "fixtures/clocks.h"
#include "fixtures/crypto.h"
#include "fixtures/dns_zone.h"
#include "manannan/daemon/dagda_store.h"
#include "manannan/daemon/sealing.h"
#include "manannan/daemon/updates.h"
#include "manannan/dns/engine.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/writer.h"
#include "manannan/test/fixtures/refused_commits.h"

namespace {
using namespace manannan::daemon;
namespace dns = manannan::dns;
using manannan::test::a_rdata;
using manannan::test::dns_name;

// The node's wall clock, stepped by the test: the store expires registers
// by it, and an update is judged and its expiry set at its time. It starts at
// the real time once, so the cluster's certificates are valid, and moves only
// when a test advances it.
struct Clock {
  dannan::test::SteppedWall wall{manannan::test::RealClocks{}.wall.unix_ms()};
  std::uint64_t now() const { return wall.unix_ms() / 1000; }
  dagda::test::ClusterNodeOptions node() const {
    dagda::test::ClusterNodeOptions options;
    options.wall = &wall;
    return options;
  }
};
const std::vector<std::uint8_t> secret(32, 0x77);
const dns::TsigKey key{dns_name("host-key.example.com"), secret};

std::vector<std::uint8_t> update(const std::string& zone, std::vector<dns::Record> updates, std::vector<dns::Record> prerequisites = {}) {
  dns::Writer writer;
  writer.header().id = 0x1234;
  writer.header().opcode = dns::opcode_update;
  EXPECT_TRUE(writer.add_question({dns_name(zone), dns::rr_type::soa, dns::rr_class::in}));
  for (const auto& r : prerequisites) EXPECT_TRUE(writer.add_record(dns::Writer::Section::answer, r));
  for (const auto& r : updates) EXPECT_TRUE(writer.add_record(dns::Writer::Section::authority, r));
  return writer.finish();
}

dns::Message read(const std::vector<std::uint8_t>& octets) {
  dns::Message m;
  EXPECT_EQ(dns::parse_message(octets, m, dns::ParseLimits{.max_records = 64}), dns::ParseError::none);
  return m;
}

std::uint16_t tsig_error_of(const dns::Message& m) {
  if (m.additionals.empty() || m.additionals.back().type != dns::rr_type_tsig) return 0xffff;
  const auto& r = m.additionals.back().rdata;
  const std::size_t at = dns::hmac_sha256().wire().size() + 8;
  const std::size_t mac = std::size_t{r[at]} << 8 | r[at + 1];
  return static_cast<std::uint16_t>(r[at + 4 + mac] << 8 | r[at + 5 + mac]);
}

TEST(Updates, TakesAKeyOfItsOwnAlgorithmAndSignsWithItRfc8945Section6) {
  const manannan::test::Sha256Ports ports;
  Clock clock;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a", clock.node());
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  zones.put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
  const std::string node(32, 'a');
  const manannan::test::SealingAdapters adapters;
  const auto sealer = adapters.hybrid(9);
  const std::vector<std::uint8_t> wide_secret(64, 0x66);
  const dns::TsigKey wide{dns_name("wide-key.example.com"), wide_secret, dns::hmac_sha512()};
  const std::string name = wide.name.to_text();
  UpdateKey stored{name, "example.com.", "example.com.", 600, {{node, *seal_secret(sealer, wide_secret, sealer.public_key(), update_key_context(name, node))}}};
  stored.algorithm = "hmac-sha512";
  EXPECT_EQ(decode_update_key(encode_update_key(stored)).algorithm, "hmac-sha512");
  // HMAC-SHA256 stored as none, as 0.5 stored every key; an algorithm not taken is not a key.
  EXPECT_EQ(decode_update_key("{zone: example.com., subtree: example.com., lifetime: 600, algorithm: HMAC-SHA256.}").algorithm, "");
  EXPECT_THROW(decode_update_key("{zone: example.com., subtree: example.com., lifetime: 600, algorithm: hmac-sha1}"), std::runtime_error);
  zones.put_value("tsig/" + name, encode_update_key(stored));
  Updates updates(zones, node, sealer, ports.tsig);

  // Signed with HMAC-SHA512: written, and answered under HMAC-SHA512, its whole MAC.
  const auto add = update("example.com", {{dns_name("wide.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(4)}});
  const dns::Message m = read(updates.handle(dns::append_tsig(add, wide, ports.hmac_sha512, clock.now(), 300, {}), clock.now()));
  EXPECT_EQ(m.header.rcode, dns::rcode::noerror);
  EXPECT_EQ(zones.record_sets("example.com", Zones::Bound{}).count({"wide.example.com.", dns::rr_type::a}), 1u);
  ASSERT_FALSE(m.additionals.empty());
  const auto& r = m.additionals.back().rdata;
  const auto& algorithm = dns::hmac_sha512().wire();
  ASSERT_GT(r.size(), algorithm.size() + 10);
  EXPECT_TRUE(std::equal(algorithm.begin(), algorithm.end(), r.begin()));
  EXPECT_EQ(std::size_t{r[algorithm.size() + 8]} << 8 | r[algorithm.size() + 9], 64u);
  EXPECT_EQ(tsig_error_of(m), 0);
  // Its name and secret under HMAC-SHA256: not the key, BADKEY.
  const dns::TsigKey narrow{wide.name, wide_secret};
  EXPECT_EQ(tsig_error_of(read(updates.handle(dns::append_tsig(add, narrow, ports.hmac_sha256, clock.now(), 300, {}), clock.now()))), dns::tsig_error::badkey);
}

// A key made for zone transfers only (Decision 108) is kept as such, and an
// UPDATE it signs, however good, is NOTAUTH, signed, and writes nothing; and
// a zone's rules naming a key that is no key of the zone show it as dangling.
TEST(Updates, AKeyForTransfersOnlyChangesNothingDecision108) {
  const manannan::test::Sha256Ports ports;
  Clock clock;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a", clock.node());
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  ZoneSettings settings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}};
  zones.put_zone("example.com", settings);
  const std::string node(32, 'a');
  const manannan::test::SealingAdapters adapters;
  const auto sealer = adapters.hybrid(9);
  const std::string name = key.name.to_text();
  UpdateKey stored{name, "example.com.", "example.com.", 600, {{node, *seal_secret(sealer, secret, sealer.public_key(), update_key_context(name, node))}}};
  EXPECT_TRUE(decode_update_key(encode_update_key(stored)).update);
  EXPECT_EQ(encode_update_key(stored).find("update"), std::string::npos);  // left out at its default, as 0.5 reads it
  stored.update = false;
  EXPECT_FALSE(decode_update_key(encode_update_key(stored)).update);
  zones.put_value("tsig/" + name, encode_update_key(stored));
  Updates updates(zones, node, sealer, ports.tsig);
  const auto add = update("example.com", {{dns_name("pc.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(9)}});
  const dns::Message m = read(updates.handle(dns::append_tsig(add, key, ports.hmac_sha256, clock.now(), 300, {}), clock.now()));
  EXPECT_EQ(m.header.rcode, dns::rcode::notauth);
  EXPECT_EQ(tsig_error_of(m), 0);
  EXPECT_EQ(zones.record_sets("example.com", Zones::Bound{}).count({"pc.example.com.", dns::rr_type::a}), 0u);

  // The rules name the key, a key of another zone, and one there is not.
  zones.put_zone("example.org", ZoneSettings{"ns1.example.org.", "h.example.org.", 3600, 600, 1209600, 300, 3600, {"ns1.example.org."}});
  EXPECT_TRUE(dangling_keys(zones).empty());
  settings.acl = {AclRule{"transfer", {"192.0.2.0/24"}, {name, "gone.example.com."}, false}};
  settings.notify = {NotifyTarget{"192.0.2.1:53", "other.example.org."}};
  zones.put_zone("example.com", settings);
  zones.put_value("tsig/other.example.org.", encode_update_key(UpdateKey{"other.example.org.", "example.org.", "example.org.", 600, {}}));
  const auto dangling = dangling_keys(zones);
  ASSERT_EQ(dangling.size(), 1u);
  EXPECT_EQ(dangling.at("example.com."), (std::vector<std::string>{"gone.example.com.", "other.example.org."}));
}

// The key taken away and made again as `k`.
void make_again(Zones& zones, const UpdateKey& k) {
  remove_update_key(zones, k.zone, k.name);
  create_update_key(zones, k);
}

TEST(Updates, WritesASignedUpdateAndRefusesTheRest) {
  const manannan::test::Sha256Ports ports;
  const auto& hmac = ports.hmac_sha256;
  Clock clock;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a", clock.node());
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  zones.put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
  const std::string node(32, 'a');
  const manannan::test::SealingAdapters adapters;
  const auto sealer = adapters.hybrid(9);
  const std::string name = key.name.to_text();
  UpdateKey stored{
      name, "example.com.", "hosts.example.com.", 600, {{node, *seal_secret(sealer, secret, sealer.public_key(), update_key_context(name, node))}}};
  EXPECT_EQ(decode_update_key(encode_update_key(stored)).sealed, stored.sealed);
  zones.put_value("tsig/" + name, encode_update_key(stored));
  Updates updates(zones, node, sealer, ports.tsig);

  // Signed, in the key's subtree: written, and the response signed.
  const auto add = update("example.com", {{dns_name("pc.hosts.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(9)}});
  dns::Message m = read(updates.handle(dns::append_tsig(add, key, hmac, clock.now(), 300, {}), clock.now()));
  EXPECT_EQ(m.header.rcode, dns::rcode::noerror);
  EXPECT_TRUE(m.header.qr);
  EXPECT_EQ(m.header.id, 0x1234);
  EXPECT_EQ(tsig_error_of(m), 0);
  const auto sets = zones.record_sets("example.com", Zones::Bound{});
  ASSERT_EQ(sets.count({"pc.hosts.example.com.", dns::rr_type::a}), 1u);
  EXPECT_EQ(sets.at({"pc.hosts.example.com.", dns::rr_type::a}).rdatas.front(), a_rdata(9));
  // Served from the store like any record set.
  const auto snapshot = zones.load();
  dns::Writer q;
  EXPECT_TRUE(q.add_question({dns_name("pc.hosts.example.com"), dns::rr_type::a, dns::rr_class::in}));
  EXPECT_EQ(read(dns::respond(*snapshot.catalog, q.finish(), dns::Transport::tcp)).answers.size(), 1u);
  // Kept for the key's lifetime, 600 s, and no longer.
  clock.wall.advance(std::chrono::seconds(599));
  EXPECT_EQ(zones.record_sets("example.com", Zones::Bound{}).count({"pc.hosts.example.com.", dns::rr_type::a}), 1u);
  clock.wall.advance(std::chrono::seconds(2));
  EXPECT_EQ(zones.record_sets("example.com", Zones::Bound{}).count({"pc.hosts.example.com.", dns::rr_type::a}), 0u);

  // Unsigned: REFUSED.
  EXPECT_EQ(read(updates.handle(add, clock.now())).header.rcode, dns::rcode::refused);
  // A key not known, or the wrong secret: NOTAUTH, BADKEY or BADSIG, unsigned.
  const dns::TsigKey unknown{dns_name("other.example.com"), secret};
  m = read(updates.handle(dns::append_tsig(add, unknown, hmac, clock.now(), 300, {}), clock.now()));
  EXPECT_EQ(m.header.rcode, dns::rcode::notauth);
  EXPECT_EQ(tsig_error_of(m), dns::tsig_error::badkey);
  const dns::TsigKey wrong{key.name, std::vector<std::uint8_t>(32, 1)};
  EXPECT_EQ(tsig_error_of(read(updates.handle(dns::append_tsig(add, wrong, hmac, clock.now(), 300, {}), clock.now()))), dns::tsig_error::badsig);
  // Out of the fudge: NOTAUTH, BADTIME.
  m = read(updates.handle(dns::append_tsig(add, key, hmac, clock.now() - 1000, 300, {}), clock.now()));
  EXPECT_EQ(m.header.rcode, dns::rcode::notauth);
  EXPECT_EQ(tsig_error_of(m), dns::tsig_error::badtime);
  // Outside the key's subtree: REFUSED; another zone: NOTAUTH.
  const auto outside = update("example.com", {{dns_name("www.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(1)}});
  EXPECT_EQ(read(updates.handle(dns::append_tsig(outside, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::refused);
  const auto other_zone = update("example.org", {{dns_name("a.example.org"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(1)}});
  EXPECT_EQ(read(updates.handle(dns::append_tsig(other_zone, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::notauth);
  // A prerequisite that fails: its code, nothing written.
  const auto conditional = update("example.com", {{dns_name("pc2.hosts.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(3)}},
                                  {{dns_name("pc2.hosts.example.com"), dns::rr_type::any, dns::rr_class_any, 0, {}}});
  EXPECT_EQ(read(updates.handle(dns::append_tsig(conditional, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::nxdomain);
  // What is not an update, or cannot be read.
  EXPECT_TRUE(updates.handle(std::vector<std::uint8_t>(5, 0), clock.now()).empty());
  EXPECT_EQ(read(updates.handle(std::vector<std::uint8_t>{0, 1, 0x28, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7}, clock.now())).header.rcode, dns::rcode::formerr);

  // An ACME challenge's TXT is written with TTL 0, whatever the update said,
  // and a second value joins the first; each delete takes only its own.
  const auto txt = [](std::string text) {
    std::vector<std::uint8_t> rdata{static_cast<std::uint8_t>(text.size())};
    rdata.insert(rdata.end(), text.begin(), text.end());
    return rdata;
  };
  const auto challenge = dns_name("_ACME-Challenge.PC.hosts.example.com");
  for (const auto* value : {"one", "two"}) {
    const auto put = update("example.com", {{challenge, dns::rr_type::txt, dns::rr_class::in, 120, txt(value)}});
    EXPECT_EQ(read(updates.handle(dns::append_tsig(put, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::noerror);
  }
  auto held = zones.record_sets("example.com", Zones::Bound{}).at({"_acme-challenge.pc.hosts.example.com.", dns::rr_type::txt});
  EXPECT_EQ(held.ttl, acme_challenge_ttl);
  EXPECT_EQ(held.rdatas, (std::vector<std::vector<std::uint8_t>>{txt("one"), txt("two")}));
  const auto drop = update("example.com", {{challenge, dns::rr_type::txt, dns::rr_class_none, 0, txt("one")}});
  EXPECT_EQ(read(updates.handle(dns::append_tsig(drop, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::noerror);
  held = zones.record_sets("example.com", Zones::Bound{}).at({"_acme-challenge.pc.hosts.example.com.", dns::rr_type::txt});
  EXPECT_EQ(held.rdatas, std::vector<std::vector<std::uint8_t>>{txt("two")});
  // A name that only ends in it keeps the TTL it was given.
  const auto near = update("example.com", {{dns_name("x_acme-challenge.hosts.example.com"), dns::rr_type::txt, dns::rr_class::in, 120, txt("t")}});
  EXPECT_EQ(read(updates.handle(dns::append_tsig(near, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::noerror);
  EXPECT_EQ(zones.record_sets("example.com", Zones::Bound{}).at({"x_acme-challenge.hosts.example.com.", dns::rr_type::txt}).ttl, 120u);

  // A record set an update wrote expires after the key's lifetime.
  const auto old = update("example.com", {{dns_name("gone.hosts.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(4)}});
  const std::uint64_t then = 1000000;  // long ago: its lifetime has passed
  EXPECT_EQ(read(updates.handle(dns::append_tsig(old, key, hmac, then, 300, {}), then)).header.rcode, dns::rcode::noerror);
  EXPECT_EQ(zones.record_sets("example.com", Zones::Bound{}).count({"gone.hosts.example.com.", dns::rr_type::a}), 0u);
}

// A node that joins after a key was made is sealed to by one that can open
// it, and then takes the key's updates; a key removed or made again takes
// those sealings with it.
TEST(Updates, KeysAreSealedToNodesThatJoinLater) {
  const manannan::test::Sha256Ports ports;
  const auto& hmac = ports.hmac_sha256;
  Clock clock;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a", clock.node());
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  zones.put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
  const std::string first(32, 'a'), second(32, 'b');
  const manannan::test::SealingAdapters adapters;
  const auto sealer_first = adapters.hybrid(1);
  const auto sealer_second = adapters.hybrid(2);
  const std::string name = key.name.to_text();
  const auto sealed_to = [&](const Sealer& to, const std::string& node) {
    return *seal_secret(sealer_first, secret, to.public_key(), update_key_context(name, node));
  };
  // Sealed to another place, or not hex: none opens.
  EXPECT_FALSE(open_secret(sealer_first, sealed_to(sealer_first, first), update_key_context(name, second)));
  EXPECT_FALSE(open_secret(sealer_first, "zz", update_key_context(name, first)));
  EXPECT_FALSE(seal_secret(sealer_first, secret, std::vector<std::uint8_t>(3, 1), "x"));
  create_update_key(zones, {name, "example.com.", "example.com.", 600, {{first, sealed_to(sealer_first, first)}}, "01"});
  // A key that cannot be read is left out.
  zones.put_value("tsig/broken.example.com.", "[");
  ASSERT_EQ(read_update_keys(zones, Zones::Bound{}).size(), 1u);

  const auto add = update("example.com", {{dns_name("x.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(5)}});
  Updates joined(zones, second, sealer_second, ports.tsig);
  // Held here and not opened: a fault of this node's, not of the client's key.
  EXPECT_EQ(read(joined.handle(dns::append_tsig(add, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::servfail);

  // The second node cannot seal what it cannot open; the first can, once.
  const std::map<std::string, Sealer::Octets> sealers{{first, sealer_first.public_key()}, {second, sealer_second.public_key()}};
  EXPECT_EQ(joined.reseal(sealers), 0u);
  Updates sealer(zones, first, sealer_first, ports.tsig);
  EXPECT_EQ(sealer.reseal(sealers), 1u);
  EXPECT_EQ(sealer.reseal(sealers), 0u);
  ASSERT_EQ(read_update_keys(zones, Zones::Bound{}).at(name).sealed.size(), 2u);
  EXPECT_EQ(read(joined.handle(dns::append_tsig(add, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::noerror);

  // A node sealed to under a key it does not hold cannot help.
  const auto sealer_third = adapters.hybrid(3);
  Updates stranger(zones, first, sealer_third, ports.tsig);
  EXPECT_EQ(stranger.reseal({{std::string(32, 'c'), sealer_third.public_key()}}), 0u);

  // Made again: the sealings added go, so the second node no longer opens it.
  make_again(zones, {name, "example.com.", "example.com.", 600, {{first, sealed_to(sealer_first, first)}}, "02"});
  EXPECT_EQ(read_update_keys(zones, Zones::Bound{}).at(name).sealed.size(), 1u);
  // Held here and not opened: a fault of this node's, not of the client's key.
  EXPECT_EQ(read(joined.handle(dns::append_tsig(add, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::servfail);
  // Removed, with its sealings; a sealing left without its key is never read.
  EXPECT_EQ(sealer.reseal(sealers), 1u);
  remove_update_key(zones, "example.com.", name);
  EXPECT_TRUE(read_update_keys(zones, Zones::Bound{}).empty());
  EXPECT_TRUE(zones.values(update_seal_prefix, Zones::Bound{}).empty());
  zones.put_value(std::string(update_seal_prefix) + "02/" + second, sealed_to(sealer_second, second));
  EXPECT_TRUE(read_update_keys(zones, Zones::Bound{}).empty());
  EXPECT_EQ(sealer.reseal(sealers), 0u);
}

// The update keys are sealed to the serving nodes alone (Decision 73): one
// that stops serving is left out of the map, and its sealing goes.
TEST(Updates, ANodeThatStopsServingDropsItsUpdateKeys) {
  const manannan::test::Sha256Ports ports;
  const auto& hmac = ports.hmac_sha256;
  Clock clock;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a", clock.node());
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  zones.put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
  const std::string first(32, 'a'), second(32, 'b');
  const manannan::test::SealingAdapters adapters;
  const auto sealer_first = adapters.hybrid(1);
  const auto sealer_second = adapters.hybrid(2);
  const std::string name = key.name.to_text();
  create_update_key(zones, {name,
                            "example.com.",
                            "example.com.",
                            600,
                            {{first, *seal_secret(sealer_first, secret, sealer_first.public_key(), update_key_context(name, first))}},
                            "01"});
  Updates serving(zones, first, sealer_first, ports.tsig);
  Updates stopped(zones, second, sealer_second, ports.tsig);
  ASSERT_EQ(serving.reseal({{first, sealer_first.public_key()}, {second, sealer_second.public_key()}}), 1u);
  const auto add = dns::append_tsig(update("example.com", {{dns_name("x.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(5)}}), key, hmac,
                                    clock.now(), 300, {});
  ASSERT_EQ(read(stopped.handle(add, clock.now())).header.rcode, dns::rcode::noerror);
  serving.reseal({{first, sealer_first.public_key()}});
  EXPECT_EQ(read_update_keys(zones, Zones::Bound{}).at(name).sealed.size(), 1u);
  EXPECT_TRUE(zones.values(std::string(update_seal_prefix) + "01/" + second, Zones::Bound{}).empty());
  EXPECT_EQ(read(stopped.handle(add, clock.now())).header.rcode, dns::rcode::servfail);
}

// A key made while the node served holds its sealing in the key's own
// register: that goes too, and the serving node still opens the key.
TEST(Updates, AKeyMadeWhileANodeServedDropsItsSealingWhenItStops) {
  const manannan::test::Sha256Ports ports;
  const auto& hmac = ports.hmac_sha256;
  Clock clock;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a", clock.node());
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  zones.put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
  const std::string first(32, 'a'), second(32, 'b');
  const manannan::test::SealingAdapters adapters;
  const auto sealer_first = adapters.hybrid(1);
  const auto sealer_second = adapters.hybrid(2);
  const std::string name = key.name.to_text();
  create_update_key(zones, {name,
                            "example.com.",
                            "example.com.",
                            600,
                            {{first, *seal_secret(sealer_first, secret, sealer_first.public_key(), update_key_context(name, first))},
                             {second, *seal_secret(sealer_first, secret, sealer_second.public_key(), update_key_context(name, second))}},
                            "01"});
  Updates serving(zones, first, sealer_first, ports.tsig);
  Updates stopped(zones, second, sealer_second, ports.tsig);
  const auto add = dns::append_tsig(update("example.com", {{dns_name("x.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(5)}}), key, hmac,
                                    clock.now(), 300, {});
  ASSERT_EQ(read(stopped.handle(add, clock.now())).header.rcode, dns::rcode::noerror);
  EXPECT_EQ(serving.reseal({{first, sealer_first.public_key()}}), 1u);
  EXPECT_EQ(read_update_keys(zones, Zones::Bound{}).at(name).sealed.size(), 1u);
  EXPECT_EQ(read(stopped.handle(add, clock.now())).header.rcode, dns::rcode::servfail);
  EXPECT_EQ(read(serving.handle(add, clock.now())).header.rcode, dns::rcode::noerror);
}

// A store older than a removal can bring a register back (docs/running.md).
// What was removed is marked so by its id, so that it never stands again, and
// an old making's sealing is never taken for that of a key made again.
TEST(Updates, ADeletedKeyStaysDeletedAndItsSealingsWithIt) {
  const manannan::test::Sha256Ports ports;
  const auto& hmac = ports.hmac_sha256;
  Clock clock;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a", clock.node());
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  zones.put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
  const std::string first(32, 'a'), second(32, 'b');
  const manannan::test::SealingAdapters adapters;
  const auto sealer_first = adapters.hybrid(1);
  const auto sealer_second = adapters.hybrid(2);
  const std::string name = key.name.to_text();
  const std::string seal_key = std::string(update_seal_prefix) + "01/" + second;
  const std::map<std::string, Sealer::Octets> sealers{{first, sealer_first.public_key()}, {second, sealer_second.public_key()}};
  const auto made = [&](const std::vector<std::uint8_t>& of, const std::string& id) {
    UpdateKey k{
        name, "example.com.", "example.com.", 600, {{first, *seal_secret(sealer_first, of, sealer_first.public_key(), update_key_context(name, first))}}};
    k.id = id;
    return k;
  };
  const std::vector<std::uint8_t> old_secret(secret.begin(), secret.end());
  Updates updates(zones, first, sealer_first, ports.tsig);
  Updates joined(zones, second, sealer_second, ports.tsig);
  const auto add = update("example.com", {{dns_name("x.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(5)}});
  const auto signed_add = dns::append_tsig(add, key, hmac, clock.now(), 300, {});

  // The old key, sealed to the second node later.
  create_update_key(zones, made(old_secret, "01"));
  EXPECT_EQ(decode_update_key(encode_update_key(made(old_secret, "01"))).id, "01");
  ASSERT_EQ(updates.reseal(sealers), 1u);
  const std::string old_sealing = zones.values(seal_key, Zones::Bound{}).at(seal_key);
  EXPECT_EQ(read(joined.handle(signed_add, clock.now())).header.rcode, dns::rcode::noerror);

  // Removed: its registers are gone, its id is marked, and no key is read.
  remove_update_key(zones, "example.com.", name);
  const std::string register_key = std::string(update_making_prefix) + "01";
  const std::string gone_key = std::string(update_gone_prefix) + "01";
  EXPECT_TRUE(zones.values(register_key, Zones::Bound{}).empty());
  EXPECT_TRUE(zones.values(seal_key, Zones::Bound{}).empty());
  ASSERT_EQ(zones.values(gone_key, Zones::Bound{}).count(gone_key), 1u);
  EXPECT_TRUE(read_update_keys(zones, Zones::Bound{}).empty());
  EXPECT_EQ(tsig_error_of(read(joined.handle(signed_add, clock.now()))), dns::tsig_error::badkey);
  // Brought back, sealing and all, it is still removed.
  zones.put_value(register_key, encode_update_key(made(old_secret, "01")));
  zones.put_value(seal_key, old_sealing);
  EXPECT_TRUE(read_update_keys(zones, Zones::Bound{}).empty());
  EXPECT_EQ(tsig_error_of(read(joined.handle(signed_add, clock.now()))), dns::tsig_error::badkey);
  // Removing one that was never made writes nothing.
  const auto marks = zones.values(update_gone_prefix, Zones::Bound{});
  remove_update_key(zones, "example.com.", "never.example.com.");
  EXPECT_EQ(zones.values(update_gone_prefix, Zones::Bound{}), marks);

  // Made again with another secret: the old sealing, still there, is not taken.
  std::vector<std::uint8_t> new_secret(32, 0x5a);
  create_update_key(zones, made(new_secret, "02"));
  EXPECT_EQ(read_update_keys(zones, Zones::Bound{}).at(name).sealed.count(second), 0u);
  EXPECT_EQ(read(joined.handle(signed_add, clock.now())).header.rcode, dns::rcode::servfail);
  // The second node is sealed to, and opens the new secret.
  EXPECT_EQ(updates.reseal(sealers), 1u);
  const auto opened = open_secret(sealer_second, read_update_keys(zones, Zones::Bound{}).at(name).sealed.at(second), update_key_context(name, second));
  ASSERT_TRUE(opened);
  EXPECT_TRUE(std::equal(opened->reveal().begin(), opened->reveal().end(), new_secret.begin(), new_secret.end()));
}

// A key in 0.5's form is one register for its name, made over when the key
// was: an added sealing of its says which making it is for, by the id in
// front, and one with no id is for a key with none.
TEST(Updates, AnOlderKeysSealingIsTakenOnlyForTheMakingItNames) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  const std::string first(32, 'a'), second(32, 'b');
  const std::string name = key.name.to_text();
  const auto older = [&](const std::string& id) {
    UpdateKey k{name, "example.com.", "example.com.", 600, {{first, "00"}}};
    k.id = id;
    zones.put_value(update_key_prefix + name, encode_update_key(k));
  };
  const auto sealed = [&](const std::string& value) {
    zones.put_value(std::string(update_seal_prefix) + name + "/" + second, value);
    return read_update_keys(zones, Zones::Bound{}).at(name).sealed;
  };
  older("0a");
  EXPECT_EQ(sealed("0a:11").at(second), "11");
  EXPECT_EQ(sealed("0b:11").count(second), 0u);
  EXPECT_EQ(sealed("11").count(second), 0u);
  older("");
  EXPECT_EQ(sealed("0a:11").count(second), 0u);
  EXPECT_EQ(sealed("11").at(second), "11");
}

// A key 0.5 sealed in a box: opened under the relaxation and sealed again
// in the current form to every node, this one among them; refused, it is
// neither read nor sealed again.
TEST(Updates, KeysSealedInABoxAreSealedAgain) {
  const manannan::test::Sha256Ports ports;
  const auto& hmac = ports.hmac_sha256;
  Clock clock;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a", clock.node());
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  zones.put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
  const std::string first(32, 'a'), second(32, 'b');
  const manannan::test::SealingAdapters adapters;
  const auto hybrid = adapters.hybrid(1);
  const auto previous = adapters.hybrid(9);
  const auto box = manannan::test::SealingAdapters::box(1);
  bool admit = false;
  int asked = 0;
  // Only the box is asked of `admit`: the previous key's relaxation is admitted.
  const Sealing sealing(hybrid, previous, box, [&](Sealing::Form fallback, std::string_view) {
    if (fallback == Sealing::Form::custody_v1) return true;
    ++asked;
    return admit;
  });
  const auto other = adapters.hybrid(2);
  const std::string name = key.name.to_text();
  create_update_key(zones, {name, "example.com.", "example.com.", 600, {{first, *seal_secret(box, secret, box.public_key(), "")}}, "01"});
  const std::map<std::string, Sealer::Octets> sealers{{first, sealing.public_key()}, {second, other.public_key()}};
  const auto add = update("example.com", {{dns_name("x.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(5)}});

  // Counted in the box's form, nothing asked.
  manannan::daemon::OlderForms boxed;
  count_forms(zones, first, sealing, boxed);
  EXPECT_EQ(boxed, (manannan::daemon::OlderForms{.custody_v1 = 0, .box = 1}));
  EXPECT_EQ(asked, 0);
  Updates updates(zones, first, sealing, ports.tsig);
  // Refused: the key signs nothing here, and nothing is sealed.
  EXPECT_EQ(read(updates.handle(dns::append_tsig(add, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::servfail);
  EXPECT_EQ(updates.reseal(sealers), 0u);
  EXPECT_GT(asked, 0);

  // Admitted: sealed again to both, and then each opens it without the relaxation.
  admit = true;
  EXPECT_EQ(updates.reseal(sealers), 2u);
  EXPECT_EQ(updates.reseal(sealers), 0u);
  const auto sealed = read_update_keys(zones, Zones::Bound{}).at(name).sealed;
  ASSERT_EQ(sealed.size(), 2u);
  EXPECT_TRUE(open_secret(hybrid, sealed.at(first), update_key_context(name, first)));
  EXPECT_TRUE(open_secret(other, sealed.at(second), update_key_context(name, second)));
  asked = 0;
  EXPECT_EQ(read(updates.handle(dns::append_tsig(add, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::noerror);
  EXPECT_EQ(asked, 0);
  Updates joined(zones, second, other, ports.tsig);
  EXPECT_EQ(read(joined.handle(dns::append_tsig(add, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::noerror);

  // This node's sealing made to its previous hybrid key (0.5's derivation):
  // in the current form, so no other node seals it again, but this one
  // does, to its current key, without the relaxation.
  make_again(zones, {name,
                     "example.com.",
                     "example.com.",
                     600,
                     {{first, *seal_secret(hybrid, secret, previous.public_key(), update_key_context(name, first))}, {second, sealed.at(second)}},
                     "02"});
  manannan::daemon::OlderForms counts;
  count_forms(zones, first, sealing, counts);
  EXPECT_EQ(counts, (manannan::daemon::OlderForms{.custody_v1 = 1, .box = 0}));
  EXPECT_EQ(Updates(zones, second, other, ports.tsig).reseal(sealers), 0u);
  EXPECT_EQ(updates.reseal(sealers), 1u);
  EXPECT_EQ(updates.reseal(sealers), 0u);
  counts = {};
  count_forms(zones, first, sealing, counts);
  EXPECT_EQ(counts, manannan::daemon::OlderForms{});
  EXPECT_TRUE(open_secret(hybrid, read_update_keys(zones, Zones::Bound{}).at(name).sealed.at(first), update_key_context(name, first)));
  EXPECT_EQ(asked, 0);
}

// Two makings of one key name, as two nodes cut off from each other leave
// behind (Decision 172): each is kept in a register of its own.
class TwoMakings : public ::testing::Test {
 protected:
  void SetUp() override {
    auto& store = cluster.add("a", clock.node());
    cluster.start_all();
    ASSERT_TRUE(cluster.converged());
    port.emplace(store.api());
    zones.emplace(*port);
    zones->open();
    zones->put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
  }
  UpdateKey making(const std::string& id, const std::vector<std::uint8_t>& of, const std::string& subtree) {
    UpdateKey made{name, "example.com.", subtree, 600, {{first, *seal_secret(sealer_first, of, sealer_first.public_key(), update_key_context(name, first))}}};
    made.id = id;
    return made;
  }
  // As it comes from the other side: written there, never seen here before.
  void comes(const UpdateKey& made) { zones->put_value(update_making_prefix + made.id, encode_update_key(made)); }
  dns::Message sent(const std::string& at, const std::vector<std::uint8_t>& with, const std::string& node, const Sealer& sealer) {
    Updates updates(*zones, node, sealer, ports.tsig);
    const auto add = update("example.com", {{dns_name(at), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(5)}});
    return read(updates.handle(dns::append_tsig(add, dns::TsigKey{key.name, with}, ports.hmac_sha256, clock.now(), 300, {}), clock.now()));
  }

  const manannan::test::Sha256Ports ports;
  const manannan::test::SealingAdapters adapters;
  const HybridSealer sealer_first = adapters.hybrid(1), sealer_second = adapters.hybrid(2);
  const std::string first = std::string(32, 'a'), second = std::string(32, 'b');
  const std::string name = key.name.to_text();
  const std::vector<std::uint8_t> other_secret = std::vector<std::uint8_t>(32, 0x5a);
  Clock clock;
  dagda::test::Cluster cluster;
  std::optional<manannan::daemon::DagdaStore> port;  // outlives the zones
  std::optional<Zones> zones;
};

TEST_F(TwoMakings, BothSecretsSignEachWithItsOwnRightsDecision172) {
  create_update_key(*zones, making("01", secret, "one.example.com."));
  comes(making("02", other_secret, "two.example.com."));
  EXPECT_EQ(read_makings(*zones, Zones::Bound{}).size(), 2u);
  EXPECT_EQ(sent("x.one.example.com", secret, first, sealer_first).header.rcode, dns::rcode::noerror);
  EXPECT_EQ(sent("x.two.example.com", other_secret, first, sealer_first).header.rcode, dns::rcode::noerror);
  // Neither has the other's subtree.
  EXPECT_EQ(sent("y.two.example.com", secret, first, sealer_first).header.rcode, dns::rcode::refused);
  EXPECT_EQ(sent("y.one.example.com", other_secret, first, sealer_first).header.rcode, dns::rcode::refused);
  // A secret that is neither's is still no secret.
  EXPECT_EQ(tsig_error_of(sent("y.one.example.com", std::vector<std::uint8_t>(32, 1), first, sealer_first)), dns::tsig_error::badsig);
}

TEST_F(TwoMakings, EachIsSealedToANodeThatJoinsLater) {
  create_update_key(*zones, making("01", secret, "example.com."));
  comes(making("02", other_secret, "example.com."));
  const std::map<std::string, Sealer::Octets> sealers{{first, sealer_first.public_key()}, {second, sealer_second.public_key()}};
  EXPECT_EQ(reseal_update_keys(*zones, first, sealer_first, sealers), 2u);
  EXPECT_EQ(reseal_update_keys(*zones, first, sealer_first, sealers), 0u);
  EXPECT_EQ(sent("x.example.com", secret, second, sealer_second).header.rcode, dns::rcode::noerror);
  EXPECT_EQ(sent("y.example.com", other_secret, second, sealer_second).header.rcode, dns::rcode::noerror);
}

TEST_F(TwoMakings, ARemovalTakesWhatItSawAndALaterWriteDoesNotBringItBack) {
  const auto seen = making("01", secret, "example.com.");
  create_update_key(*zones, seen);
  remove_update_key(*zones, "example.com.", name);
  EXPECT_TRUE(read_makings(*zones, Zones::Bound{}).empty());
  // The other side wrote the same making again, not knowing of the removal: it stays removed.
  comes(seen);
  EXPECT_TRUE(read_makings(*zones, Zones::Bound{}).empty());
  EXPECT_EQ(tsig_error_of(sent("x.example.com", secret, first, sealer_first)), dns::tsig_error::badkey);
  // And made another of the name, which the removal never saw: it stands.
  comes(making("02", other_secret, "example.com."));
  EXPECT_EQ(sent("x.example.com", other_secret, first, sealer_first).header.rcode, dns::rcode::noerror);
}

// A TXT RDATA of `escaped` octets that presentation form escapes, in
// strings of 255, then a string of `plain` octets that it does not.
std::vector<std::uint8_t> txt_rdata(std::size_t escaped, std::size_t plain) {
  std::vector<std::uint8_t> rdata;
  for (std::size_t left = escaped; left > 0;) {
    const std::size_t n = std::min<std::size_t>(left, 255);
    rdata.push_back(static_cast<std::uint8_t>(n));
    rdata.insert(rdata.end(), n, 0x01);
    left -= n;
  }
  rdata.push_back(static_cast<std::uint8_t>(plain));
  rdata.insert(rdata.end(), plain, 'a');
  return rdata;
}

// Any record set an update can carry is stored (RFC 2136 2.5.1): one whose
// presentation form passes the store's bound on a value is stored in wire
// form, and the update is NOERROR with every set written and read back. Until
// every member reads wire form, such an update is REFUSED and writes nothing.
TEST(Updates, StoresAnyRecordSetAnUpdateCarries) {
  const manannan::test::Sha256Ports ports;
  const auto& hmac = ports.hmac_sha256;
  Clock clock;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a", clock.node());
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  bool every_member = false;
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, [&] { return every_member; });
  zones.open();
  zones.put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
  const std::string node(32, 'a');
  const manannan::test::SealingAdapters adapters;
  const auto sealer = adapters.hybrid(9);
  const std::string name = key.name.to_text();
  create_update_key(
      zones,
      {name, "example.com.", "hosts.example.com.", 600, {{node, *seal_secret(sealer, secret, sealer.public_key(), update_key_context(name, node))}}, "01"});
  Updates updates(zones, node, sealer, ports.tsig);

  // 250 strings of 255 octets that presentation form escapes, four times
  // its wire length as text, beside a set that fits either way.
  const auto large = txt_rdata(250 * 255, 0);
  const auto request = update("example.com", {{dns_name("small.hosts.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(1)},
                                              {dns_name("large.hosts.example.com"), dns::rr_type::txt, dns::rr_class::in, 60, large}});
  const auto signed_request = dns::append_tsig(request, key, hmac, clock.now(), 300, {});
  EXPECT_LE(signed_request.size(), 65535u);  // within DNS's own bound on a message
  const dns::Message refused = read(updates.handle(signed_request, clock.now()));
  EXPECT_EQ(refused.header.rcode, dns::rcode::refused);
  EXPECT_EQ(tsig_error_of(refused), 0);
  EXPECT_TRUE(zones.record_sets("example.com", Zones::Bound{}).empty());
  every_member = true;
  const dns::Message m = read(updates.handle(dns::append_tsig(request, key, hmac, clock.now(), 300, {}), clock.now()));
  EXPECT_EQ(m.header.rcode, dns::rcode::noerror);
  EXPECT_EQ(tsig_error_of(m), 0);
  const auto sets = zones.record_sets("example.com", Zones::Bound{});
  ASSERT_EQ(sets.count({"large.hosts.example.com.", dns::rr_type::txt}), 1u);
  EXPECT_EQ(sets.at({"large.hosts.example.com.", dns::rr_type::txt}).rdatas, std::vector<std::vector<std::uint8_t>>{large});
  ASSERT_EQ(sets.count({"small.hosts.example.com.", dns::rr_type::a}), 1u);
  EXPECT_EQ(sets.at({"small.hosts.example.com.", dns::rr_type::a}).rdatas, std::vector<std::vector<std::uint8_t>>{a_rdata(1)});
}

// In a zone with dnssec on, the server makes the DNSSEC types itself, as BIND
// does in a secure zone: an update that adds or deletes a DNSKEY, RRSIG, NSEC,
// NSEC3, NSEC3PARAM, CDS or CDNSKEY set, or names one as a prerequisite, is
// REFUSED, signed, and nothing is written. With dnssec off it is taken. A
// prerequisite naming one is refused too, until S3 puts those sets in the
// zone's content: a gap against BIND, which tests it against the signed zone.
// GAP (closes at S3): invert the prerequisite case below to be evaluated
// against the sets the zone serves (exists, not exists, value-dependent).
TEST(Updates, AnUpdateToASignedZoneChangesNoDnssecTypes) {
  const manannan::test::Sha256Ports ports;
  const auto& hmac = ports.hmac_sha256;
  Clock clock;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a", clock.node());
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  ZoneSettings settings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}};
  settings.dnssec = true;
  zones.put_zone("example.com", settings);
  const std::string node(32, 'a');
  const manannan::test::SealingAdapters adapters;
  const auto sealer = adapters.hybrid(9);
  const std::string name = key.name.to_text();
  create_update_key(
      zones, {name, "example.com.", "example.com.", 600, {{node, *seal_secret(sealer, secret, sealer.public_key(), update_key_context(name, node))}}, "01"});
  Updates updates(zones, node, sealer, ports.tsig);
  const auto answer = [&](const std::vector<std::uint8_t>& request) {
    return read(updates.handle(dns::append_tsig(request, key, hmac, clock.now(), 300, {}), clock.now()));
  };

  // An RRSIG naming www's A set: type covered, algorithm, labels, original
  // TTL, expiration, inception, key tag, the signer, and a signature.
  std::vector<std::uint8_t> rrsig{0, 1, 15, 3, 0, 0, 0, 60, 0x7f, 0, 0, 0, 0x60, 0, 0, 0, 0x12, 0x34};
  const auto signer = dns_name("example.com").wire();
  rrsig.insert(rrsig.end(), signer.begin(), signer.end());
  rrsig.insert(rrsig.end(), 64, 0x5a);
  std::vector<std::uint8_t> dnskey{0x01, 0x01, 3, 15};
  dnskey.insert(dnskey.end(), 32, 0x11);
  const auto add_rrsig = update("example.com", {{dns_name("www.example.com"), dns::rr_type::rrsig, dns::rr_class::in, 60, rrsig}});
  dns::Message m = answer(add_rrsig);
  EXPECT_EQ(m.header.rcode, dns::rcode::refused);
  EXPECT_EQ(tsig_error_of(m), 0);
  EXPECT_EQ(answer(update("example.com", {{dns_name("example.com"), dns::rr_type::dnskey, dns::rr_class::in, 3600, dnskey}})).header.rcode,
            dns::rcode::refused);
  // Deleting such a set, or an update conditional on one (the prerequisite
  // case is the GAP above, refused only until S3).
  EXPECT_EQ(answer(update("example.com", {{dns_name("www.example.com"), dns::rr_type::rrsig, dns::rr_class_any, 0, {}}})).header.rcode, dns::rcode::refused);
  EXPECT_EQ(answer(update("example.com", {{dns_name("www.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(1)}},
                          {{dns_name("www.example.com"), dns::rr_type::nsec, dns::rr_class_none, 0, {}}}))
                .header.rcode,
            dns::rcode::refused);
  EXPECT_TRUE(zones.record_sets("example.com", Zones::Bound{}).empty());

  // An update of other types is taken as ever.
  EXPECT_EQ(answer(update("example.com", {{dns_name("www.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(1)}})).header.rcode,
            dns::rcode::noerror);

  // With dnssec off, the same RRSIG is written as given.
  settings.dnssec = false;
  zones.put_zone("example.com", settings);
  EXPECT_EQ(answer(add_rrsig).header.rcode, dns::rcode::noerror);
  EXPECT_EQ(zones.record_sets("example.com", Zones::Bound{}).count({"www.example.com.", dns::rr_type::rrsig}), 1u);
}

// RFC 2136 2: an update is a DNS message, and any number of its records that
// fit in one is read. Past the operator's bound (dns.update_records), it is
// FORMERR.
TEST(Updates, ReadsAsManyRecordsAsAMessageHoldsAndNoMoreThanItIsToldRfc2136Section2) {
  const manannan::test::Sha256Ports ports;
  const auto& hmac = ports.hmac_sha256;
  Clock clock;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a", clock.node());
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  zones.put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
  const std::string node(32, 'a');
  const manannan::test::SealingAdapters adapters;
  const auto sealer = adapters.hybrid(9);
  const std::string name = key.name.to_text();
  create_update_key(
      zones,
      {name, "example.com.", "hosts.example.com.", 600, {{node, *seal_secret(sealer, secret, sealer.public_key(), update_key_context(name, node))}}, "01"});

  // The most a message of 65535 octets holds: twelve of header, and five for each root-named question.
  EXPECT_EQ(default_update_records, (65535u - 12u) / 5u);

  // 1100 deletions of names not there (RFC 2136 2.5.2): more than the 1024 once read, every one taken.
  std::vector<dns::Record> deletions;
  for (int i = 0; i < 1100; ++i) deletions.push_back({dns_name("n" + std::to_string(i) + ".hosts.example.com"), dns::rr_type::any, 255, 0, {}});
  const auto many = update("example.com", deletions);
  EXPECT_LT(many.size(), 65535u);
  Updates updates(zones, node, sealer, ports.tsig);
  EXPECT_EQ(read(updates.handle(dns::append_tsig(many, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::noerror);

  // Told four: the question, three deletions and the TSIG are five records, FORMERR.
  Updates bounded(zones, node, sealer, ports.tsig, 4);
  const auto five = update("example.com", {deletions[0], deletions[1], deletions[2]});
  EXPECT_EQ(read(bounded.handle(dns::append_tsig(five, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::formerr);
  const auto four = update("example.com", {deletions[0], deletions[1]});
  EXPECT_EQ(read(bounded.handle(dns::append_tsig(four, key, hmac, clock.now(), 300, {}), clock.now())).header.rcode, dns::rcode::noerror);
}

// A store that cannot be read; an update signed twice (FORMERR); and one for
// a zone that is not stored, though its key is (NOTAUTH, signed).
TEST(Updates, AnswersWhatItCannotTakeAndSaysWhatItCannotRead) {
  const manannan::test::Sha256Ports ports;
  const auto& hmac = ports.hmac_sha256;
  Clock clock;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a", clock.node());
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());

  manannan::daemon::DagdaStore unopened_store(a.api());
  Zones unopened(unopened_store);
  EXPECT_THROW(read_update_keys(unopened, Zones::Bound{}), std::runtime_error);
  EXPECT_THROW(create_update_key(unopened, {"k.example.com.", "example.com.", "example.com.", 600, {}, "01"}), std::runtime_error);

  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  const std::string node(32, 'a');
  const manannan::test::SealingAdapters adapters;
  const auto sealer = adapters.hybrid(9);
  const std::string name = key.name.to_text();
  const UpdateKey left{name, "example.net.", "example.net.", 600, {{node, *seal_secret(sealer, secret, sealer.public_key(), update_key_context(name, node))}},
                       "01"};
  // A key is made for a zone that is there, and only once.
  EXPECT_THROW(create_update_key(zones, left), NoZone);
  // Its id is random and in hex, or it is not made.
  EXPECT_THROW(create_update_key(zones, {name, "example.net.", "example.net.", 600, {}}), std::invalid_argument);
  EXPECT_THROW(create_update_key(zones, {name, "example.net.", "example.net.", 600, {}, "a/b"}), std::invalid_argument);
  EXPECT_THROW(remove_update_key(zones, "example.net.", name), NoZone);
  zones.put_value(update_key_prefix + name, encode_update_key(left));
  Updates updates(zones, node, sealer, ports.tsig);

  const auto add = update("example.net", {{dns_name("pc.example.net"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(9)}});
  const dns::Message m = read(updates.handle(dns::append_tsig(add, key, hmac, clock.now(), 300, {}), clock.now()));
  EXPECT_EQ(m.header.rcode, dns::rcode::notauth);
  EXPECT_EQ(tsig_error_of(m), 0);
  EXPECT_TRUE(zones.record_sets("example.net", Zones::Bound{}).empty());

  const auto twice = dns::append_tsig(dns::append_tsig(add, key, hmac, clock.now(), 300, {}), key, hmac, clock.now(), 300, {});
  EXPECT_EQ(read(updates.handle(twice, clock.now())).header.rcode, dns::rcode::formerr);
}

// An update is written on the zone and the key it was judged from. What
// changes in between, here while its MAC is being computed and by a second
// Zones over the same store, has it judged again, whole.
class OvertakenUpdate : public ::testing::Test {
 protected:
  void SetUp() override {
    auto& a = cluster.add("a", clock.node());
    cluster.start_all();
    ASSERT_TRUE(cluster.converged());
    port.emplace(a.api());
    zones.emplace(*port, std::chrono::seconds(30), [this](const std::string& line) { warnings.push_back(line); });
    other.emplace(*port);
    zones->open();
    other->open();
    zones->create_zone("example.com", settings);
    create_update_key(*zones, stored());
  }
  void TearDown() override {
    zones.reset();
    other.reset();
  }
  UpdateKey stored() const {
    return {name, "example.com.", "example.com.", 600, {{node, *seal_secret(sealer, secret, sealer.public_key(), update_key_context(name, node))}}, "01"};
  }
  // The answer to an update putting pc's A, `meanwhile` happening while its MAC is computed.
  dns::Message answer(const std::function<void()>& meanwhile) {
    const auto add = update("example.com", {{dns_name("pc.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(9)}});
    const manannan::test::InterruptedMac mac(meanwhile);
    const dns::TsigMacs macs{mac, ports.hmac_sha384, ports.hmac_sha512};
    Updates updates(*zones, node, sealer, macs);
    return read(updates.handle(dns::append_tsig(add, key, ports.hmac_sha256, clock.now(), 300, {}), clock.now()));
  }

  const ZoneSettings settings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}};
  const std::string node = std::string(32, 'a');
  const std::string name = key.name.to_text();
  const manannan::test::Sha256Ports ports;
  const manannan::test::SealingAdapters adapters;
  const HybridSealer sealer = adapters.hybrid(9);
  Clock clock;
  dagda::test::Cluster cluster;
  std::vector<std::string> warnings;
  std::optional<manannan::daemon::DagdaStore> port;  // outlives both
  std::optional<Zones> zones, other;
};

TEST_F(OvertakenUpdate, KeepsTheSettingsWrittenMeanwhile) {
  ZoneSettings changed = settings;
  changed.ttl = 77;
  bool done = false;
  const auto m = answer([&] {
    if (!std::exchange(done, true)) other->put_zone("example.com", changed);
  });
  EXPECT_EQ(m.header.rcode, dns::rcode::noerror);
  EXPECT_EQ(zones->zone("example.com")->settings, changed);
  EXPECT_EQ(zones->record_sets("example.com", Zones::Bound{}).size(), 1u);
}

// A key is merged data (Decision 172): an update judged before its removal was
// written stands, and the next is refused.
TEST_F(OvertakenUpdate, JudgedBeforeItsKeyWasRemovedStandsAndTheNextIsRefused) {
  bool done = false;
  const auto m = answer([&] {
    if (!std::exchange(done, true)) remove_update_key(*other, "example.com.", name);
  });
  EXPECT_EQ(m.header.rcode, dns::rcode::noerror);
  EXPECT_EQ(zones->record_sets("example.com", Zones::Bound{}).size(), 1u);
  EXPECT_EQ(tsig_error_of(answer([] {})), dns::tsig_error::badkey);
}

TEST_F(OvertakenUpdate, IsServfailWhenEveryTryIsOvertaken) {
  ZoneSettings changed = settings;
  const auto m = answer([&] {
    ++changed.ttl;
    other->put_zone("example.com", changed);
  });
  EXPECT_EQ(m.header.rcode, dns::rcode::servfail);
  EXPECT_EQ(tsig_error_of(m), 0);
  EXPECT_TRUE(zones->record_sets("example.com", Zones::Bound{}).empty());
  EXPECT_EQ(warnings.size(), 1u);
}

// A key's write is its own registers' alone: nothing of its zone moves, not
// its settings, its stamp nor its count.
TEST_F(OvertakenUpdate, AKeysWriteTouchesNothingOfItsZone) {
  const auto count = zones->values("serial/example.com.", Zones::Bound{});
  const auto stamp = zones->zone("example.com")->stamp;
  UpdateKey added = stored();
  added.name = "second.example.com.";
  added.id = "02";
  create_update_key(*zones, added);
  EXPECT_EQ(read_update_keys(*zones, Zones::Bound{}).size(), 2u);
  remove_update_key(*zones, "example.com.", added.name);
  EXPECT_EQ(read_update_keys(*zones, Zones::Bound{}).size(), 1u);
  EXPECT_EQ(zones->zone("example.com")->settings, settings);
  EXPECT_EQ(zones->zone("example.com")->stamp, stamp);
  EXPECT_EQ(zones->values("serial/example.com.", Zones::Bound{}), count);
  EXPECT_THROW(create_update_key(*zones, stored()), AlreadyExists);
}

// A zone's write and an update key's, left unfinished by the store (its
// deadline passed; not a conflict), may yet land: each throws OutcomeUnknown
// (Decision 140), not a plain error, which the admin API would call nothing
// written.
TEST(Updates, AnUnfinishedKeyWriteMayYetLand) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore real(a.api());
  manannan::test::RefusedCommits store(real);
  Zones zones(store);
  zones.open();
  const ZoneSettings settings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}};
  zones.put_zone("example.com", settings);
  const std::string node(32, 'a');
  const UpdateKey made{"k.example.com.", "example.com.", "example.com.", 600, {{node, "00"}}, "01"};
  store.refuse = true;
  EXPECT_THROW(zones.put_zone("example.net", settings), OutcomeUnknown);
  EXPECT_THROW(create_update_key(zones, made), OutcomeUnknown);
  store.refuse = false;
  create_update_key(zones, made);
  store.refuse = true;
  EXPECT_THROW(remove_update_key(zones, "example.com.", "k.example.com."), OutcomeUnknown);
}

}  // namespace
