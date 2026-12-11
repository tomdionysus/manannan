//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Signed dynamic update into the store (spec 8.4) on a node on loopback: a
// key sealed to the node, an update signed with it written and served, its
// record set expiring after the key's lifetime; and what is refused: an
// unsigned update (REFUSED), an unknown key or a bad MAC (NOTAUTH with an
// unsigned TSIG), a time out of the fudge (NOTAUTH, signed), a name outside
// the key's subtree (REFUSED), another zone (NOTAUTH).

#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <functional>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "fixtures/dns_zone.h"
#include "manannan/daemon/updates.h"
#include "manannan/dns/engine.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/writer.h"

namespace {
using namespace manannan::daemon;
namespace dns = manannan::dns;
using manannan::test::a_rdata;
using manannan::test::dns_name;

// The store expires registers by the wall clock, so the update's time is now.
const std::uint64_t now =
    static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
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

// What happens between an update being judged and its write: nothing, as in the daemon.
const std::function<void()> nothing = [] {};

// The key taken away and made again as `k`.
void make_again(Zones& zones, const UpdateKey& k) {
  remove_update_key(zones, k.zone, k.name);
  create_update_key(zones, k);
}

TEST(Updates, WritesASignedUpdateAndRefusesTheRest) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  Zones zones(a.api());
  zones.open();
  zones.put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
  const std::string node(32, 'a');
  const BoxKeys box = BoxKeys::from_seed(std::vector<std::uint8_t>(32, 9));
  UpdateKey stored{key.name.to_text(), "example.com.", "hosts.example.com.", 600, {{node, seal_secret(secret, box.public_key)}}};
  EXPECT_EQ(decode_update_key(encode_update_key(stored)).sealed, stored.sealed);
  zones.put_value("tsig/" + key.name.to_text(), encode_update_key(stored));
  Updates updates(zones, node, box, nothing);

  // Signed, in the key's subtree: written, and the response signed.
  const auto add = update("example.com", {{dns_name("pc.hosts.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(9)}});
  dns::Message m = read(updates.handle(dns::append_tsig(add, key, now, 300, {}), now));
  EXPECT_EQ(m.header.rcode, dns::rcode::noerror);
  EXPECT_TRUE(m.header.qr);
  EXPECT_EQ(m.header.id, 0x1234);
  EXPECT_EQ(tsig_error_of(m), 0);
  const auto sets = zones.record_sets("example.com");
  ASSERT_EQ(sets.count({"pc.hosts.example.com.", dns::rr_type::a}), 1u);
  EXPECT_EQ(sets.at({"pc.hosts.example.com.", dns::rr_type::a}).rdatas.front(), a_rdata(9));
  // Served from the store like any record set.
  const auto snapshot = zones.load();
  dns::Writer q;
  EXPECT_TRUE(q.add_question({dns_name("pc.hosts.example.com"), dns::rr_type::a, dns::rr_class::in}));
  EXPECT_EQ(read(dns::respond(*snapshot.catalog, q.finish(), dns::Transport::tcp)).answers.size(), 1u);

  // Unsigned: REFUSED.
  EXPECT_EQ(read(updates.handle(add, now)).header.rcode, dns::rcode::refused);
  // A key not known, or the wrong secret: NOTAUTH, BADKEY or BADSIG, unsigned.
  const dns::TsigKey unknown{dns_name("other.example.com"), secret};
  m = read(updates.handle(dns::append_tsig(add, unknown, now, 300, {}), now));
  EXPECT_EQ(m.header.rcode, dns::rcode::notauth);
  EXPECT_EQ(tsig_error_of(m), dns::tsig_error::badkey);
  const dns::TsigKey wrong{key.name, std::vector<std::uint8_t>(32, 1)};
  EXPECT_EQ(tsig_error_of(read(updates.handle(dns::append_tsig(add, wrong, now, 300, {}), now))), dns::tsig_error::badsig);
  // Out of the fudge: NOTAUTH, BADTIME.
  m = read(updates.handle(dns::append_tsig(add, key, now - 1000, 300, {}), now));
  EXPECT_EQ(m.header.rcode, dns::rcode::notauth);
  EXPECT_EQ(tsig_error_of(m), dns::tsig_error::badtime);
  // Outside the key's subtree: REFUSED; another zone: NOTAUTH.
  const auto outside = update("example.com", {{dns_name("www.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(1)}});
  EXPECT_EQ(read(updates.handle(dns::append_tsig(outside, key, now, 300, {}), now)).header.rcode, dns::rcode::refused);
  const auto other_zone = update("example.org", {{dns_name("a.example.org"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(1)}});
  EXPECT_EQ(read(updates.handle(dns::append_tsig(other_zone, key, now, 300, {}), now)).header.rcode, dns::rcode::notauth);
  // A prerequisite that fails: its code, nothing written.
  const auto conditional = update("example.com", {{dns_name("pc2.hosts.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(3)}},
                                  {{dns_name("pc2.hosts.example.com"), dns::rr_type::any, dns::rr_class_any, 0, {}}});
  EXPECT_EQ(read(updates.handle(dns::append_tsig(conditional, key, now, 300, {}), now)).header.rcode, dns::rcode::nxdomain);
  // What is not an update, or cannot be read.
  EXPECT_TRUE(updates.handle(std::vector<std::uint8_t>(5, 0), now).empty());
  EXPECT_EQ(read(updates.handle(std::vector<std::uint8_t>{0, 1, 0x28, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7}, now)).header.rcode, dns::rcode::formerr);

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
    EXPECT_EQ(read(updates.handle(dns::append_tsig(put, key, now, 300, {}), now)).header.rcode, dns::rcode::noerror);
  }
  auto held = zones.record_sets("example.com").at({"_acme-challenge.pc.hosts.example.com.", dns::rr_type::txt});
  EXPECT_EQ(held.ttl, acme_challenge_ttl);
  EXPECT_EQ(held.rdatas, (std::vector<std::vector<std::uint8_t>>{txt("one"), txt("two")}));
  const auto drop = update("example.com", {{challenge, dns::rr_type::txt, dns::rr_class_none, 0, txt("one")}});
  EXPECT_EQ(read(updates.handle(dns::append_tsig(drop, key, now, 300, {}), now)).header.rcode, dns::rcode::noerror);
  held = zones.record_sets("example.com").at({"_acme-challenge.pc.hosts.example.com.", dns::rr_type::txt});
  EXPECT_EQ(held.rdatas, std::vector<std::vector<std::uint8_t>>{txt("two")});
  // A name that only ends in it keeps the TTL it was given.
  const auto near = update("example.com", {{dns_name("x_acme-challenge.hosts.example.com"), dns::rr_type::txt, dns::rr_class::in, 120, txt("t")}});
  EXPECT_EQ(read(updates.handle(dns::append_tsig(near, key, now, 300, {}), now)).header.rcode, dns::rcode::noerror);
  EXPECT_EQ(zones.record_sets("example.com").at({"x_acme-challenge.hosts.example.com.", dns::rr_type::txt}).ttl, 120u);

  // A record set an update wrote expires after the key's lifetime.
  const auto old = update("example.com", {{dns_name("gone.hosts.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(4)}});
  const std::uint64_t then = 1000000;  // long ago: its lifetime has passed
  EXPECT_EQ(read(updates.handle(dns::append_tsig(old, key, then, 300, {}), then)).header.rcode, dns::rcode::noerror);
  EXPECT_EQ(zones.record_sets("example.com").count({"gone.hosts.example.com.", dns::rr_type::a}), 0u);
}

// A node that joins after a key was made is sealed to by one that can open
// it, and then takes the key's updates; a key removed or made again takes
// those sealings with it.
TEST(Updates, KeysAreSealedToNodesThatJoinLater) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  Zones zones(a.api());
  zones.open();
  zones.put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
  const std::string first(32, 'a'), second(32, 'b');
  const BoxKeys box_first = BoxKeys::from_seed(std::vector<std::uint8_t>(32, 1));
  const BoxKeys box_second = BoxKeys::from_seed(std::vector<std::uint8_t>(32, 2));
  const std::string name = key.name.to_text();
  create_update_key(zones, {name, "example.com.", "example.com.", 600, {{first, seal_secret(secret, box_first.public_key)}}});
  // A key that cannot be read is left out.
  zones.put_value("tsig/broken.example.com.", "[");
  ASSERT_EQ(read_update_keys(zones).size(), 1u);

  const auto add = update("example.com", {{dns_name("x.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(5)}});
  Updates joined(zones, second, box_second, nothing);
  EXPECT_EQ(tsig_error_of(read(joined.handle(dns::append_tsig(add, key, now, 300, {}), now))), dns::tsig_error::badkey);

  // The second node cannot seal what it cannot open; the first can, once.
  const std::map<std::string, std::array<std::uint8_t, 32>> sealers{{first, box_first.public_key}, {second, box_second.public_key}};
  EXPECT_EQ(joined.reseal(sealers), 0u);
  Updates sealer(zones, first, box_first, nothing);
  EXPECT_EQ(sealer.reseal(sealers), 1u);
  EXPECT_EQ(sealer.reseal(sealers), 0u);
  ASSERT_EQ(read_update_keys(zones).at(name).sealed.size(), 2u);
  EXPECT_EQ(read(joined.handle(dns::append_tsig(add, key, now, 300, {}), now)).header.rcode, dns::rcode::noerror);

  // A node sealed to under a key it does not hold cannot help.
  const BoxKeys box_third = BoxKeys::from_seed(std::vector<std::uint8_t>(32, 3));
  Updates stranger(zones, first, box_third, nothing);
  EXPECT_EQ(stranger.reseal({{std::string(32, 'c'), box_third.public_key}}), 0u);

  // Made again: the sealings added go, so the second node no longer opens it.
  make_again(zones, {name, "example.com.", "example.com.", 600, {{first, seal_secret(secret, box_first.public_key)}}});
  EXPECT_EQ(read_update_keys(zones).at(name).sealed.size(), 1u);
  EXPECT_EQ(tsig_error_of(read(joined.handle(dns::append_tsig(add, key, now, 300, {}), now))), dns::tsig_error::badkey);
  // Removed, with its sealings; a sealing left without its key is never read.
  EXPECT_EQ(sealer.reseal(sealers), 1u);
  remove_update_key(zones, "example.com.", name);
  EXPECT_TRUE(read_update_keys(zones).empty());
  EXPECT_TRUE(zones.values(update_seal_prefix).empty());
  zones.put_value(std::string(update_seal_prefix) + name + "/" + second, seal_secret(secret, box_second.public_key));
  EXPECT_TRUE(read_update_keys(zones).empty());
  EXPECT_EQ(sealer.reseal(sealers), 0u);
}

// A store that cannot be read; an update signed twice (FORMERR); and one for
// a zone that is not stored, though its key is (NOTAUTH, signed).
TEST(Updates, AnswersWhatItCannotTakeAndSaysWhatItCannotRead) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());

  Zones unopened(a.api());
  EXPECT_THROW(read_update_keys(unopened), std::runtime_error);
  EXPECT_THROW(create_update_key(unopened, {"k.example.com.", "example.com.", "example.com.", 600, {}}), std::runtime_error);

  Zones zones(a.api());
  zones.open();
  const std::string node(32, 'a');
  const BoxKeys box = BoxKeys::from_seed(std::vector<std::uint8_t>(32, 9));
  const std::string name = key.name.to_text();
  const UpdateKey left{name, "example.net.", "example.net.", 600, {{node, seal_secret(secret, box.public_key)}}};
  // A key is made for a zone that is there, and only once.
  EXPECT_THROW(create_update_key(zones, left), NoZone);
  EXPECT_THROW(remove_update_key(zones, "example.net.", name), NoZone);
  zones.put_value(update_key_prefix + name, encode_update_key(left));
  Updates updates(zones, node, box, nothing);

  const auto add = update("example.net", {{dns_name("pc.example.net"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(9)}});
  const dns::Message m = read(updates.handle(dns::append_tsig(add, key, now, 300, {}), now));
  EXPECT_EQ(m.header.rcode, dns::rcode::notauth);
  EXPECT_EQ(tsig_error_of(m), 0);
  EXPECT_TRUE(zones.record_sets("example.net").empty());

  const auto twice = dns::append_tsig(dns::append_tsig(add, key, now, 300, {}), key, now, 300, {});
  EXPECT_EQ(read(updates.handle(twice, now)).header.rcode, dns::rcode::formerr);
}

// An update is written on the zone and the key it was judged from. What
// changes in between, here once it is judged and by a second Zones over the
// same store, has it judged again, whole.
class OvertakenUpdate : public ::testing::Test {
 protected:
  void SetUp() override {
    auto& a = cluster.add("a");
    cluster.start_all();
    ASSERT_TRUE(cluster.converged());
    zones.emplace(a.api(), std::chrono::seconds(30), [this](const std::string& line) { warnings.push_back(line); });
    other.emplace(a.api());
    zones->open();
    other->open();
    zones->create_zone("example.com", settings);
    create_update_key(*zones, stored());
  }
  void TearDown() override {
    zones.reset();
    other.reset();
  }
  UpdateKey stored() const { return {name, "example.com.", "example.com.", 600, {{node, seal_secret(secret, box.public_key)}}}; }
  // The answer to an update putting pc's A, `meanwhile` happening once it is judged.
  dns::Message answer(const std::function<void()>& meanwhile) {
    const auto add = update("example.com", {{dns_name("pc.example.com"), dns::rr_type::a, dns::rr_class::in, 60, a_rdata(9)}});
    Updates updates(*zones, node, box, meanwhile);
    return read(updates.handle(dns::append_tsig(add, key, now, 300, {}), now));
  }

  const ZoneSettings settings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}};
  const std::string node = std::string(32, 'a');
  const std::string name = key.name.to_text();
  const BoxKeys box = BoxKeys::from_seed(std::vector<std::uint8_t>(32, 9));
  dagda::test::Cluster cluster;
  std::vector<std::string> warnings;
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
  EXPECT_EQ(zones->record_sets("example.com").size(), 1u);
}

TEST_F(OvertakenUpdate, IsJudgedAgainWhenItsKeyChangedMeanwhile) {
  bool done = false;
  const auto m = answer([&] {
    if (!std::exchange(done, true)) remove_update_key(*other, "example.com.", name);
  });
  EXPECT_EQ(m.header.rcode, dns::rcode::notauth);
  EXPECT_EQ(tsig_error_of(m), dns::tsig_error::badkey);
  EXPECT_TRUE(zones->record_sets("example.com").empty());
}

TEST_F(OvertakenUpdate, IsServfailWhenEveryTryIsOvertaken) {
  ZoneSettings changed = settings;
  const auto m = answer([&] {
    ++changed.ttl;
    other->put_zone("example.com", changed);
  });
  EXPECT_EQ(m.header.rcode, dns::rcode::servfail);
  EXPECT_EQ(tsig_error_of(m), 0);
  EXPECT_TRUE(zones->record_sets("example.com").empty());
  EXPECT_EQ(warnings.size(), 1u);
}

// A key's write goes with its zone's register: on the zone it was decided
// from, the settings written meanwhile kept.
TEST_F(OvertakenUpdate, AKeysWriteKeepsTheSettingsWrittenMeanwhile) {
  UpdateKey second = stored();
  second.name = "second.example.com.";
  const auto creation = update_key_creation(*zones, second);
  ZoneSettings changed = settings;
  changed.ttl = 77;
  int decided = 0;
  zones->change("example.com", "the update key", [&](const std::optional<StoredRegister>& zone) {
    auto change = creation(zone);
    if (++decided == 1) other->put_zone("example.com", changed);
    return change;
  });
  EXPECT_EQ(decided, 2);
  EXPECT_EQ(zones->zone("example.com")->settings, changed);
  EXPECT_EQ(read_update_keys(*zones).size(), 2u);

  const auto stamp = zones->zone("example.com")->stamp;
  remove_update_key(*zones, "example.com.", second.name);
  EXPECT_GT(zones->zone("example.com")->stamp, stamp);
  EXPECT_THROW(create_update_key(*zones, stored()), AlreadyExists);
}

}  // namespace
