//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The zones in Dagda: the register values, the catalog built from them with
// its serial and its deterministic repair (spec 9.1: a record set that
// cannot be held dropped, the apex SOA and NS only from the zone's settings,
// a CNAME losing to other data unless it is the later change), and the
// space on a two-node cluster on loopback, served from each node's replica.

#include <gtest/gtest.h>

#include <algorithm>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <filesystem>
#include <functional>
#include <future>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include "dagda/heads/register_map.h"
#include "dagda/test/fixtures/cluster.h"
#include "dannan/test/fixtures/stepped_time.h"
#include "manannan/admin/store_backend.h"
#include "manannan/daemon/admin_log.h"
#include "manannan/daemon/dagda_store.h"
#include "manannan/daemon/key_roll.h"
#include "manannan/daemon/sealing.h"
#include "manannan/daemon/transfers.h"
#include "manannan/daemon/updates.h"
#include "manannan/daemon/zones.h"
#include "manannan/dns/engine.h"
#include "manannan/dns/transfer.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/update.h"
#include "manannan/dns/writer.h"
#include "manannan/test/fixtures/agreed_registers.h"
#include "manannan/test/fixtures/clocks.h"
#include "manannan/test/fixtures/crypto.h"
#include "manannan/test/fixtures/dns_zone.h"
#include "manannan/test/fixtures/recording_store.h"

namespace {
using manannan::daemon::AclRule;
using manannan::daemon::Bindings;
using manannan::daemon::build_snapshot;
using manannan::daemon::decode_record_set;
using manannan::daemon::decode_zone;
using manannan::daemon::encode_record_set;
using manannan::daemon::encode_record_set_wire;
using manannan::daemon::encode_zone;
using manannan::daemon::every_member_reads_wire;
using manannan::daemon::Journal;
using manannan::daemon::journal_advert;
using manannan::daemon::key_name;
using manannan::daemon::named_keys;
using manannan::daemon::NodeView;
using manannan::daemon::NotifyTarget;
using manannan::daemon::reads_wire_advert;
using manannan::daemon::RecordSet;
using manannan::daemon::RecordSetTooLarge;
using manannan::daemon::serves_advert;
using manannan::daemon::ServiceBinding;
using manannan::daemon::Snapshot;
using manannan::daemon::stored_value;
using manannan::daemon::StoredRegister;
using manannan::daemon::Zones;
using manannan::daemon::ZoneSettings;
using manannan::dns::Message;
namespace rr_type = manannan::dns::rr_type;
namespace rcode = manannan::dns::rcode;

const ZoneSettings example{"ns1.example.com.", "hostmaster.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com.", "ns2.example.net."}};

// A stamp at `seconds` past the epoch, plus `logical`.
std::uint64_t stamp_at(std::uint64_t seconds, std::uint16_t logical = 0) { return ((seconds * 1000) << 16) | logical; }

StoredRegister zone_register(const std::string& origin, const ZoneSettings& zone, std::uint64_t stamp) {
  return {"zone/" + origin, encode_zone(zone), stamp, std::string(32, 'a')};
}

StoredRegister set_register(const std::string& origin, const RecordSet& set, std::uint64_t stamp, char node = 'a') {
  return {"rrset/" + origin + "/" + set.owner + "/" + set.type, encode_record_set(set), stamp, std::string(32, node)};
}

Message ask(const Snapshot& snapshot, const std::string& name, std::uint16_t type) {
  manannan::dns::Writer writer;
  writer.header().id = 7;
  EXPECT_TRUE(writer.add_question({*manannan::dns::Name::from_text(name), type, manannan::dns::rr_class::in}));
  Message message;
  EXPECT_EQ(manannan::dns::parse_message(manannan::dns::respond(*snapshot.catalog, writer.finish(), manannan::dns::Transport::tcp), message),
            manannan::dns::ParseError::none);
  return message;
}

// The serial of the zone's SOA, as a query for it answers.
std::uint32_t serial_of(const Snapshot& snapshot, const std::string& origin) {
  const Message m = ask(snapshot, origin, rr_type::soa);
  EXPECT_EQ(m.answers.size(), 1u);
  if (m.answers.empty()) return 0;
  const auto& rdata = m.answers.front().rdata;
  const std::size_t at = rdata.size() - 20;
  return std::uint32_t{rdata[at]} << 24 | std::uint32_t{rdata[at + 1]} << 16 | std::uint32_t{rdata[at + 2]} << 8 | rdata[at + 3];
}

bool mentions(const std::vector<std::string>& lines, const std::string& part) {
  return std::any_of(lines.begin(), lines.end(), [&](const std::string& line) { return line.find(part) != std::string::npos; });
}

TEST(Zones, EncodesAZoneAndARecordSetAndBack) {
  EXPECT_EQ(decode_zone(encode_zone(example)), example);
  const RecordSet set{"www.example.com.", "A", 60, {"192.0.2.1", "192.0.2.2"}};
  EXPECT_EQ(decode_record_set(set.owner, set.type, encode_record_set(set)), set);
  EXPECT_THROW(decode_zone("primary: ns1.example.com.\n"), std::runtime_error);
  EXPECT_THROW(decode_zone("[not, a, map]"), std::runtime_error);
  EXPECT_THROW(decode_zone("{primary: a, contact: b, refresh: x, retry: 1, expire: 1, minimum: 1, ttl: 1, ns: []}"), std::runtime_error);
  EXPECT_THROW(decode_record_set("a.", "A", "{ttl: 60"), std::runtime_error);
}

// A zone's transfer rules and NOTIFY targets (Decision 108) are kept in
// order, each field left out at its default, as 0.5 reads the zone.
TEST(Zones, KeepsAZonesTransferRulesAndNotifyTargetsDecision108) {
  EXPECT_EQ(encode_zone(example).find("acl"), std::string::npos);
  EXPECT_EQ(encode_zone(example).find("notify"), std::string::npos);
  EXPECT_EQ(encode_zone(example).find("ixfr"), std::string::npos);
  EXPECT_TRUE(decode_zone(encode_zone(example)).provide_ixfr);
  ZoneSettings zone = example;
  zone.acl = {AclRule{"transfer", {"192.0.2.0/24", "2001:db8::/32"}, {"b.key."}, true}, AclRule{"transfer", {}, {"a.key.", "b.key."}, false},
              AclRule{"transfer", {"198.51.100.7/32"}, {}, false}};
  zone.transfer_from_notify = true;
  zone.notify = {NotifyTarget{"192.0.2.1:53", "a.key."}, NotifyTarget{"[2001:db8::1]:5353", ""}};
  zone.notify_ns = true;
  zone.provide_ixfr = false;
  EXPECT_EQ(decode_zone(encode_zone(zone)), zone);
  EXPECT_EQ(named_keys(zone), (std::vector<std::string>{"a.key.", "b.key."}));
  EXPECT_TRUE(named_keys(example).empty());
  const std::string base = "{primary: a., contact: b., refresh: 1, retry: 1, expire: 1, minimum: 1, ttl: 1, ns: [n.], ";
  EXPECT_THROW(decode_zone(base + "acl: transfer}"), std::runtime_error);
  EXPECT_THROW(decode_zone(base + "acl: [transfer]}"), std::runtime_error);
  EXPECT_THROW(decode_zone(base + "acl: [{networks: [192.0.2.0/24]}]}"), std::runtime_error);
  EXPECT_THROW(decode_zone(base + "notify: 192.0.2.1}"), std::runtime_error);
  EXPECT_THROW(decode_zone(base + "notify: [192.0.2.1]}"), std::runtime_error);
  EXPECT_THROW(decode_zone(base + "notify: [{key: a.key.}]}"), std::runtime_error);
}

// TXT RDATA as text: `strings` strings of 255 octets each, every octet
// escaped, so the text is four times the wire form.
std::string escaped_txt(std::size_t strings) {
  std::string text;
  for (std::size_t i = 0; i < strings; ++i) {
    text += i == 0 ? "\"" : " \"";
    for (int octet = 0; octet < 255; ++octet) text += "\\001";
    text += '"';
  }
  return text;
}

// A record set is stored as YAML, which 0.5 reads, whenever that fits the
// store's bound on a value; past it, in wire form, which holds any set a DNS
// message can carry, but only once every member reads it. Every field comes
// back from either.
TEST(Zones, StoresASetInWireFormOnlyWhenItsTextPassesTheStoresBound) {
  const std::size_t bound = dagda::heads::RegisterMap::value_max_bytes;
  const RecordSet small{"www.example.com.", "A", 60, {"192.0.2.1"}};
  EXPECT_EQ(stored_value("example.com.", small, true), encode_record_set(small));
  EXPECT_EQ(stored_value("example.com.", small, false), encode_record_set(small));

  const RecordSet large{"big.example.com.", "TXT", 60, {escaped_txt(250)}, {}, true, std::nullopt, "inside"};
  EXPECT_GT(encode_record_set(large).size(), bound);
  // Not while a member might not read it: refused, as before 0.6.
  EXPECT_THROW(stored_value("example.com.", large, false), RecordSetTooLarge);
  const std::string value = stored_value("example.com.", large, true);
  EXPECT_LE(value.size(), bound);
  ASSERT_FALSE(value.empty());
  EXPECT_EQ(value.front(), '\0');
  const RecordSet back = decode_record_set(large.owner, large.type, value);
  EXPECT_EQ(back, large);
  EXPECT_EQ(stored_value("example.com.", back, true), value);

  // A bound set and a service's, through the wire form and back.
  const RecordSet bound_set{"h.example.com.", "AAAA", 300, {}, {std::string(32, 'a'), std::string(32, 'b')}};
  EXPECT_EQ(decode_record_set(bound_set.owner, bound_set.type, encode_record_set_wire("example.com.", bound_set)), bound_set);
  const RecordSet service{"_web._tcp.example.com.", "SRV", 30, {}, {}, false, ServiceBinding{"web", true, 443, 10, 5}};
  EXPECT_EQ(decode_record_set(service.owner, service.type, encode_record_set_wire("example.com.", service)), service);

  // Past the bound even in wire form, two records each within DNS's own
  // 65535 octets of RDATA: refused.
  EXPECT_THROW(stored_value("example.com.", RecordSet{"big.example.com.", "TXT", 60, {escaped_txt(200), escaped_txt(201)}}, true), RecordSetTooLarge);

  // A wire value cut short, longer than it says, or of a later version is not read.
  for (const std::size_t length : {std::size_t{1}, std::size_t{2}, std::size_t{3}, std::size_t{8}, value.size() - 1})
    EXPECT_THROW(decode_record_set(large.owner, large.type, value.substr(0, length)), std::runtime_error) << length;
  EXPECT_THROW(decode_record_set(large.owner, large.type, value + "x"), std::runtime_error);
  std::string later = value;
  later[2] = '\x02';
  EXPECT_THROW(decode_record_set(large.owner, large.type, later), std::runtime_error);
}

TEST(Zones, KeysNamesLowercaseAndAbsolute) {
  EXPECT_EQ(key_name("WWW.Example.COM"), "www.example.com.");
  EXPECT_EQ(key_name("a\\/b.example.com."), "a\\047b.example.com.");
  EXPECT_THROW(key_name("a..b"), std::invalid_argument);
}

TEST(Zones, BuildsTheCatalogWithTheNewestStampAsItsSerial) {
  const Snapshot snapshot = build_snapshot({
      zone_register("example.com.", example, stamp_at(1700000000)),
      set_register("example.com.", {"www.example.com.", "A", 60, {"192.0.2.1", "192.0.2.2"}}, stamp_at(1700000100)),
      set_register("example.com.", {"example.com.", "MX", 3600, {"10 mail.example.com."}}, stamp_at(1700000050)),
      set_register("example.com.", {"ns1.example.com.", "A", 3600, {"192.0.2.53"}}, stamp_at(1700000010)),
  });
  EXPECT_TRUE(snapshot.repairs.empty());
  EXPECT_EQ(snapshot.origins, std::vector<std::string>{"example.com."});
  Message m = ask(snapshot, "www.example.com.", rr_type::a);
  EXPECT_TRUE(m.header.aa);
  EXPECT_EQ(m.answers.size(), 2u);
  m = ask(snapshot, "example.com.", rr_type::ns);
  EXPECT_EQ(m.answers.size(), 2u);
  EXPECT_EQ(serial_of(snapshot, "example.com."), 1700000100u);
  // A name in no zone served: REFUSED.
  EXPECT_EQ(ask(snapshot, "www.example.org.", rr_type::a).header.rcode, rcode::refused);
}

TEST(Zones, CountsItsSerialPastTheNewestStampAndAcrossTheWrapRfc1982Section3_2) {
  using manannan::daemon::zone_serial;
  // 0.5's zones have no count: the stamp's seconds, as they served.
  EXPECT_EQ(zone_serial(stamp_at(1700000100, 9), std::nullopt), 1700000100u);
  EXPECT_EQ(zone_serial(stamp_at(1700000100), "1700000105"), 1700000105u);
  EXPECT_EQ(zone_serial(stamp_at(1700000200), "1700000105"), 1700000200u);
  for (const char* text : {"", "x", "12x", "-1", "99999999999999999999"}) EXPECT_THROW(zone_serial(0, text), std::runtime_error) << text;

  const auto served = [](const std::string& count) {
    return build_snapshot({zone_register("example.com.", example, stamp_at(1700000000)), {"serial/example.com.", count, stamp_at(1700000000), ""}});
  };
  EXPECT_EQ(serial_of(served("1700000007"), "example.com."), 1700000007u);
  // Past 2^32 the low 32 bits are served: 0 follows 4294967295, and RFC 1982
  // counts it the greater, the difference modulo 2^32 being under 2^31.
  const std::uint32_t before = serial_of(served("4294967295"), "example.com.");
  const std::uint32_t after = serial_of(served("4294967296"), "example.com.");
  EXPECT_EQ(before, 4294967295u);
  EXPECT_EQ(after, 0u);
  EXPECT_LT(static_cast<std::uint32_t>(after - before), std::uint32_t{1} << 31);
  // A count that cannot be read is dropped, and said.
  const auto unread = served("soon");
  EXPECT_EQ(serial_of(unread, "example.com."), 1700000000u);
  EXPECT_TRUE(mentions(unread.repairs, "its serial register dropped: not a serial: soon"));
}

TEST(Zones, RaisesTheSerialAtEveryChangeAlikeOnEveryNode) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  auto& b = cluster.add("b");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore on_a_store(a.api());
  Zones on_a(on_a_store);
  manannan::daemon::DagdaStore on_b_store(b.api());
  Zones on_b(on_b_store);
  on_a.open();
  on_b.open();
  const auto serial = [](Zones& zones) { return serial_of(zones.load(), "example.com."); };

  // A zone as 0.5.x wrote it, with no count: served as 0.5.x served it, and the first change is past that.
  on_a.put_value("zone/example.com.", encode_zone(example));
  const std::uint32_t old = serial(on_a);
  EXPECT_EQ(old, static_cast<std::uint32_t>((on_a.zone("example.com")->stamp >> 16) / 1000));
  on_a.put_record_set("example.com", {"www.example.com", "A", 60, {"192.0.2.1"}});
  std::uint32_t last = serial(on_a);
  EXPECT_GT(last, old);

  // More changes than seconds, of every kind that writes the zone.
  const auto raises = [&](const std::function<void()>& change) {
    change();
    const auto now = serial(on_a);
    EXPECT_GT(now, last);
    last = now;
  };
  for (int i = 1; i <= 5; ++i) raises([&] { on_a.put_record_set("example.com", {"www.example.com", "A", 60, {"192.0.2." + std::to_string(i)}}); });
  raises([&] { on_a.remove_record_set("example.com", "www.example.com", "A"); });
  raises([&] { on_a.apply_batch("example.com", {{"www.example.com", "A", 60, {"192.0.2.9"}}}, {}, {}); });
  raises([&] { on_a.put_zone("example.com", example); });

  // The last serial far ahead of the clock: each change is still one past it.
  on_a.put_value("serial/example.com.", "4000000000");
  EXPECT_EQ(serial(on_a), 4000000000u);
  on_a.put_record_set("example.com", {"www.example.com", "A", 60, {"192.0.2.10"}});
  EXPECT_EQ(serial(on_a), 4000000001u);
  // Every node gives the same, and a change at another goes on from it.
  EXPECT_TRUE(dagda::test::wait_until([&] { return !on_b.load().origins.empty() && serial(on_b) == 4000000001u; }));
  on_b.put_record_set("example.com", {"www.example.com", "A", 60, {"192.0.2.11"}});
  EXPECT_TRUE(dagda::test::wait_until([&] { return serial(on_a) == 4000000002u && serial(on_b) == 4000000002u; }));
  // Removed and made again, it goes on from its last.
  on_a.remove_zone("example.com");
  on_a.put_zone("example.com", example);
  EXPECT_EQ(serial(on_a), 4000000003u);

  // Changes made at once through one node each have a serial of their own.
  std::vector<std::thread> writers;
  for (int i = 0; i < 4; ++i)
    writers.emplace_back([&, i] { on_a.put_record_set("example.com", {"w" + std::to_string(i) + ".example.com", "A", 60, {"192.0.2.1"}}); });
  for (auto& writer : writers) writer.join();
  EXPECT_EQ(serial(on_a), 4000000007u);
}

TEST(Zones, RepairsWhatAMergeLeftInvalidAlikeOnEveryNode) {
  std::vector<StoredRegister> registers{
      zone_register("example.com.", example, stamp_at(100)),
      // Unreadable, and one the zone could not hold.
      {"rrset/example.com./bad.example.com./A", "{ttl: 60", stamp_at(101), std::string(32, 'a')},
      set_register("example.com.", {"addr.example.com.", "A", 60, {"not-an-address"}}, stamp_at(102)),
      // The apex SOA and NS come only from the zone's settings.
      set_register("example.com.", {"example.com.", "NS", 60, {"ns9.example.org."}}, stamp_at(103)),
      // A CNAME, the later change, beside an A: the A goes.
      set_register("example.com.", {"later.example.com.", "A", 60, {"192.0.2.9"}}, stamp_at(110)),
      set_register("example.com.", {"later.example.com.", "CNAME", 60, {"www.example.com."}}, stamp_at(111)),
      // A CNAME, the earlier change, beside a TXT: the CNAME goes.
      set_register("example.com.", {"earlier.example.com.", "CNAME", 60, {"www.example.com."}}, stamp_at(120)),
      set_register("example.com.", {"earlier.example.com.", "TXT", 60, {"\"kept\""}}, stamp_at(121)),
      // Equal stamps: the writer's id decides.
      set_register("example.com.", {"tie.example.com.", "CNAME", 60, {"www.example.com."}}, stamp_at(130), 'b'),
      set_register("example.com.", {"tie.example.com.", "A", 60, {"192.0.2.7"}}, stamp_at(130), 'a'),
      // A CNAME later than one set beside it and earlier than another: it is not the later change, and both stay.
      set_register("example.com.", {"between.example.com.", "A", 60, {"192.0.2.8"}}, stamp_at(137)),
      set_register("example.com.", {"between.example.com.", "CNAME", 60, {"www.example.com."}}, stamp_at(136)),
      set_register("example.com.", {"between.example.com.", "TXT", 60, {"\"older\""}}, stamp_at(135)),
      // A record set left behind by a zone removed meanwhile.
      set_register("gone.example.", {"www.gone.example.", "A", 60, {"192.0.2.1"}}, stamp_at(140)),
      // A zone whose settings cannot be served.
      zone_register("broken.example.", ZoneSettings{"ns.broken.example.", "h.broken.example.", 1, 1, 1, 1, 1, {}}, stamp_at(150)),
  };
  const Snapshot snapshot = build_snapshot(registers);
  EXPECT_EQ(snapshot.origins, std::vector<std::string>{"example.com."});
  EXPECT_TRUE(mentions(snapshot.repairs, "bad.example.com./A dropped: the record set bad.example.com. A is not YAML")) << snapshot.repairs.size();
  EXPECT_TRUE(mentions(snapshot.repairs, "addr.example.com./A dropped"));
  EXPECT_TRUE(mentions(snapshot.repairs, "example.com./NS dropped: the apex SOA and NS come from the zone's settings"));
  EXPECT_TRUE(mentions(snapshot.repairs, "later.example.com. A dropped: a CNAME and other data at one name, and the CNAME is the later change"));
  EXPECT_TRUE(mentions(snapshot.repairs, "earlier.example.com. CNAME dropped: a CNAME and other data at one name, and the CNAME is not the later change"));
  EXPECT_TRUE(mentions(snapshot.repairs, "tie.example.com. A dropped"));
  EXPECT_TRUE(mentions(snapshot.repairs, "gone.example./www.gone.example./A dropped: no zone holds it"));
  EXPECT_TRUE(mentions(snapshot.repairs, "zone broken.example. not served"));
  EXPECT_EQ(ask(snapshot, "later.example.com.", rr_type::a).answers.front().type, rr_type::cname);
  EXPECT_EQ(ask(snapshot, "earlier.example.com.", rr_type::txt).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, "example.com.", rr_type::ns).answers.size(), 2u);

  const auto between_stands = [](const Snapshot& built) {
    EXPECT_TRUE(mentions(built.repairs, "between.example.com. CNAME dropped: a CNAME and other data at one name, and the CNAME is not the later change"));
    EXPECT_FALSE(mentions(built.repairs, "between.example.com. A dropped"));
    EXPECT_FALSE(mentions(built.repairs, "between.example.com. TXT dropped"));
    EXPECT_EQ(ask(built, "between.example.com.", rr_type::a).answers.front().type, rr_type::a);
    EXPECT_EQ(ask(built, "between.example.com.", rr_type::txt).answers.size(), 1u);
  };
  between_stands(snapshot);

  // The other order of everything above, the sets before their zone: the same catalog and the same repairs.
  // One other order is enough: the registers are sorted by key, each key once, before any is looked at, and
  // without that the repairs come out in the order given.
  std::reverse(registers.begin(), registers.end());
  const Snapshot reversed = build_snapshot(registers);
  EXPECT_EQ(reversed.repairs, snapshot.repairs);
  EXPECT_EQ(reversed.origins, snapshot.origins);
  EXPECT_EQ(ask(reversed, "later.example.com.", rr_type::a).answers.front().type, rr_type::cname);
  EXPECT_EQ(ask(reversed, "earlier.example.com.", rr_type::txt).answers.size(), 1u);
  EXPECT_EQ(ask(reversed, "tie.example.com.", rr_type::a).answers.front().type, rr_type::cname);
  between_stands(reversed);
}

TEST(Zones, ServesNestedZonesEachWithItsOwnSets) {
  ZoneSettings child = example;
  child.primary = "ns1.child.example.com.";
  child.ns = {"ns1.child.example.com."};
  const Snapshot snapshot = build_snapshot({
      zone_register("example.com.", example, stamp_at(1)),
      zone_register("child.example.com.", child, stamp_at(2)),
      set_register("child.example.com.", {"www.child.example.com.", "A", 60, {"192.0.2.3"}}, stamp_at(3)),
      set_register("example.com.", {"www.example.com.", "A", 60, {"192.0.2.4"}}, stamp_at(4)),
  });
  EXPECT_TRUE(snapshot.repairs.empty()) << snapshot.repairs.front();
  EXPECT_EQ(snapshot.origins.size(), 2u);
  EXPECT_EQ(ask(snapshot, "www.child.example.com.", rr_type::a).answers.size(), 1u);
  // Each zone's serial is its own newest stamp.
  EXPECT_EQ(serial_of(snapshot, "child.example.com."), 3u);
  EXPECT_EQ(serial_of(snapshot, "example.com."), 4u);
}

TEST(Zones, AnswersABoundSetWithItsLiveNodesAddresses) {
  const std::string one(32, '1');
  const std::string two(32, '2');
  const std::string natted(32, '3');
  const std::string unknown(32, '4');
  const std::int64_t now = 1700000000LL * 1000000000LL;
  const std::int64_t minute = 60LL * 1000000000LL;
  manannan::daemon::Bindings bindings;
  bindings.now_ns = now;
  bindings.nodes[one] = {"192.0.2.1", "2001:db8::1", now - minute, true, true};
  bindings.nodes[two] = {"192.0.2.2", "", now - minute, true, true};
  bindings.nodes[natted] = {"192.0.2.3", "", now - minute, true, false};
  const RecordSet ns{"ns.example.com.", "A", 60, {}, {one, two, natted, unknown}};
  const RecordSet ns6{"ns.example.com.", "AAAA", 60, {}, {one, two}};
  const std::vector<StoredRegister> registers{zone_register("example.com.", example, stamp_at(1)), set_register("example.com.", ns, stamp_at(2)),
                                              set_register("example.com.", ns6, stamp_at(3))};

  // The live, public, fresh nodes; never the one behind NAT; a binding with no address dropped.
  Snapshot snapshot = build_snapshot(registers, bindings);
  std::vector<std::vector<std::uint8_t>> answered;
  for (const auto& record : ask(snapshot, "ns.example.com.", rr_type::a).answers) answered.push_back(record.rdata);
  EXPECT_EQ(answered, (std::vector<std::vector<std::uint8_t>>{{192, 0, 2, 1}, {192, 0, 2, 2}}));
  EXPECT_EQ(ask(snapshot, "ns.example.com.", rr_type::aaaa).answers.size(), 1u);
  EXPECT_TRUE(mentions(snapshot.repairs, "its binding to node " + unknown + " dropped: no address of its family"));
  EXPECT_TRUE(mentions(snapshot.repairs, "its binding to node " + two + " dropped: no address of its family"));

  // A node that left, or whose address went stale, leaves the set.
  bindings.nodes[two].active = false;
  bindings.nodes[one].observed_ns = now - 31 * minute;
  bindings.nodes[natted].public_path = true;
  snapshot = build_snapshot(registers, bindings);
  ASSERT_EQ(ask(snapshot, "ns.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, "ns.example.com.", rr_type::a).answers.front().rdata, (std::vector<std::uint8_t>{192, 0, 2, 3}));

  // When every node has left, the last known values rather than an empty answer.
  bindings.nodes[natted].active = false;
  snapshot = build_snapshot(registers, bindings);
  EXPECT_EQ(ask(snapshot, "ns.example.com.", rr_type::a).answers.size(), 3u);

  // With no node that has an address, the set is dropped.
  snapshot = build_snapshot(registers, {});
  EXPECT_TRUE(mentions(snapshot.repairs, "ns.example.com./A dropped: no node it is bound to has an address"));
  EXPECT_EQ(ask(snapshot, "ns.example.com.", rr_type::a).header.rcode, rcode::nxdomain);

  // A binding of the wrong shape is dropped too.
  const RecordSet mx{"example.com.", "MX", 60, {}, {one}};
  const RecordSet both{"both.example.com.", "A", 60, {"192.0.2.9"}, {one}};
  const RecordSet bad_id{"bad.example.com.", "A", 60, {}, {"not-a-node"}};
  snapshot = build_snapshot({zone_register("example.com.", example, stamp_at(1)), set_register("example.com.", mx, stamp_at(2)),
                             set_register("example.com.", both, stamp_at(3)), set_register("example.com.", bad_id, stamp_at(4))},
                            bindings);
  EXPECT_TRUE(mentions(snapshot.repairs, "only an A or AAAA record set can be bound to nodes"));
  EXPECT_TRUE(mentions(snapshot.repairs, "a record set bound to nodes holds no records of its own"));
  EXPECT_TRUE(mentions(snapshot.repairs, "not a node id: not-a-node"));
}

Message ask_signed(const Snapshot& snapshot, const std::string& name, std::uint16_t type) {
  manannan::dns::Writer writer;
  writer.header().id = 8;
  EXPECT_TRUE(writer.add_question({*manannan::dns::Name::from_text(name), type, manannan::dns::rr_class::in}));
  EXPECT_TRUE(writer.add_edns(manannan::dns::Edns{.udp_payload_size = 4096, .dnssec_ok = true}));
  Message message;
  EXPECT_EQ(manannan::dns::parse_message(manannan::dns::respond(*snapshot.catalog, writer.finish(), manannan::dns::Transport::tcp), message),
            manannan::dns::ParseError::none);
  return message;
}

std::string hex_of(const std::vector<std::uint8_t>& octets) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string text;
  for (const auto octet : octets) text += std::string{digits[octet >> 4], digits[octet & 0x0f]};
  return text;
}

// The RRset of `type` in `section`, and whether one of the RRSIGs there over it verifies with `dnskey`.
bool signed_by(const std::vector<manannan::dns::Record>& section, std::uint16_t type, const std::vector<std::uint8_t>& dnskey,
               const dannan::crypto::Verifier& ed25519) {
  manannan::dns::RRset rrset;
  for (const auto& r : section)
    if (r.type == type) {
      rrset = {r.name, r.type, r.klass, r.ttl, rrset.rdatas};
      rrset.rdatas.push_back(r.rdata);
    }
  for (const auto& r : section)
    if (r.type == rr_type::rrsig && manannan::dns::parse_rrsig(r.rdata)->type_covered == type && manannan::dns::verify_rrsig(rrset, r.rdata, dnskey, ed25519))
      return true;
  return false;
}

// The key-set signature's times (Decision 118): now, on the hour, as the
// build's bindings give it, and the window the coordinator would ask a DNSKEY
// set to be signed for now, from an hour before the hour to thirty days after
// (node.cpp's window_of(30)). It asks again once a signature does not last
// half that window: expiring before now + 1294200.
constexpr std::uint32_t key_set_now = 1800000000;  // 2027-01-15T08:00:00Z
constexpr std::uint32_t key_set_refresh = key_set_now - 3600 + (30 * 86400 + 3600) / 2;
const manannan::dns::SignatureWindow key_set_window{key_set_now - 3600, key_set_now + 30 * 86400};

manannan::daemon::Bindings at_key_set_now() {
  manannan::daemon::Bindings bindings;
  bindings.now_ns = std::int64_t{key_set_now} * 1000000000;
  return bindings;
}

// Each RDATA in hex, in no order (hex, as g++ 14 warns falsely on ordering
// byte vectors).
std::multiset<std::string> hex_set(const std::vector<std::vector<std::uint8_t>>& rdatas) {
  std::multiset<std::string> out;
  for (const auto& rdata : rdatas) out.insert(hex_of(rdata));
  return out;
}

// The RDATA of each record of `type` in `section`, in hex, in no order.
std::multiset<std::string> rdatas_of(const std::vector<manannan::dns::Record>& section, std::uint16_t type) {
  std::multiset<std::string> out;
  for (const auto& r : section)
    if (r.type == type) out.insert(hex_of(r.rdata));
  return out;
}

// What a node serving example.com. signs with, and the key state the zone
// holds (Decision 127), when the threshold key (`group` stands in for it) has
// signed the zone's key records at `ttl` until `expiration`: the DNSKEY set
// and, unless `dnskey_only` (a set signed before the CDS and CDNSKEY were),
// the CDS and CDNSKEY sets derived from it (RFC 7344 4.1). `rrsig` is the
// RRSIG RDATA over the DNSKEY set.
struct ThresholdSigned {
  manannan::daemon::SigningKeys keys;
  std::vector<std::uint8_t> ksk;
  std::vector<std::uint8_t> rrsig;
  manannan::daemon::SignedKeySet state;
  // The key state as the zone's keystate/ register holds it.
  StoredRegister keystate() const { return {"keystate/example.com.", manannan::daemon::encode_key_set(state), stamp_at(9), std::string(32, 'a')}; }
};
ThresholdSigned threshold_signed(const manannan::test::DnssecAdapters& dnssec, const std::shared_ptr<const manannan::dns::Ed25519Key>& zone_signing,
                                 const manannan::dns::Ed25519Key& group, std::uint32_t expiration, std::uint32_t ttl = 3600, bool dnskey_only = false,
                                 const std::vector<std::vector<std::uint8_t>>& also = {}) {
  ThresholdSigned out{{zone_signing, &dnssec.sha256, &dnssec.sha1, {1, 0xffffffffu}}, manannan::daemon::key_signing_dnskey(group), {}, {}};
  const auto origin = *manannan::dns::Name::from_text("example.com.");
  std::vector<std::vector<std::uint8_t>> dnskeys{manannan::daemon::zone_signing_dnskey(*zone_signing)};
  dnskeys.insert(dnskeys.end(), also.begin(), also.end());
  dnskeys.push_back(out.ksk);
  const std::uint32_t inception = expiration - 30 * 86400;
  const auto sign = [&](std::uint16_t type, const std::vector<std::vector<std::uint8_t>>& rdatas) {
    const manannan::dns::RRset set{origin, type, manannan::dns::rr_class::in, ttl, rdatas};
    return manannan::dns::sign_rrset(set, group, manannan::dns::key_tag(out.ksk), origin, {inception, expiration});
  };
  out.rrsig = sign(rr_type::dnskey, dnskeys);
  out.state = {dnskeys, out.rrsig, expiration, inception, ttl};
  if (!dnskey_only) {
    const auto records = manannan::daemon::key_set_records(origin, dnskeys, dnssec.sha256);
    out.state.cds_rrsig = sign(rr_type::cds, records.cds);
    out.state.cdnskey_rrsig = sign(rr_type::cdnskey, records.cdnskey);
  }
  out.keys.key_set_window = key_set_window;
  return out;
}

// `registers` with the zone's key state as `signed_set` holds it.
std::vector<StoredRegister> with_key_state(std::vector<StoredRegister> registers, const ThresholdSigned& signed_set) {
  registers.push_back(signed_set.keystate());
  return registers;
}

TEST(Zones, SignsAZoneThatAsksWithThisNodesKeys) {
  using manannan::dns::Ed25519Key;
  const manannan::test::DnssecAdapters dnssec;
  const auto zone_signing = std::make_shared<const Ed25519Key>(Ed25519Key::generate(dnssec.ed25519_signer));
  const Ed25519Key group = Ed25519Key::generate(dnssec.ed25519_signer);  // stands in for the threshold key, at t=1 here
  const Ed25519Key other = Ed25519Key::generate(dnssec.ed25519_signer);
  ZoneSettings settings = example;
  settings.dnssec = true;
  EXPECT_EQ(decode_zone(encode_zone(settings)), settings);
  std::vector<StoredRegister> registers{
      zone_register("example.com.", settings, stamp_at(1)),
      set_register("example.com.", {"www.example.com.", "A", 60, {"192.0.2.1"}}, stamp_at(2)),
      {"dnskey/" + std::string(32, 'b'), hex_of(manannan::daemon::zone_signing_dnskey(other)), stamp_at(3), std::string(32, 'b')},
  };
  const auto signed_set = threshold_signed(dnssec, zone_signing, group, 0xffffffffu);
  const manannan::daemon::SigningKeys& keys = signed_set.keys;
  const std::vector<StoredRegister> unsigned_registers = registers;
  registers.push_back(signed_set.keystate());
  Snapshot snapshot = build_snapshot(registers, {}, keys);
  EXPECT_TRUE(snapshot.repairs.empty()) << snapshot.repairs.front();

  // The DNSKEY set as the threshold key signed it, this node's key and the key-signing key's, signed by the latter.
  Message m = ask_signed(snapshot, "example.com.", rr_type::dnskey);
  EXPECT_EQ(std::count_if(m.answers.begin(), m.answers.end(), [](const auto& r) { return r.type == rr_type::dnskey; }), 2);
  EXPECT_TRUE(signed_by(m.answers, rr_type::dnskey, signed_set.ksk, dnssec.ed25519));
  m = ask_signed(snapshot, "example.com.", manannan::dns::rr_type::cdnskey);
  EXPECT_EQ(m.answers.front().rdata, signed_set.ksk);
  // The rest by this node's zone-signing key, with NSEC3 denial.
  m = ask_signed(snapshot, "www.example.com.", rr_type::a);
  EXPECT_TRUE(signed_by(m.answers, rr_type::a, manannan::daemon::zone_signing_dnskey(*zone_signing), dnssec.ed25519));
  m = ask_signed(snapshot, "nothing.example.com.", rr_type::a);
  EXPECT_TRUE(std::any_of(m.authorities.begin(), m.authorities.end(), [](const auto& r) { return r.type == rr_type::nsec3; }));
  EXPECT_EQ(snapshot.nsec3_zones, std::vector<std::string>{"example.com."});   // for the root's WARN (Decision 40)
  EXPECT_EQ(snapshot.signed_zones, std::vector<std::string>{"example.com."});  // and "dnssec.sign"'s (Decision 39)

  // NSEC3 refused, its SHA-1 not given: NSEC, whatever the settings ask.
  manannan::daemon::SigningKeys refusing = keys;
  refusing.nsec3_sha1 = nullptr;
  const Snapshot nsec_only = build_snapshot(registers, {}, refusing);
  EXPECT_TRUE(nsec_only.repairs.empty()) << nsec_only.repairs.front();
  EXPECT_TRUE(nsec_only.nsec3_zones.empty());
  m = ask_signed(nsec_only, "nothing.example.com.", rr_type::a);
  EXPECT_TRUE(std::any_of(m.authorities.begin(), m.authorities.end(), [](const auto& r) { return r.type == rr_type::nsec; }));
  EXPECT_FALSE(std::any_of(m.authorities.begin(), m.authorities.end(), [](const auto& r) { return r.type == rr_type::nsec3; }));

  // NSEC by choice.
  settings.nsec = true;
  registers[0] = zone_register("example.com.", settings, stamp_at(1));
  snapshot = build_snapshot(registers, {}, keys);
  EXPECT_TRUE(snapshot.nsec3_zones.empty());
  m = ask_signed(snapshot, "nothing.example.com.", rr_type::a);
  EXPECT_TRUE(std::any_of(m.authorities.begin(), m.authorities.end(), [](const auto& r) { return r.type == rr_type::nsec; }));

  // Before the threshold key has signed the DNSKEY set, the zone holding no key state: served unsigned, and said.
  snapshot = build_snapshot(unsigned_registers, {}, keys);
  EXPECT_TRUE(mentions(snapshot.repairs, "zone example.com. served unsigned: the key-signing key has not signed its DNSKEY set yet"));
  EXPECT_TRUE(ask_signed(snapshot, "example.com.", rr_type::dnskey).answers.empty());
  EXPECT_TRUE(snapshot.signed_zones.empty());
  snapshot = build_snapshot(registers, {}, {});
  EXPECT_TRUE(mentions(snapshot.repairs, "served unsigned: no zone-signing key on this node"));
  EXPECT_TRUE(snapshot.signed_zones.empty());

  // A published key that is not an Ed25519 DNSKEY is dropped.
  registers.push_back({"dnskey/" + std::string(32, 'c'), "zz", stamp_at(4), std::string(32, 'c')});
  EXPECT_TRUE(mentions(build_snapshot(registers, {}, keys).repairs, "the key dnskey/" + std::string(32, 'c') + " dropped: not an Ed25519 DNSKEY"));
}

TEST(Zones, ServesTheDnskeySetTheThresholdKeySigned) {
  using manannan::dns::Ed25519Key;
  const manannan::test::DnssecAdapters dnssec;
  const auto zone_signing = std::make_shared<const Ed25519Key>(Ed25519Key::generate(dnssec.ed25519_signer));
  const Ed25519Key group = Ed25519Key::generate(dnssec.ed25519_signer);  // stands in for the threshold key here
  ZoneSettings settings = example;
  settings.dnssec = true;
  const std::vector<StoredRegister> unsigned_registers{zone_register("example.com.", settings, stamp_at(1)),
                                                       set_register("example.com.", {"www.example.com.", "A", 60, {"192.0.2.1"}}, stamp_at(2))};
  const auto signed_set = threshold_signed(dnssec, zone_signing, group, 0xffffffffu);
  const auto registers = with_key_state(unsigned_registers, signed_set);
  const auto& ksk = signed_set.ksk;
  manannan::daemon::SigningKeys keys = signed_set.keys;

  Snapshot snapshot = build_snapshot(registers, {}, keys);
  EXPECT_TRUE(snapshot.repairs.empty()) << snapshot.repairs.front();
  EXPECT_EQ(snapshot.key_sets.at("example.com.").size(), 0u);  // no key published in the store here
  EXPECT_EQ(snapshot.signed_zones, std::vector<std::string>{"example.com."});
  Message m = ask_signed(snapshot, "example.com.", rr_type::dnskey);
  EXPECT_TRUE(signed_by(m.answers, rr_type::dnskey, ksk, dnssec.ed25519));
  m = ask_signed(snapshot, "www.example.com.", rr_type::a);
  EXPECT_TRUE(signed_by(m.answers, rr_type::a, manannan::daemon::zone_signing_dnskey(*zone_signing), dnssec.ed25519));
  // CDS and CDNSKEY name the key-signing key, for the parent (RFC 7344 3, RFC
  // 8078), each signed by it as the key state holds them (RFC 7344 4.1): a
  // parent validates them with the key its DS names.
  const auto ds = manannan::dns::ds_rdata(*manannan::dns::Name::from_text("example.com."), ksk, dnssec.sha256);
  m = ask_signed(snapshot, "example.com.", manannan::dns::rr_type::cdnskey);
  ASSERT_EQ(std::count_if(m.answers.begin(), m.answers.end(), [](const auto& r) { return r.type == manannan::dns::rr_type::cdnskey; }), 1);
  EXPECT_EQ(m.answers.front().rdata, ksk);
  EXPECT_EQ(manannan::dns::ds_rdata(*manannan::dns::Name::from_text("example.com."), m.answers.front().rdata, dnssec.sha256), ds);
  EXPECT_TRUE(signed_by(m.answers, manannan::dns::rr_type::cdnskey, ksk, dnssec.ed25519));
  EXPECT_FALSE(signed_by(m.answers, manannan::dns::rr_type::cdnskey, manannan::daemon::zone_signing_dnskey(*zone_signing), dnssec.ed25519));
  EXPECT_EQ(rdatas_of(m.answers, rr_type::rrsig), hex_set({signed_set.state.cdnskey_rrsig}));
  m = ask_signed(snapshot, "example.com.", manannan::dns::rr_type::cds);
  EXPECT_EQ(m.answers.front().rdata, ds);
  EXPECT_TRUE(signed_by(m.answers, manannan::dns::rr_type::cds, ksk, dnssec.ed25519));
  EXPECT_EQ(rdatas_of(m.answers, rr_type::rrsig), hex_set({signed_set.state.cds_rrsig}));

  // A key state signed before the CDS and CDNSKEY were: those two signed by this node's key until it is signed again.
  snapshot = build_snapshot(with_key_state(unsigned_registers, threshold_signed(dnssec, zone_signing, group, 0xffffffffu, 3600, true)), {}, keys);
  EXPECT_TRUE(snapshot.repairs.empty()) << snapshot.repairs.front();
  m = ask_signed(snapshot, "example.com.", manannan::dns::rr_type::cds);
  EXPECT_TRUE(signed_by(m.answers, manannan::dns::rr_type::cds, manannan::daemon::zone_signing_dnskey(*zone_signing), dnssec.ed25519));
  m = ask_signed(snapshot, "example.com.", manannan::dns::rr_type::cdnskey);
  EXPECT_TRUE(signed_by(m.answers, manannan::dns::rr_type::cdnskey, manannan::daemon::zone_signing_dnskey(*zone_signing), dnssec.ed25519));
  EXPECT_TRUE(signed_by(ask_signed(snapshot, "example.com.", rr_type::dnskey).answers, rr_type::dnskey, ksk, dnssec.ed25519));

  // A key state that cannot be read: dropped, said, and the zone served unsigned.
  auto unreadable = registers;
  unreadable.back().value = "zz";
  snapshot = build_snapshot(unreadable, {}, keys);
  EXPECT_TRUE(mentions(snapshot.repairs, "the key state of example.com. dropped: it cannot be read"));
  EXPECT_TRUE(mentions(snapshot.repairs, "zone example.com. served unsigned: the key-signing key has not signed its DNSKEY set yet"));
  EXPECT_TRUE(snapshot.key_states.empty());
  EXPECT_TRUE(snapshot.signed_zones.empty());

  // The key state read is the snapshot's, for the roll (next_in_sets).
  EXPECT_EQ(build_snapshot(registers, {}, keys).key_states.at("example.com."), signed_set.state);

  // A zone without dnssec serves no key state it holds.
  ZoneSettings off = example;
  auto off_registers = registers;
  off_registers.front() = zone_register("example.com.", off, stamp_at(1));
  snapshot = build_snapshot(off_registers, {}, keys);
  EXPECT_TRUE(snapshot.repairs.empty()) << snapshot.repairs.front();
  EXPECT_TRUE(snapshot.key_states.empty());
  EXPECT_TRUE(ask_signed(snapshot, "example.com.", rr_type::dnskey).answers.empty());

  // A node whose key the signed set lacks does not serve the zone.
  keys.zone_signing = std::make_shared<const Ed25519Key>(Ed25519Key::generate(dnssec.ed25519_signer));
  snapshot = build_snapshot(registers, {}, keys);
  EXPECT_TRUE(mentions(snapshot.repairs, "zone example.com. not served here: this node's key is not yet in its signed DNSKEY set"));
  EXPECT_TRUE(snapshot.origins.empty());
}

// RDATA in the generic form (RFC 3597 5), as a record set stores a type read no other way.
std::string generic_rdata(const std::vector<std::uint8_t>& rdata) { return "\\# " + std::to_string(rdata.size()) + " " + hex_of(rdata); }

// What a zone signed elsewhere holds: a DNSKEY at the apex and an RRSIG over
// www's A set, both made with `elsewhere`, stored as record sets beside
// www's A set.
std::vector<StoredRegister> presigned_registers(const ZoneSettings& settings, const manannan::dns::Ed25519Key& elsewhere) {
  const auto origin = *manannan::dns::Name::from_text("example.com.");
  const auto dnskey = manannan::daemon::key_signing_dnskey(elsewhere);
  const manannan::dns::RRset a_set{*manannan::dns::Name::from_text("www.example.com."), rr_type::a, manannan::dns::rr_class::in, 60,
                                   std::vector<std::vector<std::uint8_t>>{{192, 0, 2, 1}}};
  const auto rrsig = manannan::dns::sign_rrset(a_set, elsewhere, manannan::dns::key_tag(dnskey), origin, {1, 0xffffffffu});
  return {zone_register("example.com.", settings, stamp_at(1)), set_register("example.com.", {"www.example.com.", "A", 60, {"192.0.2.1"}}, stamp_at(2)),
          set_register("example.com.", {"example.com.", "TYPE48", 3600, {generic_rdata(dnskey)}}, stamp_at(3)),
          set_register("example.com.", {"www.example.com.", "TYPE46", 60, {generic_rdata(rrsig)}}, stamp_at(4))};
}

// In a zone with dnssec on, the server makes the DNSSEC types itself: a
// DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, CDS or CDNSKEY set the store holds
// is left out of what is served and signed, with one repair line for the zone
// naming the types. The DNSKEY set is the threshold key's alone, and www's A
// set carries only the server's own signature.
TEST(Zones, ASignedZoneServesOnlyTheDnssecRecordsTheServerMakes) {
  using manannan::dns::Ed25519Key;
  const manannan::test::DnssecAdapters dnssec;
  const auto zone_signing = std::make_shared<const Ed25519Key>(Ed25519Key::generate(dnssec.ed25519_signer));
  const Ed25519Key group = Ed25519Key::generate(dnssec.ed25519_signer);      // stands in for the threshold key here
  const Ed25519Key elsewhere = Ed25519Key::generate(dnssec.ed25519_signer);  // a key the zone was signed with before
  ZoneSettings settings = example;
  settings.dnssec = true;
  const auto signed_set = threshold_signed(dnssec, zone_signing, group, 0xffffffffu);
  const auto registers = with_key_state(presigned_registers(settings, elsewhere), signed_set);
  const auto& ksk = signed_set.ksk;
  const auto& dnskeys = signed_set.state.dnskeys;
  const manannan::daemon::SigningKeys& keys = signed_set.keys;

  const Snapshot snapshot = build_snapshot(registers, {}, keys);
  EXPECT_EQ(snapshot.repairs,
            std::vector<std::string>{"example.com.: record sets of DNSKEY, RRSIG dropped: in a zone with dnssec on the server makes those types itself"});
  Message m = ask_signed(snapshot, "example.com.", rr_type::dnskey);
  EXPECT_EQ(rdatas_of(m.answers, rr_type::dnskey), hex_set(dnskeys));
  EXPECT_TRUE(signed_by(m.answers, rr_type::dnskey, ksk, dnssec.ed25519));
  m = ask_signed(snapshot, "www.example.com.", rr_type::a);
  EXPECT_EQ(rdatas_of(m.answers, rr_type::rrsig).size(), 1u);
  EXPECT_TRUE(signed_by(m.answers, rr_type::a, manannan::daemon::zone_signing_dnskey(*zone_signing), dnssec.ed25519));
  EXPECT_FALSE(signed_by(m.answers, rr_type::a, manannan::daemon::key_signing_dnskey(elsewhere), dnssec.ed25519));
}

// RFC 4034 3.1.4, RFC 4035 2.2: in every RRset an AXFR of a signed zone
// carries (Zone::rrsets, RFC 5936 2.2), each RRSIG's original TTL is the TTL
// of the RRset it covers: the DNSKEY set's, at the zone's TTL, as the
// threshold key signs it, and every set the zone-signing key signs (www's A
// at 60, the SOA, NS, NSEC3PARAM, CDS, CDNSKEY and the denial chain), at a
// zone TTL below 3600 and one above.
TEST(Zones, EveryRrsigInATransferCarriesTheTtlOfTheSetItCovers) {
  using manannan::dns::Ed25519Key;
  const manannan::test::DnssecAdapters dnssec;
  const auto zone_signing = std::make_shared<const Ed25519Key>(Ed25519Key::generate(dnssec.ed25519_signer));
  const Ed25519Key group = Ed25519Key::generate(dnssec.ed25519_signer);  // stands in for the threshold key here
  const auto origin = *manannan::dns::Name::from_text("example.com.");
  for (const std::uint32_t ttl : {300u, 86400u}) {
    ZoneSettings settings = example;
    settings.dnssec = true;
    settings.ttl = ttl;
    const auto threshold = threshold_signed(dnssec, zone_signing, group, 0xffffffffu, ttl);
    const std::vector<StoredRegister> registers{zone_register("example.com.", settings, stamp_at(1)),
                                                set_register("example.com.", {"www.example.com.", "A", 60, {"192.0.2.1"}}, stamp_at(2)), threshold.keystate()};
    const Snapshot snapshot = build_snapshot(registers, {}, threshold.keys);
    ASSERT_TRUE(snapshot.repairs.empty()) << snapshot.repairs.front();
    const auto* zone = snapshot.catalog->find(origin);
    ASSERT_NE(zone, nullptr);
    std::set<std::uint16_t> covered;
    for (const auto* rrsigs : zone->rrsets()) {
      if (rrsigs->type != rr_type::rrsig) continue;
      for (const auto& rdata : rrsigs->rdatas) {
        const auto rrsig = manannan::dns::parse_rrsig(rdata);
        ASSERT_TRUE(rrsig);
        const auto* node = zone->find(rrsigs->owner);
        ASSERT_NE(node, nullptr);
        const auto* signed_set = node->get(rrsig->type_covered);
        ASSERT_NE(signed_set, nullptr) << rrsigs->owner.to_text() << " " << rrsig->type_covered;
        EXPECT_EQ(rrsig->original_ttl, signed_set->ttl) << "zone TTL " << ttl << ": " << rrsigs->owner.to_text() << " type " << rrsig->type_covered;
        covered.insert(rrsig->type_covered);
      }
    }
    // Every kind of signed set was looked at.
    for (const auto type : {rr_type::soa, rr_type::ns, rr_type::a, rr_type::dnskey, rr_type::cds, rr_type::cdnskey, rr_type::nsec3})
      EXPECT_TRUE(covered.count(type)) << "zone TTL " << ttl << ": no RRSIG over type " << type;
  }
}

std::vector<StoredRegister> signed_zone_registers() {
  ZoneSettings settings = example;
  settings.dnssec = true;
  return {zone_register("example.com.", settings, stamp_at(1)), set_register("example.com.", {"www.example.com.", "A", 60, {"192.0.2.1"}}, stamp_at(2))};
}

// From the moment the coordinator would sign a zone's DNSKEY set again (the
// rule it goes by, half its thirty days left) until the signature runs out,
// each load says so once at WARN, naming the zone and the expiration, and
// marks it due. Before that moment nothing is said.
TEST(Zones, AKeySetSignatureTheCoordinatorWouldRenewIsWarnedOfDecision118) {
  using manannan::dns::Ed25519Key;
  const manannan::test::DnssecAdapters dnssec;
  const auto zone_signing = std::make_shared<const Ed25519Key>(Ed25519Key::generate(dnssec.ed25519_signer));
  const Ed25519Key group = Ed25519Key::generate(dnssec.ed25519_signer);
  const auto registers = signed_zone_registers();
  using KeySetSignature = Snapshot::KeySetSignature;

  // Twenty days left, and at the refresh point exactly: it lasts, nothing said.
  for (const std::uint32_t expiration : {key_set_now + 20 * 86400, key_set_refresh}) {
    const auto signed_set = threshold_signed(dnssec, zone_signing, group, expiration);
    const Snapshot snapshot = build_snapshot(with_key_state(registers, signed_set), at_key_set_now(), signed_set.keys);
    EXPECT_TRUE(snapshot.key_set_warnings.empty()) << snapshot.key_set_warnings.front();
    EXPECT_TRUE(snapshot.key_set_errors.empty()) << snapshot.key_set_errors.front();
    EXPECT_TRUE(snapshot.repairs.empty()) << snapshot.repairs.front();
  }

  // A second short of it: due, until it is signed again.
  auto signed_set = threshold_signed(dnssec, zone_signing, group, key_set_refresh - 1);
  Snapshot snapshot = build_snapshot(with_key_state(registers, signed_set), at_key_set_now(), signed_set.keys);
  ASSERT_EQ(snapshot.key_set_warnings.size(), 1u);
  EXPECT_TRUE(mentions(snapshot.key_set_warnings, "example.com."));
  EXPECT_TRUE(mentions(snapshot.key_set_warnings, "2027-01-30T07:29:59Z"));
  EXPECT_TRUE(snapshot.key_set_errors.empty());
  EXPECT_EQ(snapshot.key_set_signatures.at("example.com."), (KeySetSignature{key_set_refresh - 1, true, false}));

  // Ten days left, and the very second it runs out: due still, not expired; served with it.
  for (const std::uint32_t expiration : {key_set_now + 10 * 86400, key_set_now}) {
    signed_set = threshold_signed(dnssec, zone_signing, group, expiration);
    snapshot = build_snapshot(with_key_state(registers, signed_set), at_key_set_now(), signed_set.keys);
    ASSERT_EQ(snapshot.key_set_warnings.size(), 1u);
    EXPECT_TRUE(snapshot.key_set_errors.empty()) << snapshot.key_set_errors.front();
    EXPECT_EQ(snapshot.key_set_signatures.at("example.com."), (KeySetSignature{expiration, true, false}));
    const Message m = ask_signed(snapshot, "example.com.", rr_type::dnskey);
    EXPECT_EQ(rdatas_of(m.answers, rr_type::rrsig).count(hex_of(signed_set.rrsig)), 1u);
  }
  EXPECT_TRUE(mentions(snapshot.key_set_warnings, "2027-01-15T08:00:00Z"));
}

// Past expiry the zone is still served with the signature it has, as Knot
// does; each load says so once at ERROR, naming the zone and how long ago it
// ran out, and marks it expired.
TEST(Zones, AKeySetSignaturePastExpiryIsAnErrorAndStillServedDecision118) {
  using manannan::dns::Ed25519Key;
  const manannan::test::DnssecAdapters dnssec;
  const auto zone_signing = std::make_shared<const Ed25519Key>(Ed25519Key::generate(dnssec.ed25519_signer));
  const Ed25519Key group = Ed25519Key::generate(dnssec.ed25519_signer);
  const auto registers = signed_zone_registers();
  const std::uint32_t expiration = key_set_now - 7200;  // 2027-01-15T06:00:00Z
  const auto signed_set = threshold_signed(dnssec, zone_signing, group, expiration);

  const Snapshot snapshot = build_snapshot(with_key_state(registers, signed_set), at_key_set_now(), signed_set.keys);
  ASSERT_EQ(snapshot.key_set_errors.size(), 1u);
  EXPECT_TRUE(mentions(snapshot.key_set_errors, "example.com."));
  EXPECT_TRUE(mentions(snapshot.key_set_errors, "7200 seconds"));
  EXPECT_TRUE(mentions(snapshot.key_set_errors, "2027-01-15T06:00:00Z"));
  EXPECT_TRUE(snapshot.key_set_warnings.empty()) << snapshot.key_set_warnings.front();
  EXPECT_EQ(snapshot.key_set_signatures.at("example.com."), (Snapshot::KeySetSignature{expiration, false, true}));

  // Served, signed, with that signature: nothing dropped.
  EXPECT_TRUE(snapshot.repairs.empty()) << snapshot.repairs.front();
  EXPECT_EQ(snapshot.origins, std::vector<std::string>{"example.com."});
  EXPECT_EQ(snapshot.signed_zones, std::vector<std::string>{"example.com."});
  const Message m = ask_signed(snapshot, "example.com.", rr_type::dnskey);
  EXPECT_EQ(rdatas_of(m.answers, rr_type::rrsig).count(hex_of(signed_set.rrsig)), 1u);
  EXPECT_TRUE(signed_by(m.answers, rr_type::dnskey, signed_set.ksk, dnssec.ed25519));
}

// Each load served counts each zone whose key-set signature is due, and each
// whose signature has run out, for the admin status.
TEST(Zones, LoadsCountTheKeySetSignaturesDueAndExpiredDecision118) {
  using manannan::dns::Ed25519Key;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  ZoneSettings settings = example;
  settings.dnssec = true;
  zones.create_zone("example.com", settings);

  const manannan::test::DnssecAdapters dnssec;
  const auto zone_signing = std::make_shared<const Ed25519Key>(Ed25519Key::generate(dnssec.ed25519_signer));
  const Ed25519Key group = Ed25519Key::generate(dnssec.ed25519_signer);
  // Each set the zone holds as its key state, signed in the next round.
  std::uint64_t round = 0;
  const auto held = [&](std::uint32_t expiration) {
    auto signed_set = threshold_signed(dnssec, zone_signing, group, expiration);
    signed_set.state.epoch = 1;
    signed_set.state.round = ++round;
    EXPECT_EQ(zones.put_key_state("example.com.", signed_set.state), manannan::daemon::Made::yes);
    return signed_set.keys;
  };

  // Twenty days left: nothing counted.
  auto snapshot = zones.load(at_key_set_now(), held(key_set_now + 20 * 86400));
  zones.count_key_set_signatures(snapshot);
  EXPECT_EQ(snapshot.origins, std::vector<std::string>{"example.com."});
  EXPECT_EQ(zones.key_set_signatures_due(), 0u);
  EXPECT_EQ(zones.key_set_signatures_expired(), 0u);

  // Ten days left, two loads: two counted due.
  const auto due = held(key_set_now + 10 * 86400);
  zones.count_key_set_signatures(zones.load(at_key_set_now(), due));
  snapshot = zones.load(at_key_set_now(), due);
  zones.count_key_set_signatures(snapshot);
  EXPECT_EQ(snapshot.key_set_warnings.size(), 1u);  // one line a load, not more
  EXPECT_EQ(zones.key_set_signatures_due(), 2u);
  EXPECT_EQ(zones.key_set_signatures_expired(), 0u);

  // Run out: one counted expired, the due count where it was.
  snapshot = zones.load(at_key_set_now(), held(key_set_now - 1));
  zones.count_key_set_signatures(snapshot);
  EXPECT_EQ(snapshot.origins, std::vector<std::string>{"example.com."});
  EXPECT_EQ(zones.key_set_signatures_due(), 2u);
  EXPECT_EQ(zones.key_set_signatures_expired(), 1u);
}

// A load counts nothing by itself: only a snapshot its caller serves is
// counted, so a node without DNS, which loads the zones and serves none,
// counts no key-set signature, due or run out (Decision 118).
TEST(Zones, ALoadNotServedCountsNoKeySetSignatureDecision118) {
  using manannan::dns::Ed25519Key;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  ZoneSettings settings = example;
  settings.dnssec = true;
  zones.create_zone("example.com", settings);
  const manannan::test::DnssecAdapters dnssec;
  const auto zone_signing = std::make_shared<const Ed25519Key>(Ed25519Key::generate(dnssec.ed25519_signer));
  const Ed25519Key group = Ed25519Key::generate(dnssec.ed25519_signer);
  // Each set the zone holds as its key state, signed in the next round.
  std::uint64_t round = 0;
  const auto held = [&](std::uint32_t expiration) {
    auto signed_set = threshold_signed(dnssec, zone_signing, group, expiration);
    signed_set.state.epoch = 1;
    signed_set.state.round = ++round;
    EXPECT_EQ(zones.put_key_state("example.com.", signed_set.state), manannan::daemon::Made::yes);
    return signed_set.keys;
  };

  // Due, and run out: each said in the snapshot, neither counted.
  const auto due = zones.load(at_key_set_now(), held(key_set_now + 10 * 86400));
  EXPECT_EQ(due.key_set_warnings.size(), 1u);
  const auto expired = zones.load(at_key_set_now(), held(key_set_now - 1));
  EXPECT_EQ(expired.key_set_errors.size(), 1u);
  EXPECT_EQ(zones.key_set_signatures_due(), 0u);
  EXPECT_EQ(zones.key_set_signatures_expired(), 0u);

  // Served, each is counted once.
  zones.count_key_set_signatures(due);
  zones.count_key_set_signatures(expired);
  EXPECT_EQ(zones.key_set_signatures_due(), 1u);
  EXPECT_EQ(zones.key_set_signatures_expired(), 1u);
}

// A zone's key state (Decision 127) is written through a counted change, the
// serial moving, only when the zone asks for DNSSEC and the set was signed
// after the one it holds; it goes with the zone, and with its DNSSEC.
TEST(Zones, AZoneHoldsItsKeyStateInSigningOrderDecision127) {
  using manannan::daemon::Made;
  using manannan::dns::Ed25519Key;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  const manannan::test::DnssecAdapters dnssec;
  const auto zone_signing = std::make_shared<const Ed25519Key>(Ed25519Key::generate(dnssec.ed25519_signer));
  const Ed25519Key group = Ed25519Key::generate(dnssec.ed25519_signer);
  const auto in_round = [&](std::uint32_t expiration, std::uint64_t round) {
    auto state = threshold_signed(dnssec, zone_signing, group, expiration).state;
    state.epoch = 1;
    state.round = round;
    return state;
  };
  const auto first = in_round(key_set_now + 20 * 86400, 2);

  // No zone, or one without dnssec: nothing written.
  EXPECT_EQ(zones.put_key_state("example.com.", first), Made::no);
  zones.create_zone("example.com", example);
  EXPECT_EQ(zones.put_key_state("example.com.", first), Made::no);
  EXPECT_TRUE(zones.load().key_states.empty());

  ZoneSettings settings = example;
  settings.dnssec = true;
  zones.put_zone("example.com", settings);
  const std::uint32_t before = serial_of(zones.load(), "example.com.");
  EXPECT_EQ(zones.put_key_state("example.com.", first), Made::yes);
  Snapshot snapshot = zones.load();
  EXPECT_EQ(snapshot.key_states.at("example.com."), first);
  EXPECT_GT(serial_of(snapshot, "example.com."), before);

  // The same set again, and one of an earlier round though it expires later: nothing written.
  EXPECT_EQ(zones.put_key_state("example.com.", first), Made::no);
  EXPECT_EQ(zones.put_key_state("example.com.", in_round(key_set_now + 25 * 86400, 1)), Made::no);
  EXPECT_EQ(zones.load().key_states.at("example.com."), first);
  // A later round, though it expires sooner (key_set_days shortened): written, and the serial moves.
  const auto later = in_round(key_set_now + 10 * 86400, 3);
  const std::uint32_t signed_at = serial_of(zones.load(), "example.com.");
  EXPECT_EQ(zones.put_key_state("example.com.", later), Made::yes);
  snapshot = zones.load();
  EXPECT_EQ(snapshot.key_states.at("example.com."), later);
  EXPECT_GT(serial_of(snapshot, "example.com."), signed_at);
  // Another node, building later, holds the same state at the same serial.
  Zones there(zones_store);
  there.open();
  const Snapshot built = there.load();
  EXPECT_EQ(built.key_states, snapshot.key_states);
  EXPECT_EQ(serial_of(built, "example.com."), serial_of(snapshot, "example.com."));

  // DNSSEC turned off takes the key state with it: turned on again, the zone holds none.
  zones.put_zone("example.com", example);
  zones.put_zone("example.com", settings);
  EXPECT_TRUE(zones.load().key_states.empty());

  // Removing the zone takes it too: made again, the zone holds none.
  EXPECT_EQ(zones.put_key_state("example.com.", later), Made::yes);
  zones.remove_zone("example.com");
  zones.create_zone("example.com", settings);
  snapshot = zones.load();
  EXPECT_TRUE(snapshot.key_states.empty());
  EXPECT_TRUE(snapshot.repairs.size() == 1 && mentions(snapshot.repairs, "served unsigned")) << ::testing::PrintToString(snapshot.repairs);
}

// A zone signed elsewhere is served as stored while dnssec is off; turned
// on, the build that follows leaves out what the store holds of the DNSSEC
// types and serves the server's own.
TEST(Zones, TurningDnssecOnLeavesOutTheDnssecRecordsTheZoneHolds) {
  using manannan::dns::Ed25519Key;
  const manannan::test::DnssecAdapters dnssec;
  const auto zone_signing = std::make_shared<const Ed25519Key>(Ed25519Key::generate(dnssec.ed25519_signer));
  const Ed25519Key group = Ed25519Key::generate(dnssec.ed25519_signer);  // stands in for the threshold key, at t=1 here
  const Ed25519Key elsewhere = Ed25519Key::generate(dnssec.ed25519_signer);
  const auto signed_set = threshold_signed(dnssec, zone_signing, group, 0xffffffffu);
  const manannan::daemon::SigningKeys& keys = signed_set.keys;
  const auto foreign = manannan::daemon::key_signing_dnskey(elsewhere);
  ZoneSettings settings = example;
  auto registers = with_key_state(presigned_registers(settings, elsewhere), signed_set);

  // Off: served as stored, signatures and all, and the key state the zone holds not read.
  Snapshot snapshot = build_snapshot(registers, {}, keys);
  EXPECT_TRUE(snapshot.repairs.empty()) << snapshot.repairs.front();
  Message m = ask_signed(snapshot, "example.com.", rr_type::dnskey);
  EXPECT_EQ(rdatas_of(m.answers, rr_type::dnskey), hex_set({foreign}));
  m = ask_signed(snapshot, "www.example.com.", rr_type::a);
  EXPECT_TRUE(signed_by(m.answers, rr_type::a, foreign, dnssec.ed25519));

  // On: the stored sets left out, the zone signed with this node's key and the threshold key's set alone.
  settings.dnssec = true;
  registers[0] = zone_register("example.com.", settings, stamp_at(5));
  snapshot = build_snapshot(registers, {}, keys);
  EXPECT_EQ(snapshot.repairs,
            std::vector<std::string>{"example.com.: record sets of DNSKEY, RRSIG dropped: in a zone with dnssec on the server makes those types itself"});
  m = ask_signed(snapshot, "example.com.", rr_type::dnskey);
  const auto own = hex_set({manannan::daemon::zone_signing_dnskey(*zone_signing), signed_set.ksk});
  EXPECT_EQ(rdatas_of(m.answers, rr_type::dnskey), own);
  m = ask_signed(snapshot, "www.example.com.", rr_type::a);
  EXPECT_EQ(rdatas_of(m.answers, rr_type::rrsig).size(), 1u);
  EXPECT_TRUE(signed_by(m.answers, rr_type::a, manannan::daemon::zone_signing_dnskey(*zone_signing), dnssec.ed25519));
  EXPECT_FALSE(signed_by(m.answers, rr_type::a, foreign, dnssec.ed25519));
}

TEST(Zones, AnswersAServiceWithTheNodesOfferingItSpecSection8_4) {
  using manannan::daemon::ServiceBinding;
  const std::string one(32, '1');
  const std::string two(32, '2');
  const std::string three(32, '3');
  manannan::daemon::Bindings bindings;
  bindings.nodes[one] = {"192.0.2.1", "2001:db8::1", 0, true, true, {{"sip", "5060"}}, 0};
  bindings.nodes[two] = {"192.0.2.2", "", 0, true, true, {{"sip", "5070"}}, 1};
  bindings.nodes[three] = {"192.0.2.3", "", 0, true, true, {{"sip", "5080"}}, 2};  // draining
  RecordSet hosts{"sip.example.com.", "A", 60, {}};
  hosts.service = ServiceBinding{"sip"};
  RecordSet srv{"_sip._udp.example.com.", "SRV", 60, {}};
  srv.service = ServiceBinding{"sip", true, 0, 10, 5};
  EXPECT_EQ(decode_record_set(srv.owner, srv.type, encode_record_set(srv)), srv);
  const std::vector<StoredRegister> registers{zone_register("example.com.", example, stamp_at(1)), set_register("example.com.", hosts, stamp_at(2)),
                                              set_register("example.com.", srv, stamp_at(3))};

  // The ready and the degraded, never the draining.
  Snapshot snapshot = build_snapshot(registers, bindings);
  EXPECT_TRUE(snapshot.repairs.empty()) << snapshot.repairs.front();
  EXPECT_EQ(ask(snapshot, "sip.example.com.", rr_type::a).answers.size(), 2u);
  Message m = ask(snapshot, "_sip._udp.example.com.", rr_type::srv);
  ASSERT_EQ(m.answers.size(), 2u);
  // Each member by its own host name, with its port from its advert, and that name's addresses.
  const std::string host_one = one.substr(0, 12) + "._sip._udp.example.com.";
  EXPECT_EQ(ask(snapshot, host_one, rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, host_one, rr_type::aaaa).answers.size(), 1u);
  EXPECT_EQ(m.answers.front().rdata[5], 5060 & 0xff);

  // When nothing is healthy, the not-ready answer; the draining still not.
  bindings.nodes[one].health = 3;
  bindings.nodes[two].health = 2;
  snapshot = build_snapshot(registers, bindings);
  ASSERT_EQ(ask(snapshot, "sip.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, "sip.example.com.", rr_type::a).answers.front().rdata, (std::vector<std::uint8_t>{192, 0, 2, 1}));
  // Not following health, every node carrying the advert.
  RecordSet everyone = hosts;
  everyone.service->follow_health = false;
  snapshot = build_snapshot({zone_register("example.com.", example, stamp_at(1)), set_register("example.com.", everyone, stamp_at(2))}, bindings);
  EXPECT_EQ(ask(snapshot, "sip.example.com.", rr_type::a).answers.size(), 3u);
  // With no node offering it, the set is dropped and said.
  snapshot = build_snapshot(registers, {});
  EXPECT_TRUE(mentions(snapshot.repairs, "sip.example.com./A dropped: no node offers the service"));
  // Shapes refused: a service of another type, or with records of its own.
  RecordSet txt{"t.example.com.", "TXT", 60, {}};
  txt.service = ServiceBinding{"sip"};
  RecordSet own = hosts;
  own.records = {"192.0.2.9"};
  RecordSet unnamed = hosts;
  unnamed.service->advert.clear();
  snapshot = build_snapshot({zone_register("example.com.", example, stamp_at(1)),
                             set_register("example.com.", txt, stamp_at(2)),
                             {"rrset/example.com./own.example.com./A", encode_record_set(own), stamp_at(3), std::string(32, 'a')},
                             {"rrset/example.com./unnamed.example.com./A", encode_record_set(unnamed), stamp_at(4), std::string(32, 'a')}},
                            bindings);
  EXPECT_TRUE(mentions(snapshot.repairs, "only an A, AAAA or SRV record set can be a service's"));
  EXPECT_TRUE(mentions(snapshot.repairs, "a service's record set holds no records or nodes of its own"));
  EXPECT_TRUE(mentions(snapshot.repairs, "a service names the advert that marks its members"));
}

TEST(Zones, AnswersEachViewWithItsOwnSetsSpecSection8_4) {
  RecordSet lan{"printer.example.com.", "A", 60, {"10.0.0.5"}};
  lan.view = "lan";
  RecordSet office{"printer.example.com.", "A", 60, {"10.1.0.5"}};
  office.view = "office";
  EXPECT_EQ(decode_record_set(lan.owner, lan.type, encode_record_set(lan)), lan);
  const Snapshot snapshot = build_snapshot({
      zone_register("example.com.", example, stamp_at(1)),
      {"view/lan", "{networks: [10.0.0.0/8]}", stamp_at(1), std::string(32, 'a')},
      {"view/office", "{networks: [10.1.0.0/16]}", stamp_at(1), std::string(32, 'a')},
      {"view/broken", "[not, a, map]", stamp_at(1), std::string(32, 'a')},
      set_register("example.com.", {"printer.example.com.", "A", 60, {"192.0.2.5"}}, stamp_at(2)),
      {"rrset/example.com./printer.example.com./A@lan", encode_record_set(lan), stamp_at(3), std::string(32, 'a')},
      {"rrset/example.com./printer.example.com./A@office", encode_record_set(office), stamp_at(4), std::string(32, 'a')},
      set_register("example.com.", {"www.example.com.", "A", 60, {"192.0.2.1"}}, stamp_at(5)),
  });
  EXPECT_TRUE(mentions(snapshot.repairs, "view broken dropped"));
  // Everyone else: the default set.
  EXPECT_EQ(ask(snapshot, "printer.example.com.", rr_type::a).answers.front().rdata, (std::vector<std::uint8_t>{192, 0, 2, 5}));
  // Each view its own set, and the default's where it has none of its own.
  ASSERT_EQ(snapshot.views.size(), 2u);
  Snapshot in_lan = snapshot;
  in_lan.catalog = snapshot.views.at("lan").catalog;
  EXPECT_EQ(ask(in_lan, "printer.example.com.", rr_type::a).answers.front().rdata, (std::vector<std::uint8_t>{10, 0, 0, 5}));
  EXPECT_EQ(ask(in_lan, "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(snapshot.views.at("lan").networks, std::vector<std::string>{"10.0.0.0/8"});
  Snapshot in_office = snapshot;
  in_office.catalog = snapshot.views.at("office").catalog;
  EXPECT_EQ(ask(in_office, "printer.example.com.", rr_type::a).answers.front().rdata, (std::vector<std::uint8_t>{10, 1, 0, 5}));
}

TEST(Zones, KeepsAnInternalSetOutOfThePublicCatalog) {
  RecordSet inside{"intranet.example.com.", "A", 60, {"10.0.0.1"}};
  inside.internal = true;
  EXPECT_EQ(decode_record_set(inside.owner, inside.type, encode_record_set(inside)), inside);
  const Snapshot snapshot = build_snapshot({zone_register("example.com.", example, stamp_at(1)), set_register("example.com.", inside, stamp_at(2)),
                                            set_register("example.com.", {"www.example.com.", "A", 60, {"192.0.2.1"}}, stamp_at(3))});
  EXPECT_EQ(ask(snapshot, "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, "intranet.example.com.", rr_type::a).header.rcode, rcode::nxdomain);
  Snapshot inner = snapshot;
  inner.catalog = snapshot.internal;
  EXPECT_EQ(ask(inner, "intranet.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(inner, "www.example.com.", rr_type::a).answers.size(), 1u);
}

TEST(Zones, KeepsZonesOnEveryNodeAndTheSerialNeverGoesBack) {
  boost::asio::io_context io;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  auto& b = cluster.add("b");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());

  manannan::daemon::DagdaStore on_a_store(a.api());
  Zones on_a(on_a_store);
  manannan::daemon::DagdaStore on_b_store(b.api());
  Zones on_b(on_b_store);
  on_a.open();
  on_b.open();
  EXPECT_TRUE(on_a.load().origins.empty());
  int moves = 0;
  on_b.watch(io.get_executor(), [&] { ++moves; });
  // A node's published key; publishing it again writes nothing.
  const manannan::test::DnssecAdapters dnssec;
  const auto dnskey = manannan::daemon::zone_signing_dnskey(manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer));
  on_a.publish_keys(std::string(32, 'a'), {dnskey});
  on_a.publish_keys(std::string(32, 'a'), {dnskey});
  // Two keys, the current and the next pre-published, both in the DNSKEY set.
  const auto next = manannan::daemon::zone_signing_dnskey(manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer));
  on_a.publish_keys(std::string(32, 'a'), {dnskey, next});
  EXPECT_FALSE(on_a.rollover(std::string(32, 'a')));
  on_a.save_rollover(std::string(32, 'a'), "{generation: 0, since: 1, next_in_set: 0, old_until: 0}");
  EXPECT_EQ(*on_a.rollover(std::string(32, 'a')), "{generation: 0, since: 1, next_in_set: 0, old_until: 0}");

  // A record set needs its zone; the zone must hold with its apex alone.
  EXPECT_THROW(on_a.put_record_set("example.com", {"www.example.com", "A", 60, {"192.0.2.1"}}), std::invalid_argument);
  EXPECT_THROW(on_a.put_zone("example.com", ZoneSettings{"ns1.example.com.", "h.example.com.", 1, 1, 1, 1, 1, {}}), std::invalid_argument);
  on_a.put_zone("Example.COM", example);
  on_a.put_record_set("example.com", {"WWW.example.com", "a", 60, {"192.0.2.1"}});
  EXPECT_THROW(on_a.put_record_set("example.com", {"www.example.org", "A", 60, {"192.0.2.1"}}), std::invalid_argument);
  EXPECT_THROW(on_a.put_record_set("example.com", {"www.example.com", "A", 60, {"192.0.2.1\nevil.example.com. 60 IN A 192.0.2.66"}}), std::invalid_argument);
  EXPECT_THROW(on_a.put_record_set("example.com", {"www.example.com", "A", 60, {}}), std::invalid_argument);
  EXPECT_THROW(on_a.put_record_set("example.com", {"www.example.com", "NOTATYPE", 60, {"x"}}), std::invalid_argument);
  // A set bound to nodes holds no records; only A and AAAA can be bound.
  on_a.put_record_set("example.com", {"ns.example.com", "AAAA", 60, {}, {std::string(32, 'c')}, true});
  // A service's record set holds nothing of its own; an SRV one is checked with a stand-in.
  RecordSet service{"_sip._udp.example.com", "SRV", 60, {}};
  service.service = manannan::daemon::ServiceBinding{"sip"};
  on_a.put_record_set("example.com", service);
  EXPECT_THROW(on_a.put_record_set("example.com", {"example.com", "MX", 60, {}, {std::string(32, 'c')}}), std::invalid_argument);

  // b serves it from its own replica once the write arrives.
  std::uint32_t first = 0;
  EXPECT_TRUE(dagda::test::wait_until([&] {
    const Snapshot snapshot = on_b.load();
    if (snapshot.origins.size() != 1 || ask(snapshot, "www.example.com.", rr_type::a).answers.size() != 1) return false;
    first = serial_of(snapshot, "example.com.");
    return true;
  })) << "b never served a's zone";
  EXPECT_GT(first, 1700000000u);

  // A removal moves the serial on too: it never goes back.
  on_b.remove_record_set("example.com", "www.example.com", "A");
  EXPECT_THROW(on_b.remove_record_set("example.org", "www.example.org", "A"), std::invalid_argument);
  EXPECT_TRUE(dagda::test::wait_until([&] {
    const Snapshot snapshot = on_a.load();
    return snapshot.origins.size() == 1 && ask(snapshot, "www.example.com.", rr_type::a).header.rcode == rcode::nxdomain &&
           serial_of(snapshot, "example.com.") >= first;
  })) << "a never saw b's removal";

  // Removing the zone takes its record sets with it.
  on_a.put_record_set("example.com", {"mail.example.com", "A", 60, {"192.0.2.25"}});
  on_a.remove_zone("example.com");
  EXPECT_TRUE(on_a.load().origins.empty());
  EXPECT_TRUE(on_a.load().repairs.empty());
  io.run();
  EXPECT_GE(moves, 1);
  on_b.watch(io.get_executor(), [] {});
  on_b.unwatch();
  on_b.unwatch();
}

}  // namespace

// A change is committed on the zone it was decided from. What is written in
// between, here by a second Zones over the same store from inside the
// decision, has the change decided again from the zone as it is then.
class OvertakenChange : public ::testing::Test {
 protected:
  void SetUp() override {
    node = &cluster.add("a");
    cluster.start_all();
    ASSERT_TRUE(cluster.converged());
    port.emplace(node->api());
    zones.emplace(*port, std::chrono::seconds(30), [this](const std::string& line) { warnings.push_back(line); });
    other.emplace(*port);
    zones->open();
    other->open();
    zones->create_zone("example.com", example);
  }
  void TearDown() override {
    zones.reset();
    other.reset();
  }
  // The change that puts www's A, `meanwhile` happening after it is decided: every time, or the first alone.
  Zones::Decide putting_www(std::function<void()> meanwhile, bool each = false) {
    return [this, meanwhile = std::move(meanwhile), each](const std::optional<StoredRegister>& zone, const Zones::Bound&) {
      ++decided;
      if (!zone) throw manannan::daemon::NoZone("example.com.");
      if (each || decided == 1) meanwhile();
      const auto set = manannan::daemon::stored_record_set("example.com", {"www.example.com", "A", 60, {"192.0.2.1"}}, false);
      manannan::daemon::ZoneChange change;
      change.ops.push_back(dagda::heads::RegisterOp::put(set.key, dagda::store::Bytes(set.value.begin(), set.value.end())));
      return std::optional(std::move(change));
    };
  }

  dagda::test::Cluster cluster;
  dagda::test::ClusterNode* node = nullptr;
  std::vector<std::string> warnings;
  std::optional<manannan::daemon::DagdaStore> port;  // outlives every Zones here
  std::optional<Zones> zones, other;
  int decided = 0;
};

namespace {

// A store that runs `meanwhile` on the first read of `key` and is the given
// store otherwise: what another node writes between a decision's reads.
class ReadingThen final : public manannan::daemon::Store {
 public:
  ReadingThen(Store& store, std::string key, std::function<void()> meanwhile) : _store(store), _key(std::move(key)), _meanwhile(std::move(meanwhile)) {}

  dagda::SpaceOpened open(const manannan::daemon::Space& space, std::chrono::milliseconds wait) override { return _store.open(space, wait); }
  dagda::RegisterEvidence commit(const dagda::heads::SpaceId& space, std::vector<dagda::heads::RegisterOp> ops, std::chrono::milliseconds wait) override {
    return _store.commit(space, std::move(ops), wait);
  }
  dagda::RegisterRead get(const dagda::heads::SpaceId& space, const std::string& key, std::chrono::milliseconds wait) override {
    if (key == _key && _meanwhile) std::exchange(_meanwhile, {})();
    return _store.get(space, key, wait);
  }
  dagda::RegisterRead get_register(const dagda::heads::SpaceId& space, const std::string& key, std::chrono::milliseconds wait) override {
    return _store.get_register(space, key, wait);
  }
  dagda::RegisterList list(const dagda::heads::SpaceId& space, const std::string& prefix, dannan::sched::Cursor<std::string> from, std::size_t operations,
                           std::chrono::milliseconds wait) override {
    return _store.list(space, prefix, std::move(from), operations, wait);
  }
  dagda::HeadReadEvidence read_head(const dagda::heads::SpaceId& space, dagda::HeadRead how, std::chrono::milliseconds wait) override {
    return _store.read_head(space, how, wait);
  }
  dagda::CaughtUp caught_up(const dagda::heads::SpaceId& space, std::chrono::milliseconds wait) override { return _store.caught_up(space, wait); }
  dagda::HeadWatch watch(const dagda::heads::SpaceId& space, boost::asio::any_io_executor executor,
                         std::function<void(dagda::heads::HeadMoved)> notice) override {
    return _store.watch(space, std::move(executor), std::move(notice));
  }
  void unwatch(const dagda::heads::SpaceId& space, std::uint64_t token) override { _store.unwatch(space, token); }
  dagda::lease::Acquisition acquire_lease(const std::string& scope, const std::string& name, std::chrono::milliseconds wait) override {
    return _store.acquire_lease(scope, name, wait);
  }
  std::optional<dagda::lease::Lease> read_lease(const std::string& scope, const std::string& name) const override { return _store.read_lease(scope, name); }
  dagda::lease::Standing standing(const std::string& scope, const std::string& name, const dagda::lease::Lease& mine) const override {
    return _store.standing(scope, name, mine);
  }

 private:
  Store& _store;
  std::string _key;
  std::function<void()> _meanwhile;
};

}  // namespace

// A key state decided against a zone with DNSSEC on, overtaken after it read
// the stored state by DNSSEC turned off or the zone removed, is decided again
// from the zone as it is then and writes nothing (Decision 127).
TEST_F(OvertakenChange, AKeyStateDoesNotOutliveTheDnssecTurnedOffOrTheZoneRemovedMeanwhile) {
  using manannan::daemon::Made;
  const manannan::test::DnssecAdapters dnssec;
  const auto zone_signing = std::make_shared<const manannan::dns::Ed25519Key>(manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer));
  const auto group = manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer);
  auto state = threshold_signed(dnssec, zone_signing, group, key_set_now + 20 * 86400).state;
  state.epoch = 1;
  state.round = 1;
  ZoneSettings signing = example;
  signing.dnssec = true;
  for (const bool removed : {false, true}) {
    other->put_zone("example.com", signing);
    int overtaken = 0;
    ReadingThen store(*port, "keystate/example.com.", [&] {
      ++overtaken;
      if (removed)
        other->remove_zone("example.com");
      else
        other->put_zone("example.com", example);
    });
    Zones racing(store);
    racing.open();
    EXPECT_EQ(racing.put_key_state("example.com.", state), Made::no) << removed;
    EXPECT_EQ(overtaken, 1) << removed;
    EXPECT_TRUE(other->values("keystate/", Zones::Bound{}).empty()) << removed;
    if (removed) other->create_zone("example.com", example);
  }
}

// The second open joined the space the first opened: the store owns it, so
// the first going takes nothing from the second, which reads and writes on.
TEST_F(OvertakenChange, ASecondOpenOutlivesTheFirst) {
  zones.reset();
  ZoneSettings changed = example;
  changed.ttl = 77;
  other->put_zone("example.com", changed);
  const auto held = other->zone("example.com");
  ASSERT_TRUE(held);
  EXPECT_EQ(held->settings, changed);
  zones.emplace(*port);
  zones->open();
  const auto again = zones->zone("example.com");
  ASSERT_TRUE(again);
  EXPECT_EQ(again->settings, changed);
}

TEST_F(OvertakenChange, KeepsTheSettingsWrittenMeanwhile) {
  ZoneSettings changed = example;
  changed.ttl = 77;
  zones->change("example.com", "a record set", putting_www([&] { other->put_zone("example.com", changed); }));
  EXPECT_EQ(decided, 2);
  const auto held = zones->zone("example.com");
  ASSERT_TRUE(held);
  EXPECT_EQ(held->settings, changed);
  EXPECT_EQ(held->sets.size(), 1u);
  EXPECT_TRUE(warnings.empty());
}

TEST_F(OvertakenChange, DoesNotBringBackAZoneRemovedMeanwhile) {
  EXPECT_THROW(zones->change("example.com", "a record set", putting_www([&] { other->remove_zone("example.com"); })), manannan::daemon::NoZone);
  EXPECT_EQ(decided, 2);
  EXPECT_FALSE(zones->zone("example.com"));
  EXPECT_TRUE(zones->values("rrset/", Zones::Bound{}).empty());
}

// A zone removed and made again under its name is another zone to who read the first.
TEST_F(OvertakenChange, TellsAZoneMadeAgainFromTheOneRead) {
  const auto read = zones->zone("example.com")->stamp;
  other->remove_zone("example.com");
  other->create_zone("example.com", example);
  EXPECT_THROW(zones->put_zone("example.com", example, read), manannan::daemon::ZoneChanged);
  EXPECT_THROW(zones->remove_zone("example.com", read), manannan::daemon::ZoneChanged);
  EXPECT_THROW(zones->apply_batch("example.com", {}, {}, {}, std::nullopt, 0, read), manannan::daemon::ZoneChanged);
  EXPECT_TRUE(zones->zone("example.com"));
}

// Two changes, one inside the other, each raise the serial: none is lost and none is counted twice.
TEST_F(OvertakenChange, CountsBothChangesInTheSerial) {
  zones->put_value("serial/example.com.", "4000000000");
  zones->change("example.com", "a record set", putting_www([&] { other->put_record_set("example.com", {"mail.example.com", "A", 60, {"192.0.2.25"}}); }));
  EXPECT_EQ(decided, 2);
  EXPECT_EQ(zones->zone("example.com")->sets.size(), 2u);
  EXPECT_EQ(serial_of(zones->load(), "example.com."), 4000000002u);
}

TEST_F(OvertakenChange, IsGivenUpAndSaidWhenEveryTryIsOvertaken) {
  std::uint32_t ttl = 100;
  const auto meanwhile = [&] {
    ZoneSettings changed = example;
    changed.ttl = ++ttl;
    other->put_zone("example.com", changed);
  };
  EXPECT_THROW(zones->change("example.com", "a record set", putting_www(meanwhile, true)), std::runtime_error);
  EXPECT_EQ(decided, Zones::default_tries);
  EXPECT_EQ(zones->zone("example.com")->settings.ttl, ttl);
  EXPECT_TRUE(zones->zone("example.com")->sets.empty());
  ASSERT_EQ(warnings.size(), 1u);
  EXPECT_NE(warnings.front().find("example.com."), std::string::npos) << warnings.front();
}

// dns.change_tries: as many tries as it says, and the warning counts them.
TEST_F(OvertakenChange, IsGivenUpAfterTheTriesItIsGiven) {
  std::uint32_t ttl = 100;
  const auto meanwhile = [&] {
    ZoneSettings changed = example;
    changed.ttl = ++ttl;
    other->put_zone("example.com", changed);
  };
  std::optional<Zones> limited;
  limited.emplace(*port, std::chrono::seconds(30), [this](const std::string& line) { warnings.push_back(line); }, std::function<bool()>{}, 3);
  limited->open();
  EXPECT_THROW(limited->change("example.com", "a record set", putting_www(meanwhile, true)), std::runtime_error);
  EXPECT_EQ(decided, 3);
  ASSERT_EQ(warnings.size(), 1u);
  EXPECT_NE(warnings.front().find("each of 3 tries"), std::string::npos) << warnings.front();
}

// A batch is checked on the zone as it would be (spec 9.1, 11.1): one the
// repair would cut is refused, though each set alone could be held.
TEST(Zones, BatchRepairsNameOnlyWhatTheBatchWouldBreak) {
  using manannan::daemon::batch_repairs;
  using manannan::daemon::SetKey;
  const RecordSet www{"www.example.com.", "A", 60, {"192.0.2.1"}};
  std::vector<StoredRegister> registers{zone_register("example.com.", example, stamp_at(100)), set_register("example.com.", www, stamp_at(100))};
  // A repair the zone needs already is not the batch's.
  registers.push_back({"rrset/example.com./bad.example.com./A", "not: [a, set", stamp_at(50), std::string(32, 'a')});

  EXPECT_TRUE(batch_repairs(registers, "example.com", {{"mail.example.com", "a", 60, {"192.0.2.25"}}}, {}, {}).empty());
  EXPECT_TRUE(batch_repairs(registers, "example.com", {}, {SetKey{"WWW.example.com", "a"}}, {}).empty());
  // A CNAME beside the A: the A would lose to the later change.
  const auto cname = batch_repairs(registers, "example.com", {{"www.example.com", "CNAME", 60, {"web.example.net."}}}, {}, {});
  ASSERT_EQ(cname.size(), 1u);
  EXPECT_NE(cname.front().find("CNAME"), std::string::npos);
  // Replacing the A by the CNAME in one batch keeps the zone whole.
  EXPECT_TRUE(batch_repairs(registers, "example.com", {{"www.example.com", "CNAME", 60, {"web.example.net."}}}, {SetKey{"www.example.com", "A"}}, {}).empty());
  // A set changed twice, a set the zone cannot hold, and the apex NS.
  EXPECT_THROW(batch_repairs(registers, "example.com", {www}, {SetKey{"www.example.com", "A"}}, {}), std::invalid_argument);
  EXPECT_THROW(batch_repairs(registers, "example.com", {{"www.example.org", "A", 60, {"192.0.2.1"}}}, {}, {}), std::invalid_argument);
  EXPECT_EQ(batch_repairs(registers, "example.com", {{"example.com", "NS", 60, {"ns9.example.net."}}}, {}, {}).size(), 1u);
  // With no zone register, every set is dropped.
  EXPECT_FALSE(batch_repairs({}, "example.com", {www}, {}, {}).empty());
}

// A batch's sets bound to nodes or to a service are checked against the
// nodes as this node knows them (Bindings), as the zone would answer: held
// when every binding has an address of its family and the service a member;
// refused, naming what would be dropped, when not.
TEST(Zones, BatchRepairsCheckBoundAndServiceSetsAgainstTheNodes) {
  using manannan::daemon::batch_repairs;
  using manannan::daemon::Bindings;
  using manannan::daemon::ServiceBinding;
  const std::string both(32, '1');
  const std::string four(32, '2');
  const std::string unknown(32, '3');
  const std::int64_t now = 1700000000LL * 1000000000LL;
  Bindings bindings;
  bindings.now_ns = now;
  bindings.nodes[both] = {"192.0.2.1", "2001:db8::1", now, true, true, {{"anghammarad.smtp", ""}}, 0};
  bindings.nodes[four] = {"192.0.2.2", "", now, true, true};
  const std::vector<StoredRegister> registers{zone_register("example.com.", example, stamp_at(100))};
  const auto repairs = [&](const RecordSet& set) { return batch_repairs(registers, "example.com", {set}, {}, bindings); };

  // A and AAAA bound to a node with both addresses: held.
  EXPECT_TRUE(repairs({"mx1.example.com.", "A", 60, {}, {both}}).empty());
  EXPECT_TRUE(repairs({"mx1.example.com.", "AAAA", 60, {}, {both}}).empty());
  // AAAA bound to a node with IPv6 and one without: refused, naming the
  // binding without alone; the other keeps its binding.
  const auto lacking = repairs({"mx2.example.com.", "AAAA", 60, {}, {both, four}});
  ASSERT_FALSE(lacking.empty());
  EXPECT_TRUE(mentions(lacking, "its binding to node " + four + " dropped: no address of its family"));
  EXPECT_FALSE(mentions(lacking, "node " + both));
  // A bound to a known node and one no one knows: refused, naming the unknown one alone.
  const auto dangling = repairs({"mx3.example.com.", "A", 60, {}, {both, unknown}});
  EXPECT_TRUE(mentions(dangling, "its binding to node " + unknown + " dropped"));
  EXPECT_FALSE(mentions(dangling, "node " + both));
  // A service's A set with a member offering it: held.
  RecordSet smtp{"mx.example.com.", "A", 60, {}};
  smtp.service = ServiceBinding{"anghammarad.smtp"};
  EXPECT_TRUE(repairs(smtp).empty());
  // A service no node offers: refused, as the zone would drop it.
  RecordSet web{"mail.example.com.", "A", 60, {}};
  web.service = ServiceBinding{"anghammarad.web"};
  EXPECT_TRUE(mentions(repairs(web), "no node offers the service"));
  // A service whose only member carrying the advert is no longer active: refused.
  bindings.nodes[four].adverts["anghammarad.web"] = "";
  bindings.nodes[four].active = false;
  EXPECT_TRUE(mentions(repairs(web), "no node offers the service"));
}

// A meta or query type (OPT, TKEY, TSIG, IXFR, AXFR, MAILB, MAILA, ANY)
// cannot be held in a zone: named by its mnemonic, in any case, a set of one
// is refused as it is named by its number, with the same repair.
TEST(Zones, AMetaTypeByItsMnemonicIsRefusedAsByItsNumber) {
  using manannan::daemon::batch_repairs;
  const std::vector<StoredRegister> registers{zone_register("example.com.", example, stamp_at(100))};
  // What a batch writing one set of `type` comes to: held, the repair it needs, or refused.
  const auto outcome = [&](const std::string& type) -> std::string {
    try {
      const auto repairs = batch_repairs(registers, "example.com", {{"m.example.com", type, 60, {"\\# 1 00"}}}, {}, {});
      return repairs.empty() ? "held" : "repair: " + repairs.front();
    } catch (const std::invalid_argument& error) {
      return std::string("refused: ") + error.what();
    }
  };
  for (const auto& [name, number] : std::vector<std::pair<std::string, std::string>>{{"OPT", "TYPE41"},
                                                                                     {"TKEY", "TYPE249"},
                                                                                     {"tsig", "TYPE250"},
                                                                                     {"IXFR", "TYPE251"},
                                                                                     {"AXFR", "TYPE252"},
                                                                                     {"MAILB", "TYPE253"},
                                                                                     {"MailA", "TYPE254"},
                                                                                     {"ANY", "TYPE255"}}) {
    const std::string by_number = outcome(number);
    EXPECT_TRUE(by_number.starts_with("repair: ")) << number << ": " << by_number;
    EXPECT_NE(by_number.find("cannot be held in a zone"), std::string::npos) << by_number;
    EXPECT_EQ(outcome(name), by_number) << name;
  }
  // A type that can be held, by its mnemonic, is held.
  EXPECT_EQ(outcome("TLSA"), "held");
  EXPECT_EQ(outcome("svcb"), "held");
}

// A record set of a type that had no mnemonic before is keyed in the store as
// it always was, TYPEnnn, whichever name a change gives it: one stored before
// is read under its mnemonic, replaced and removed by it, and an update
// writes the same key. The ten named from the start keep their mnemonics.
TEST(Zones, ATypeNamedSinceKeepsTheKeyItWasStoredUnder) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  zones.put_zone("example.com", example);
  const std::string legacy = "rrset/example.com./t.example.com./TYPE52";
  zones.put_value(legacy, encode_record_set({"t.example.com.", "TYPE52", 60, {"\\# 1 00"}}));

  auto held = zones.zone("example.com");
  ASSERT_TRUE(held);
  ASSERT_EQ(held->sets.size(), 1u);
  EXPECT_EQ(held->sets[0].set.type, "TLSA");
  EXPECT_EQ(decode_record_set("t.example.com.", "TYPE52", encode_record_set({"t.example.com.", "TYPE52", 60, {"\\# 1 00"}})).type, "TLSA");

  // Replaced by its mnemonic, in any case: the same key.
  EXPECT_NO_THROW(zones.apply_batch("example.com", {{"t.example.com.", "tlsa", 120, {"\\# 1 ab"}}}, {}, {}));
  std::vector<std::string> keys;
  for (const auto& [key, value] : zones.values("rrset/example.com./", Zones::Bound{})) keys.push_back(key);
  EXPECT_EQ(keys, std::vector<std::string>{legacy});
  held = zones.zone("example.com");
  ASSERT_EQ(held->sets.size(), 1u);
  EXPECT_EQ(held->sets[0].set.ttl, 120u);
  EXPECT_EQ(held->sets[0].set.type, "TLSA");

  // Removed by it.
  EXPECT_NO_THROW(zones.remove_record_set("example.com", "t.example.com.", "TLSA"));
  EXPECT_TRUE(zones.values("rrset/example.com./", Zones::Bound{}).empty());

  // An update keys it so too, and a type named from the start by its mnemonic.
  const manannan::dns::UpdateChange tlsa{*manannan::dns::Name::from_text("t.example.com."), 52, std::nullopt};
  const manannan::dns::UpdateChange caa{*manannan::dns::Name::from_text("c.example.com."), rr_type::caa, std::nullopt};
  const auto ops = manannan::daemon::update_writes("example.com.", {tlsa, caa}, 0, false);
  ASSERT_EQ(ops.size(), 2u);
  EXPECT_EQ(ops[0].key, legacy);
  EXPECT_EQ(ops[1].key, "rrset/example.com./c.example.com./CAA");
  zones.put_record_set("example.com", {"c.example.com.", "caa", 60, {"0 issue \"ca.example\""}});
  EXPECT_EQ(zones.values("rrset/example.com./", Zones::Bound{}).count("rrset/example.com./c.example.com./CAA"), 1u);
}

// Wire form is written only when every member of the cluster says in its
// roster record that it reads it: a member that does not would answer as if
// the set were not there.
TEST(Zones, WritesWireFormOnlyWhenEveryMemberReadsIt) {
  using Adverts = std::map<std::string, std::map<std::string, std::string>>;
  EXPECT_FALSE(every_member_reads_wire(Adverts{}));
  EXPECT_TRUE(every_member_reads_wire(Adverts{{"a", {{reads_wire_advert, "1"}}}, {"b", {{reads_wire_advert, "1"}, {serves_advert, "1"}}}}));
  EXPECT_FALSE(every_member_reads_wire(Adverts{{"a", {{reads_wire_advert, "1"}}}, {"b", {{serves_advert, "1"}}}}));
  EXPECT_FALSE(every_member_reads_wire(Adverts{{"a", {{reads_wire_advert, "1"}}}, {"b", {{reads_wire_advert, "2"}}}}));

  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  bool every_member = false;
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, [&] { return every_member; });
  zones.open();
  zones.put_zone("example.com", example);
  const RecordSet large{"big.example.com.", "TXT", 60, {escaped_txt(250)}};
  EXPECT_THROW(zones.put_record_set("example.com", large), RecordSetTooLarge);
  EXPECT_THROW(zones.apply_batch("example.com", {large}, {}, {}), RecordSetTooLarge);
  EXPECT_TRUE(zones.zone("example.com")->sets.empty());
  every_member = true;
  zones.put_record_set("example.com", large);
  const auto held = zones.zone("example.com");
  ASSERT_EQ(held->sets.size(), 1u);
  EXPECT_EQ(held->sets[0].set.records, large.records);
  // Read back once a member that does not read it has come: it is still served.
  every_member = false;
  EXPECT_EQ(zones.zone("example.com")->sets.size(), 1u);
  // A Zones told nothing never writes it.
  manannan::daemon::DagdaStore told_nothing_store(a.api());
  Zones told_nothing(told_nothing_store);
  told_nothing.open();
  EXPECT_THROW(told_nothing.put_record_set("example.com", {"other.example.com.", "TXT", 60, {escaped_txt(250)}}), RecordSetTooLarge);
}

TEST(Zones, ReadsAZoneAndWritesABatchWhole) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();

  EXPECT_FALSE(zones.zone("example.com"));
  EXPECT_THROW(zones.apply_batch("example.com", {{"www.example.com", "A", 60, {"192.0.2.1"}}}, {}, {}), std::invalid_argument);
  zones.put_zone("example.com", example);
  // A zone whose name begins with another's is not read as it.
  zones.put_zone("example.com.au", ZoneSettings{"ns1.example.net.", "h.example.net.", 1, 1, 1, 1, 1, {"ns1.example.net."}});
  EXPECT_EQ(zones.origins(), (std::vector<std::string>{"example.com.", "example.com.au."}));
  const auto empty = zones.zone("EXAMPLE.com");
  ASSERT_TRUE(empty);
  EXPECT_EQ(empty->settings, example);
  EXPECT_TRUE(empty->sets.empty());

  zones.apply_batch("example.com", {{"www.example.com", "A", 60, {"192.0.2.1"}}, {"mail.example.com", "A", 60, {"192.0.2.25"}}}, {}, {});
  const auto two = zones.zone("example.com");
  ASSERT_EQ(two->sets.size(), 2u);
  EXPECT_EQ(two->sets[0].set.owner, "mail.example.com.");
  EXPECT_EQ(two->sets[1].set.records, std::vector<std::string>{"192.0.2.1"});
  EXPECT_GT(two->stamp, empty->stamp);
  EXPECT_GE(two->stamp, two->sets[0].stamp);

  // Refused whole: nothing of it is written.
  EXPECT_THROW(zones.apply_batch("example.com", {{"ftp.example.com", "A", 60, {"192.0.2.2"}}, {"www.example.com", "CNAME", 60, {"web.example.net."}}}, {}, {}),
               std::invalid_argument);
  EXPECT_EQ(zones.zone("example.com")->sets.size(), 2u);
  EXPECT_EQ(zones.zone("example.com")->stamp, two->stamp);

  zones.apply_batch("example.com", {{"www.example.com", "CNAME", 60, {"web.example.net."}}},
                    {manannan::daemon::SetKey{"www.example.com", "A"}, manannan::daemon::SetKey{"mail.example.com", "A"}}, {});
  const auto last = zones.zone("example.com");
  ASSERT_EQ(last->sets.size(), 1u);
  EXPECT_EQ(last->sets[0].set.type, "CNAME");
}

// The space read past one page, and a record set that cannot be read left
// out of what an update and the zone see; an update's removal written.
TEST(Zones, ReadsAcrossPagesAndPassesOverWhatCannotBeRead) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());

  manannan::daemon::DagdaStore unopened_store(a.api());
  Zones unopened(unopened_store);
  EXPECT_THROW(unopened.values("", Zones::Bound{}), std::runtime_error);
  EXPECT_THROW(unopened.origins(), std::runtime_error);

  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  for (int batch = 0; batch < 3; ++batch) {
    std::map<std::string, std::optional<std::string>> fill;
    for (int i = 0; i < 100; ++i) fill["fill/" + std::to_string(1000 + batch * 100 + i)] = "x";
    zones.write_values(fill);
  }
  EXPECT_EQ(zones.values("fill/", Zones::Bound{}).size(), 300u);

  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", {"www.example.com.", "A", 60, {"192.0.2.1"}});
  zones.put_value("rrset/example.com./bad.example.com./A", "{ttl: 60");
  EXPECT_EQ(zones.record_sets("example.com", Zones::Bound{}).size(), 1u);
  const auto held = zones.zone("example.com");
  ASSERT_TRUE(held);
  ASSERT_EQ(held->sets.size(), 1u);
  EXPECT_EQ(held->sets[0].set.owner, "www.example.com.");

  const manannan::dns::UpdateChange removal{*manannan::dns::Name::from_text("www.example.com."), rr_type::a, std::nullopt};
  zones.change("example.com", "an update", [&](const std::optional<StoredRegister>&, const Zones::Bound&) {
    return std::optional(manannan::daemon::ZoneChange{.ops = manannan::daemon::update_writes("example.com.", {removal}, 0, false)});
  });
  EXPECT_TRUE(zones.record_sets("example.com", Zones::Bound{}).empty());
  EXPECT_TRUE(zones.zone("example.com")->sets.empty());
}

// Design (f) C: one serial names one content on every node. Each change is
// written to the journal first, its serial agreed second (naming the entry),
// and applied third, by any node; so no serial ever names content that is
// not there, and none is reused for other content.
namespace {

struct Journalled {
  dagda::test::Cluster cluster;
  dagda::test::ClusterNode& a = cluster.add("a");
  dagda::test::ClusterNode& b = cluster.add("b");
  manannan::test::FakeAgreedRegisters agreed;
  manannan::test::Sha256Ports hashes;
  dannan::test::SteppedWall wall{1700000000000};
  manannan::test::CountingEntropy ids;
  bool every_member = true;
  bool accepts = true;     // false: a plain change is decided like any other, so what the agreement does shows
  bool may_decide = true;  // whether an agreement is known to be in reach
  Journal journal() {
    Journal made{&agreed, &hashes.sha256, [this] { return every_member; }, &wall};
    if (accepts) made.entropy = &ids;
    made.may_decide = [this] { return may_decide; };
    return made;
  }
  Journalled() {
    cluster.start_all();
    EXPECT_TRUE(cluster.converged());
  }
  std::uint32_t served(Zones& zones) { return serial_of(zones.load(), "example.com."); }
  // The agreed serial, from the agreed register's "<serial> <digest>".
  std::uint64_t agreed_serial() {
    const auto held = agreed.value("zone-serial/example.com.");
    return held ? std::stoull(held->substr(0, held->find(' '))) : 0;
  }
  // The journal's entries, each as "<serial>/<digest>".
  static std::set<std::string> entries(Zones& zones) {
    std::set<std::string> found;
    const std::string prefix = "journal/example.com./";
    for (const auto& [key, value] : zones.values(prefix, Zones::Bound{})) {
      const auto rest = key.substr(prefix.size());
      found.insert(rest.substr(0, rest.rfind('/')));
    }
    return found;
  }
  static std::uint64_t serial_part(const std::string& entry) { return std::stoull(entry.substr(0, entry.find('/'))); }
  // The record sets IXFR diffs from at `serial`; none when it answers AXFR.
  static std::optional<std::set<std::string>> ixfr_sets(Zones& zones, std::uint64_t serial) {
    const auto version = zones.version("example.com", serial);
    if (!version) return std::nullopt;
    std::set<std::string> sets;
    for (const auto& stored : version->registers)
      if (stored.key.starts_with("rrset/")) sets.insert(stored.key);
    return sets;
  }
};
const std::string www_key = "rrset/example.com./www.example.com./A";
const std::string mail_key = "rrset/example.com./mail.example.com./A";

const RecordSet www{"www.example.com.", "A", 60, {"192.0.2.1"}};
const RecordSet mail{"mail.example.com.", "A", 60, {"192.0.2.25"}};
const RecordSet ftp{"ftp.example.com.", "A", 60, {"192.0.2.21"}};

}  // namespace

TEST(Zones, JournalsEachChangeUnderAnAgreedSerial) {
  Journalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  // A new zone's first serial is 1, each change one more, served exactly.
  zones.put_zone("example.com", example);
  EXPECT_EQ(j.agreed_serial(), 1u);
  EXPECT_EQ(j.served(zones), 1u);
  zones.put_record_set("example.com", www);
  zones.apply_batch("example.com", {mail}, {}, {});
  EXPECT_EQ(j.agreed_serial(), 3u);
  EXPECT_EQ(j.served(zones), 3u);
  EXPECT_EQ(ask(zones.load(), "mail.example.com.", rr_type::a).answers.size(), 1u);
  // Every entry is on the chain: one per serial.
  const auto held = Journalled::entries(zones);
  ASSERT_EQ(held.size(), 3u);
  std::set<std::uint64_t> serials;
  for (const auto& entry : held) serials.insert(Journalled::serial_part(entry));
  EXPECT_EQ(serials, (std::set<std::uint64_t>{1, 2, 3}));
  // A change that is not counted (an update key's) is not journalled.
  zones.change("example.com", "a value of its own", [](const std::optional<StoredRegister>&, const Zones::Bound&) {
    return std::optional(manannan::daemon::ZoneChange{.ops = {dagda::heads::RegisterOp::put("key/x", {'1'})}, .counted = false});
  });
  EXPECT_EQ(j.agreed_serial(), 3u);
  EXPECT_EQ(zones.values("key/x", Zones::Bound{}).size(), 1u);
  // Removed and made again, it goes on from its last.
  zones.remove_zone("example.com");
  EXPECT_FALSE(zones.zone("example.com"));
  zones.put_zone("example.com", example);
  EXPECT_EQ(j.served(zones), 5u);
}

TEST(Zones, ServesTheAppliedSerialExactlyWhateverTheStamps) {
  const auto served = [](const std::string& count, const std::string& applied) {
    return build_snapshot({zone_register("example.com.", example, stamp_at(1700000200)),
                           {"serial/example.com.", count, stamp_at(1700000200), ""},
                           {"applied/example.com.", applied, stamp_at(1700000200), ""}});
  };
  // Applied names the count: exactly it, though the stamps' seconds are later.
  EXPECT_EQ(serial_of(served("1700000105", "1700000105 " + std::string(64, 'a')), "example.com."), 1700000105u);
  // A count past it (a node counting as 0.5 counts wrote since): as 0.5 serves it.
  EXPECT_EQ(serial_of(served("1700000106", "1700000105 " + std::string(64, 'a')), "example.com."), 1700000200u);
  // One that cannot be read: as 0.5 serves it.
  EXPECT_EQ(serial_of(served("1700000105", "x"), "example.com."), 1700000200u);
}

TEST(Zones, JournalsOnlyWhileEveryMemberKeepsIt) {
  using Adverts = std::map<std::string, std::map<std::string, std::string>>;
  EXPECT_TRUE(manannan::daemon::every_member_advertises(Adverts{{"a", {{journal_advert, "1"}}}, {"b", {{journal_advert, "1"}}}}, journal_advert));
  EXPECT_FALSE(manannan::daemon::every_member_advertises(Adverts{{"a", {{journal_advert, "1"}}}, {"b", {}}}, journal_advert));
  EXPECT_FALSE(manannan::daemon::every_member_advertises(Adverts{}, journal_advert));

  Journalled j;
  j.every_member = false;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", www);
  EXPECT_EQ(j.agreed.changes, 0);
  EXPECT_TRUE(Journalled::entries(zones).empty());
  // Counted as 0.5 counts (past the stamps' seconds); the first agreed serial is past it.
  const std::uint32_t counted = j.served(zones);
  EXPECT_GT(counted, 1000000000u);
  j.every_member = true;
  zones.put_record_set("example.com", mail);
  EXPECT_EQ(j.agreed_serial(), std::uint64_t{counted} + 1);
  EXPECT_EQ(j.served(zones), counted + 1);
}

// A plain change is accepted at once, and numbered when a majority can be
// reached: cut off, it is kept and answered from, while the serial, and so what
// a secondary is sent, stays the agreed one.
TEST(Zones, AcceptsAPlainChangeCutOffAndNumbersItOnceAMajorityIsReached) {
  Journalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", ftp);
  j.agreed.cut_off = true;
  zones.put_record_set("example.com", www);
  zones.apply_batch("example.com", {mail}, {}, {});
  zones.remove_record_set("example.com", "ftp.example.com.", "A");
  EXPECT_EQ(zones.values("pending/example.com./", Zones::Bound{}).size(), 3u);
  EXPECT_EQ(zones.waiting_changes(), (std::map<std::string, std::size_t>{{"example.com.", 3}}));
  const auto alone = zones.load();
  EXPECT_EQ(ask(alone, "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(alone, "mail.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_TRUE(ask(alone, "ftp.example.com.", rr_type::a).answers.empty());
  EXPECT_EQ(j.served(zones), 2u);
  EXPECT_EQ(Journalled::ixfr_sets(zones, 2), (std::set<std::string>{"rrset/example.com./ftp.example.com./A"}));

  // In reach again: numbered, in the order made, and nothing left waiting.
  j.agreed.cut_off = false;
  zones.settle("example.com");
  EXPECT_GT(j.agreed_serial(), 2u);
  EXPECT_EQ(j.served(zones), j.agreed_serial());
  EXPECT_TRUE(zones.values("pending/example.com./", Zones::Bound{}).empty());
  EXPECT_TRUE(zones.waiting_changes().empty());
  EXPECT_EQ(Journalled::ixfr_sets(zones, j.agreed_serial()), (std::set<std::string>{www_key, mail_key}));
  // Numbered once: looking again changes nothing.
  const auto numbered = j.agreed_serial();
  zones.settle("example.com");
  EXPECT_EQ(j.agreed_serial(), numbered);
}

// Another node numbers what this one accepted, and a change found numbered
// already (its record not yet removed when the node stopped) is not made again.
TEST(Zones, AnyNodeNumbersAnAcceptedChangeAndNoneNumbersItTwice) {
  Journalled j;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_b.open();
  on_a.put_zone("example.com", example);
  j.agreed.cut_off = true;
  on_a.put_record_set("example.com", www);
  const auto waiting = on_a.values("pending/example.com./", Zones::Bound{});
  ASSERT_EQ(waiting.size(), 1u);
  j.agreed.cut_off = false;
  ASSERT_TRUE(j.cluster.converged());
  on_b.settle("example.com");
  EXPECT_EQ(j.agreed_serial(), 2u);
  EXPECT_EQ(ask(on_b.load(), "www.example.com.", rr_type::a).answers.size(), 1u);
  // Set again since, and the numbered change's record back as a stopped node leaves it.
  RecordSet moved = www;
  moved.records = {"192.0.2.99"};
  on_b.put_record_set("example.com", moved);
  ASSERT_EQ(j.agreed_serial(), 3u);
  on_b.put_value(waiting.begin()->first, waiting.begin()->second);
  on_b.settle("example.com");
  EXPECT_EQ(j.agreed_serial(), 3u);
  EXPECT_TRUE(on_b.values("pending/example.com./", Zones::Bound{}).empty());
  const auto held = on_b.zone("example.com");
  ASSERT_TRUE(held);
  ASSERT_EQ(held->sets.size(), 1u);
  EXPECT_EQ(held->sets[0].set.records, moved.records);
}

// If-Held is this node's own guard: cut off, a change held to what its caller
// read is judged on the zone as this node holds it, the changes that wait
// included, and is refused only when that has moved on, with nothing kept.
TEST(Zones, JudgesAHeldChangeOnWhatThisNodeHoldsWhileCutOff) {
  Journalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  const auto read = zones.zone("example.com")->stamp;
  j.agreed.cut_off = true;
  zones.apply_batch("example.com", {www}, {}, {}, std::nullopt, 0, read);
  EXPECT_THROW(zones.apply_batch("example.com", {mail}, {}, {}, std::nullopt, 0, read), manannan::daemon::ZoneChanged);
  EXPECT_EQ(zones.values("pending/", Zones::Bound{}).size(), 1u);
  const auto held = zones.zone("example.com");
  ASSERT_TRUE(held);
  EXPECT_NE(held->stamp, read);
  zones.apply_batch("example.com", {mail}, {}, {}, std::nullopt, 0, held->stamp);
  EXPECT_EQ(ask(zones.load(), "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(zones.load(), "mail.example.com.", rr_type::a).answers.size(), 1u);
}

// A change that has to be decided goes after those accepted before it, so
// none of them, numbered later, undoes it.
TEST(Zones, ADecidedChangeGoesAfterTheAcceptedOnesBeforeIt) {
  Journalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  j.agreed.cut_off = true;
  zones.put_record_set("example.com", www);
  j.agreed.cut_off = false;
  zones.change("example.com", "the removal of www", [](const std::optional<StoredRegister>&, const Zones::Bound&) {
    return std::optional(manannan::daemon::ZoneChange{.ops = {dagda::heads::RegisterOp::remove(www_key)}});
  });
  EXPECT_EQ(j.agreed_serial(), 3u);
  zones.settle("example.com");
  EXPECT_EQ(j.agreed_serial(), 3u);
  EXPECT_TRUE(ask(zones.load(), "www.example.com.", rr_type::a).answers.empty());
}

// A change that reaches the others late, made before one numbered already,
// does not undo it: the later write stands, whichever is numbered first.
TEST(Zones, AnAcceptedChangeArrivingLateDoesNotUndoALaterOne) {
  Journalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  j.agreed.cut_off = true;
  zones.put_record_set("example.com", www);
  const auto early = zones.values("pending/example.com./", Zones::Bound{});
  ASSERT_EQ(early.size(), 1u);
  // Not here yet, as on a node that never saw it.
  j.agreed.cut_off = false;
  const auto space = zones_store.open(manannan::daemon::spaces::zones, std::chrono::seconds(30)).space;
  const auto away = zones_store.commit(space, {dagda::heads::RegisterOp::remove(early.begin()->first)}, std::chrono::seconds(30));
  ASSERT_TRUE(away.mutation.finished);
  RecordSet moved = www;
  moved.records = {"192.0.2.99"};
  j.wall.advance(std::chrono::seconds(1));
  zones.put_record_set("example.com", moved);
  zones.put_value(early.begin()->first, early.begin()->second);
  zones.settle("example.com");
  const auto held = zones.zone("example.com");
  ASSERT_TRUE(held);
  ASSERT_EQ(held->sets.size(), 1u);
  EXPECT_EQ(held->sets[0].set.records, moved.records);
  EXPECT_TRUE(zones.values("pending/", Zones::Bound{}).empty());
}

// Two nodes of a Journalled with example.com, each taking updates signed with
// one key of the zone's (Decision 170).
struct TwoUpdated : Journalled {
  const manannan::test::SealingAdapters adapters;
  const manannan::daemon::HybridSealer sealer = adapters.hybrid(9);
  const std::string node = std::string(32, 'a');
  const manannan::dns::TsigKey key{manannan::test::dns_name("host-key.example.com"), std::vector<std::uint8_t>(32, 0x77)};
  manannan::daemon::DagdaStore on_a_store{a.api()};
  manannan::daemon::DagdaStore on_b_store{b.api()};
  Zones on_a{on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal()};
  Zones on_b{on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal()};
  manannan::daemon::Updates at_a{on_a, node, sealer, hashes.tsig};
  manannan::daemon::Updates at_b{on_b, node, sealer, hashes.tsig};

  TwoUpdated() {
    on_a.open();
    on_b.open();
    on_a.put_zone("example.com", example);
    const std::string name = key.name.to_text();
    manannan::daemon::UpdateKey stored{
        name,
        "example.com.",
        "example.com.",
        600,
        {{node, *manannan::daemon::seal_secret(sealer, key.secret, sealer.public_key(), manannan::daemon::update_key_context(name, node))}}};
    on_a.put_value("tsig/" + name, manannan::daemon::encode_update_key(stored));
    EXPECT_TRUE(cluster.converged());
    on_b.settle("example.com");
  }
  static constexpr std::uint16_t class_any = 255;  // RFC 1035 3.2.5
  static manannan::dns::Record address(std::uint8_t last) {
    return {manannan::test::dns_name("www.example.com"), rr_type::a, manannan::dns::rr_class::in, 60, manannan::test::a_rdata(last)};
  }
  // The one record taken away (RFC 2136 2.5.4).
  static manannan::dns::Record without(std::uint8_t last) {
    auto record = address(last);
    record.klass = manannan::dns::rr_class_none;
    record.ttl = 0;
    return record;
  }
  // The whole set taken away (RFC 2136 2.5.2).
  static manannan::dns::Record without_all() { return {manannan::test::dns_name("www.example.com"), rr_type::a, class_any, 0, {}}; }
  // The answer's rcode to an update of `records`, sent now.
  std::uint16_t send(manannan::daemon::Updates& to, const std::vector<manannan::dns::Record>& records,
                     const std::vector<manannan::dns::Record>& prerequisites = {}) {
    manannan::dns::Writer writer;
    writer.header().opcode = manannan::dns::opcode_update;
    EXPECT_TRUE(writer.add_question({manannan::test::dns_name("example.com"), rr_type::soa, manannan::dns::rr_class::in}));
    for (const auto& r : prerequisites) EXPECT_TRUE(writer.add_record(manannan::dns::Writer::Section::answer, r));
    for (const auto& r : records) EXPECT_TRUE(writer.add_record(manannan::dns::Writer::Section::authority, r));
    const std::uint64_t now = wall.unix_ms() / 1000;
    Message answer;
    EXPECT_EQ(manannan::dns::parse_message(to.handle(manannan::dns::append_tsig(writer.finish(), key, hashes.hmac_sha256, now, 300, {}), now), answer),
              manannan::dns::ParseError::none);
    return answer.header.rcode;
  }
  // The last octets of www's addresses, as `zones` answers them.
  static std::set<int> addresses(Zones& zones) {
    std::set<int> found;
    for (const auto& r : ask(zones.load(), "www.example.com.", rr_type::a).answers) found.insert(r.rdata.back());
    return found;
  }
  // The two in reach of each other and of a majority again, all numbered.
  void heal() {
    agreed.cut_off = false;
    EXPECT_TRUE(cluster.converged());
    on_a.settle("example.com");
    EXPECT_TRUE(cluster.converged());
    on_b.settle("example.com");
    EXPECT_TRUE(on_a.waiting_changes().empty());
  }
};

TEST(Zones, AnUpdateWithNoPrerequisiteIsTakenCutOffAndNumberedLater) {
  TwoUpdated j;
  const auto before = j.agreed_serial();
  j.agreed.cut_off = true;
  EXPECT_EQ(j.send(j.at_a, {TwoUpdated::address(1)}), manannan::dns::rcode::noerror);
  EXPECT_EQ(TwoUpdated::addresses(j.on_a), (std::set<int>{1}));
  EXPECT_EQ(j.served(j.on_a), before);
  EXPECT_EQ(j.on_a.waiting_changes(), (std::map<std::string, std::size_t>{{"example.com.", 1}}));
  // One with a prerequisite is decided, so not here, and leaves nothing.
  EXPECT_EQ(j.send(j.at_a, {TwoUpdated::address(2)}, {TwoUpdated::without_all()}), manannan::dns::rcode::servfail);
  EXPECT_EQ(TwoUpdated::addresses(j.on_a), (std::set<int>{1}));
  j.heal();
  EXPECT_EQ(j.agreed_serial(), before + 1);
  EXPECT_EQ(TwoUpdated::addresses(j.on_b), (std::set<int>{1}));
}

TEST(Zones, WhatTwoNodesAddToOneSetCutOffBothStands) {
  TwoUpdated j;
  j.agreed.cut_off = true;
  EXPECT_EQ(j.send(j.at_a, {TwoUpdated::address(1)}), manannan::dns::rcode::noerror);
  EXPECT_EQ(j.send(j.at_b, {TwoUpdated::address(2)}), manannan::dns::rcode::noerror);
  j.heal();
  EXPECT_EQ(TwoUpdated::addresses(j.on_a), (std::set<int>{1, 2}));
  EXPECT_EQ(TwoUpdated::addresses(j.on_b), (std::set<int>{1, 2}));
}

// The records a delete of the whole set did not see stay, though it was made
// after they were and is numbered after them.
TEST(Zones, ADeleteTakesOnlyTheRecordsItsNodeHeld) {
  TwoUpdated j;
  EXPECT_EQ(j.send(j.at_a, {TwoUpdated::address(1)}), manannan::dns::rcode::noerror);
  ASSERT_TRUE(j.cluster.converged());
  j.on_b.settle("example.com");
  j.agreed.cut_off = true;
  // Taken at a, and held back from b as a partition holds it.
  EXPECT_EQ(j.send(j.at_a, {TwoUpdated::address(2)}), manannan::dns::rcode::noerror);
  const auto held_back = j.on_a.values("pending/example.com./", Zones::Bound{});
  ASSERT_EQ(held_back.size(), 1u);
  const auto space = j.on_a_store.open(manannan::daemon::spaces::zones, std::chrono::seconds(30)).space;
  ASSERT_TRUE(j.on_a_store.commit(space, {dagda::heads::RegisterOp::remove(held_back.begin()->first)}, std::chrono::seconds(30)).mutation.finished);
  ASSERT_TRUE(j.cluster.converged());
  j.wall.advance(std::chrono::seconds(1));
  EXPECT_EQ(j.send(j.at_b, {TwoUpdated::without_all()}), manannan::dns::rcode::noerror);
  EXPECT_TRUE(TwoUpdated::addresses(j.on_b).empty());
  j.on_a.put_value(held_back.begin()->first, held_back.begin()->second);
  j.heal();
  EXPECT_EQ(TwoUpdated::addresses(j.on_a), (std::set<int>{2}));
}

// A delete made before an add of the same record, and numbered after it, does
// not take it away again.
TEST(Zones, ALateDeleteDoesNotUndoALaterAdd) {
  TwoUpdated j;
  EXPECT_EQ(j.send(j.at_a, {TwoUpdated::address(1), TwoUpdated::address(2)}), manannan::dns::rcode::noerror);
  j.agreed.cut_off = true;
  EXPECT_EQ(j.send(j.at_a, {TwoUpdated::without(1)}), manannan::dns::rcode::noerror);
  const auto late = j.on_a.values("pending/example.com./", Zones::Bound{});
  ASSERT_EQ(late.size(), 1u);
  const auto space = j.on_a_store.open(manannan::daemon::spaces::zones, std::chrono::seconds(30)).space;
  ASSERT_TRUE(j.on_a_store.commit(space, {dagda::heads::RegisterOp::remove(late.begin()->first)}, std::chrono::seconds(30)).mutation.finished);
  j.agreed.cut_off = false;
  j.wall.advance(std::chrono::seconds(1));
  // Sent again with another TTL, so it writes.
  auto again = TwoUpdated::address(1);
  again.ttl = 120;
  EXPECT_EQ(j.send(j.at_a, {again}), manannan::dns::rcode::noerror);
  j.on_a.put_value(late.begin()->first, late.begin()->second);
  j.heal();
  EXPECT_EQ(TwoUpdated::addresses(j.on_a), (std::set<int>{1, 2}));
}

// (a) Lost after the entry is written, before its serial is agreed: the entry
// names nothing, the old serial still serves the old content, and the entry
// is swept once an agreed serial passes it.
TEST(Zones, AnEntryNoSerialNamesIsSweptOnceTheAgreedSerialPassesIt) {
  Journalled j;
  j.accepts = false;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  j.agreed.fail_next = true;
  EXPECT_THROW(zones.put_record_set("example.com", www), std::runtime_error);
  EXPECT_EQ(Journalled::entries(zones).size(), 2u);
  EXPECT_EQ(j.served(zones), 1u);
  EXPECT_TRUE(ask(zones.load(), "www.example.com.", rr_type::a).answers.empty());
  // Above the agreed serial it is kept: its change may land yet.
  zones.settle("example.com");
  EXPECT_EQ(Journalled::entries(zones).size(), 2u);
  zones.put_record_set("example.com", mail);
  EXPECT_EQ(j.served(zones), 2u);
  zones.settle("example.com");
  const auto held = Journalled::entries(zones);
  EXPECT_EQ(held.size(), 2u);
  for (const auto& entry : held) EXPECT_LE(Journalled::serial_part(entry), 2u);
  EXPECT_TRUE(ask(zones.load(), "www.example.com.", rr_type::a).answers.empty());
}

// (b) Lost after the serial is agreed, before it is applied: another node
// rolls it forward from the entry, and serves it.
TEST(Zones, AnyNodeRollsAnAgreedChangeForward) {
  Journalled j;
  j.accepts = false;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_b.open();
  on_a.put_zone("example.com", example);
  j.agreed.unknown_next = true;  // agreed, and not known to be
  j.agreed.fail_reads = 1;       // nor found out
  EXPECT_THROW(on_a.put_record_set("example.com", www), std::runtime_error);
  EXPECT_EQ(j.agreed_serial(), 2u);
  EXPECT_EQ(j.served(on_a), 1u);  // not applied: the old serial, the old content
  EXPECT_TRUE(dagda::test::wait_until([&] {
    on_b.settle("example.com");
    return j.served(on_b) == 2u;
  }));
  EXPECT_EQ(ask(on_b.load(), "www.example.com.", rr_type::a).answers.size(), 1u);
  // Each node builds what it serves itself: a, by settling (Decision 100).
  EXPECT_TRUE(dagda::test::wait_until([&] { return on_a.settle_pending().empty() && j.served(on_a) == 2u; }));
}

// (c) Two changes at once: one is agreed, the other declined and decided
// again under the next serial.
TEST(Zones, ConcurrentChangesEachGetASerialOfTheirOwn) {
  Journalled j;
  j.accepts = false;
  manannan::daemon::DagdaStore first_store(j.a.api());
  Zones first(first_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  manannan::daemon::DagdaStore second_store(j.a.api());
  Zones second(second_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  first.open();
  second.open();
  first.put_zone("example.com", example);
  j.agreed.before_change = [&] { second.put_record_set("example.com", mail); };
  first.put_record_set("example.com", www);
  EXPECT_EQ(j.agreed_serial(), 3u);
  EXPECT_EQ(j.served(first), 3u);
  const auto snapshot = first.load();
  EXPECT_EQ(ask(snapshot, "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, "mail.example.com.", rr_type::a).answers.size(), 1u);
  first.settle("example.com");
  EXPECT_EQ(Journalled::entries(first).size(), 3u);  // the declined entry swept
}

// (d) A change ends unknown, the sweep runs, and the change turns out agreed:
// its entry is still there, and it is applied.
TEST(Zones, TheSweepKeepsAnEntryWhoseChangeMayYetLand) {
  Journalled j;
  j.accepts = false;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_b.open();
  on_a.put_zone("example.com", example);
  j.agreed.hold_next = true;
  j.agreed.fail_reads = 1;
  EXPECT_THROW(on_a.put_record_set("example.com", www), std::runtime_error);
  EXPECT_TRUE(dagda::test::wait_until([&] {
    on_b.converge();  // b takes a's entry with the cluster's newest head
    return Journalled::entries(on_b).size() == 2u;
  }));
  on_b.settle("example.com");
  EXPECT_EQ(Journalled::entries(on_b).size(), 2u);
  j.agreed.land();
  on_b.settle("example.com");
  EXPECT_EQ(j.served(on_b), 2u);
  EXPECT_EQ(ask(on_b.load(), "www.example.com.", rr_type::a).answers.size(), 1u);
}

// (e) The agreed serial lost (a whole-cluster restart on memory-held votes):
// the next change reseeds past every entry in the journal, so no serial is
// used again for other content; entries never applied are passed and swept.
TEST(Zones, ReseedsPastTheJournalWhenTheAgreedSerialIsLost) {
  Journalled j;
  j.accepts = false;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", www);
  // Serial 3 agreed and never applied, then every vote lost.
  j.agreed.unknown_next = true;
  j.agreed.fail_reads = 1;
  EXPECT_THROW(zones.put_record_set("example.com", ftp), std::runtime_error);
  EXPECT_EQ(j.agreed_serial(), 3u);
  j.agreed.lose();
  EXPECT_EQ(j.served(zones), 2u);
  zones.put_record_set("example.com", mail);
  EXPECT_EQ(j.agreed_serial(), 4u);
  EXPECT_EQ(j.served(zones), 4u);
  const auto snapshot = zones.load();
  EXPECT_TRUE(ask(snapshot, "ftp.example.com.", rr_type::a).answers.empty());
  EXPECT_EQ(ask(snapshot, "mail.example.com.", rr_type::a).answers.size(), 1u);
  zones.settle("example.com");
  std::set<std::uint64_t> serials;
  for (const auto& entry : Journalled::entries(zones)) serials.insert(Journalled::serial_part(entry));
  EXPECT_EQ(serials, (std::set<std::uint64_t>{1, 2, 4}));
  // Seeded on the zone this node served at 2: IXFR from 2 diffs from it; 3,
  // agreed and lost, is off the chain, so a secondary that has it gets AXFR.
  EXPECT_EQ(Journalled::ixfr_sets(zones, 2), (std::set<std::string>{www_key}));
  EXPECT_FALSE(Journalled::ixfr_sets(zones, 3));
}

// (e) Two nodes reseeding at once: one wins, the other is decided again. The
// winner seeds past the loser's entry (3), the loser then takes the next (4).
TEST(Zones, OneOfTwoReseedsWins) {
  Journalled j;
  j.accepts = false;
  manannan::daemon::DagdaStore first_store(j.a.api());
  Zones first(first_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  manannan::daemon::DagdaStore second_store(j.a.api());
  Zones second(second_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  first.open();
  second.open();
  first.put_zone("example.com", example);
  j.agreed.lose();
  j.agreed.before_change = [&] { second.put_record_set("example.com", mail); };
  first.put_record_set("example.com", www);
  EXPECT_EQ(j.agreed_serial(), 4u);
  const auto snapshot = first.load();
  EXPECT_EQ(serial_of(snapshot, "example.com."), 4u);
  EXPECT_EQ(ask(snapshot, "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, "mail.example.com.", rr_type::a).answers.size(), 1u);
  // The second never served the zone, so it seeded on the newest chain, an
  // entry never agreed: IXFR crosses no serial below its seed.
  EXPECT_EQ(Journalled::ixfr_sets(first, 3), (std::set<std::string>{www_key, mail_key}));
  EXPECT_FALSE(Journalled::ixfr_sets(first, 2));
  EXPECT_FALSE(Journalled::ixfr_sets(first, 1));
}

// (e) A reseed on another node than the one that applied: with no agreed
// serial to build from, it builds the newest chain in the journal, at a
// caught-up view, and seeds past it (3) with the whole zone, naming no
// predecessor: it never served that chain, so IXFR across the seed is AXFR.
TEST(Zones, AReseedElsewhereSeedsPastWhatIsApplied) {
  Journalled j;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  j.agreed.lose();
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_b.open();
  on_b.put_record_set("example.com", mail);
  EXPECT_EQ(j.agreed_serial(), 3u);
  const auto snapshot = on_b.load();
  EXPECT_EQ(serial_of(snapshot, "example.com."), 3u);
  EXPECT_EQ(ask(snapshot, "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, "mail.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(Journalled::ixfr_sets(on_b, 3), (std::set<std::string>{www_key, mail_key}));
  EXPECT_FALSE(Journalled::ixfr_sets(on_b, 2));
  EXPECT_FALSE(Journalled::ixfr_sets(on_b, 1));
}

// (e) A reseed that is not agreed leaves the node serving nothing it has not
// proven (Decision 112): the newest chain it built is decided and seeded
// from, and served only once its reseed commits.
TEST(Zones, AReseedNotAgreedServesNothingUnproven) {
  Journalled j;
  j.accepts = false;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  j.agreed.lose();
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_b.open();
  ASSERT_TRUE(ask(on_b.load(), "example.com.", rr_type::soa).answers.empty());
  j.agreed.fail_next = true;
  EXPECT_THROW(on_b.put_record_set("example.com", mail), std::runtime_error);
  EXPECT_EQ(j.agreed_serial(), 0u);
  EXPECT_TRUE(ask(on_b.load(), "example.com.", rr_type::soa).answers.empty());
  EXPECT_TRUE(ask(on_b.load(), "www.example.com.", rr_type::a).answers.empty());
}

// (e) Nor does the admin API show it (Decision 112), though it names it
// (Decision 114): a read from another caller while the reseed is decided
// finds the zone as reseed pending at the serial the reseed proposes, with
// nothing of its content, though the decision itself reads the newest chain.
// Once the reseed fails, there is no zone again.
TEST(Zones, AReseedBeingDecidedShowsTheAdminNothingUnproven) {
  Journalled j;
  j.accepts = false;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  j.agreed.lose();
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_b.open();
  ASSERT_FALSE(on_b.zone("example.com"));
  std::optional<manannan::daemon::ZoneState> seen;
  std::vector<std::string> origins;
  bool answered = false;
  j.agreed.before_change = [&] {
    // The admin API's caller is not the change's: it reads from its own thread.
    auto read = std::async(std::launch::async, [&] {
      seen = on_b.zone("example.com");
      origins = on_b.origins();
    });
    answered = read.wait_for(std::chrono::seconds(20)) == std::future_status::ready;
  };
  j.agreed.fail_next = true;
  EXPECT_THROW(on_b.put_record_set("example.com", mail), std::runtime_error);
  ASSERT_TRUE(answered);
  // Entries 1 and 2 are on the newest chain: the reseed proposes 3.
  ASSERT_TRUE(seen);
  EXPECT_EQ(seen->reseed_pending, std::optional<std::uint64_t>(3));
  EXPECT_TRUE(seen->sets.empty());
  EXPECT_EQ(seen->settings, ZoneSettings{});
  EXPECT_EQ(seen->stamp, 0u);
  EXPECT_EQ(origins, (std::vector<std::string>{"example.com."}));
  EXPECT_FALSE(on_b.zone("example.com"));
  EXPECT_TRUE(on_b.origins().empty());
}

// What a change reads goes by the change, not by the thread it is read on: a
// decision whose reads are made on another thread (a pool, a handler) sees
// the chain the reseed is decided from, as the change's own thread does.
TEST(Zones, AChangesReadsOnAnotherThreadAreTheChanges) {
  Journalled j;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  j.agreed.lose();
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_b.open();
  std::map<std::string, std::string> here;
  std::map<std::string, std::string> there;
  on_b.change("example.com", "a read",
              [&](const std::optional<manannan::daemon::StoredRegister>&, const Zones::Bound& within) -> std::optional<manannan::daemon::ZoneChange> {
                here = on_b.values("", within);
                there = std::async(std::launch::async, [&] { return on_b.values("", within); }).get();
                return std::nullopt;
              });
  EXPECT_TRUE(std::any_of(here.begin(), here.end(), [](const auto& entry) { return entry.first.find("example.com./www") != std::string::npos; }));
  EXPECT_EQ(there, here);
}

// (e) While a reseed is pending, the admin API's create, change or removal of
// the zone is refused at once, naming the serial pending (Decision 114):
// never a second zone, and never held until the reseed is decided.
TEST(Zones, TheAdminsWritesToAZoneWithAReseedPendingAreRefusedAtOnce) {
  Journalled j;
  j.accepts = false;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  j.agreed.lose();
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_b.open();
  manannan::daemon::DagdaStore log_store(j.b.api());
  manannan::daemon::AdminLog log(log_store);
  log.open();
  manannan::test::CountingEntropy entropy;
  manannan::admin::NodeSources sources;
  sources.bindings = [] { return manannan::daemon::Bindings{}; };
  manannan::admin::StoreBackend backend(on_b, log, j.hashes.sha256, entropy, std::move(sources));
  std::vector<std::string> refused;
  bool answered = false;
  // Kept past the hook, so a write held until the decision ends is waited
  // for once it has ended, never by the decision itself.
  std::future<void> writes;
  j.agreed.before_change = [&] {
    writes = std::async(std::launch::async, [&] {
      const auto refuses = [&](const std::function<void()>& write) {
        try {
          write();
        } catch (const manannan::daemon::ReseedPending& pending) {
          refused.push_back(pending.what());
        } catch (const std::exception&) {
        }
      };
      refuses([&] { backend.create_zone("example.com", example); });
      refuses([&] { backend.put_zone("example.com", example, 1); });
      refuses([&] { backend.remove_zone("example.com", 1); });
      const manannan::admin::Batch batch{backend.new_id(), "example.com.", "", {{manannan::admin::Action::create, ftp}}, "lugh:e", 1};
      refuses([&] { backend.submit(batch, manannan::admin::Resolved{{ftp}, {}}, 1); });
    });
    answered = writes.wait_for(std::chrono::seconds(20)) == std::future_status::ready;
  };
  j.agreed.fail_next = true;
  EXPECT_THROW(on_b.put_record_set("example.com", mail), std::runtime_error);
  ASSERT_TRUE(answered);
  const std::string pending = "the zone example.com. has a reseed pending at serial 3";
  EXPECT_EQ(refused, (std::vector<std::string>{pending, pending, pending, pending}));
  // Nothing they asked was written.
  EXPECT_EQ(j.agreed_serial(), 0u);
  EXPECT_FALSE(on_b.zone("example.com"));
}

// (e) An UPDATE arriving while a reseed is decided waits for the decision, as
// any change of the zone does, and is then taken on the agreed content: never
// refused for the reseed (Decision 114).
TEST(Zones, AnUpdateDuringAReseedWaitsForItAndIsTakenAfter) {
  Journalled j;
  j.accepts = false;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  j.agreed.lose();
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_b.open();
  // A key sealed to b, and an UPDATE signed with it adding host.example.com.
  const manannan::test::SealingAdapters adapters;
  const auto sealer = adapters.hybrid(9);
  const std::string node(32, 'b');
  const std::vector<std::uint8_t> secret(32, 0x77);
  const manannan::dns::TsigKey key{manannan::test::dns_name("host-key.example.com"), secret};
  const std::string name = key.name.to_text();
  const auto sealed = manannan::daemon::seal_secret(sealer, secret, sealer.public_key(), manannan::daemon::update_key_context(name, node));
  ASSERT_TRUE(sealed);
  on_b.put_value(std::string(manannan::daemon::update_key_prefix) + name,
                 manannan::daemon::encode_update_key({name, "example.com.", "example.com.", 600, {{node, *sealed}}}));
  manannan::daemon::Updates updates(on_b, node, sealer, j.hashes.tsig);
  const auto now = static_cast<std::uint64_t>(manannan::test::RealClocks{}.wall.unix_ms() / 1000);
  manannan::dns::Writer writer;
  writer.header().id = 0x1234;
  writer.header().opcode = manannan::dns::opcode_update;
  ASSERT_TRUE(writer.add_question({manannan::test::dns_name("example.com"), rr_type::soa, manannan::dns::rr_class::in}));
  ASSERT_TRUE(writer.add_record(manannan::dns::Writer::Section::authority,
                                {manannan::test::dns_name("host.example.com"), rr_type::a, manannan::dns::rr_class::in, 60, manannan::test::a_rdata(7)}));
  const auto request = manannan::dns::append_tsig(writer.finish(), key, j.hashes.hmac_sha256, now, 300, {});

  bool early = true;
  // Kept past the hook: the UPDATE waits for the decision, so it is waited
  // for once the decision has ended, never by the decision itself.
  std::future<std::vector<std::uint8_t>> answer;
  j.agreed.before_change = [&] {
    // The UPDATE comes on a thread of its own, as the update thread takes it.
    answer = std::async(std::launch::async, [&] { return updates.handle(request, now); });
    // Time enough to reach the zone's change: it is still waiting when the reseed is agreed.
    early = answer.wait_for(std::chrono::seconds(1)) == std::future_status::ready;
  };
  on_b.put_record_set("example.com", mail);
  EXPECT_FALSE(early);
  ASSERT_TRUE(answer.valid());
  ASSERT_EQ(answer.wait_for(std::chrono::seconds(20)), std::future_status::ready);
  std::vector<std::uint8_t> response;
  EXPECT_NO_THROW(response = answer.get());
  Message m;
  ASSERT_EQ(manannan::dns::parse_message(response, m), manannan::dns::ParseError::none);
  EXPECT_EQ(m.header.rcode, rcode::noerror);
  // The reseed agreed 3, the UPDATE 4 after it, on the agreed content.
  EXPECT_EQ(j.agreed_serial(), 4u);
  EXPECT_EQ(j.served(on_b), 4u);
  const auto snapshot = on_b.load();
  EXPECT_EQ(ask(snapshot, "host.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, "mail.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, "www.example.com.", rr_type::a).answers.size(), 1u);
}

namespace {

// A Journalled whose changes have deadlines in stepped time: a change's wait
// for a reseed is woken on `io`, run on a thread of its own. With the update
// key host-key.example.com. of example.com., sealed to b.
struct Waiting : Journalled {
  dannan::test::SteppedTime time;
  boost::asio::io_context io;
  boost::asio::executor_work_guard<boost::asio::io_context::executor_type> work = boost::asio::make_work_guard(io);
  std::thread runner{[this] { io.run(); }};
  const manannan::test::SealingAdapters adapters;
  const manannan::daemon::HybridSealer sealer = adapters.hybrid(9);
  const manannan::daemon::HybridSealer other = adapters.hybrid(10);
  const std::string node = std::string(32, 'b');
  const std::string gone = std::string(32, 'c');
  const std::vector<std::uint8_t> secret = std::vector<std::uint8_t>(32, 0x77);
  const manannan::dns::TsigKey key{manannan::test::dns_name("host-key.example.com"), secret};
  const std::string name = key.name.to_text();
  const std::uint64_t now = static_cast<std::uint64_t>(manannan::test::RealClocks{}.wall.unix_ms() / 1000);

  Waiting() { accepts = false; }
  ~Waiting() {
    work.reset();
    runner.join();
  }
  Journal journal() {
    auto made = Journalled::journal();
    made.time = &time;
    made.executor = io.get_executor();
    return made;
  }
  // Whether a change has begun to wait on `time`, within a few seconds of
  // real time: what is waited for is another thread.
  bool waiting() {
    for (int i = 0; i < 500 && time.watchers() == 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    return time.watchers() > 0;
  }
  // The key put in `zones`, sealed to b, and to `gone` (a node that no longer serves) when `to_gone`.
  void put_key(Zones& zones, bool to_gone = false) {
    std::map<std::string, std::string> sealed{
        {node, *manannan::daemon::seal_secret(sealer, secret, sealer.public_key(), manannan::daemon::update_key_context(name, node))}};
    if (to_gone) sealed[gone] = *manannan::daemon::seal_secret(sealer, secret, other.public_key(), manannan::daemon::update_key_context(name, gone));
    zones.put_value(std::string(manannan::daemon::update_key_prefix) + name,
                    manannan::daemon::encode_update_key({name, "example.com.", "example.com.", 600, sealed}));
  }
  // An UPDATE signed with the key, adding host.example.com.
  std::vector<std::uint8_t> update() {
    manannan::dns::Writer writer;
    writer.header().id = 0x1234;
    writer.header().opcode = manannan::dns::opcode_update;
    EXPECT_TRUE(writer.add_question({manannan::test::dns_name("example.com"), rr_type::soa, manannan::dns::rr_class::in}));
    EXPECT_TRUE(writer.add_record(manannan::dns::Writer::Section::authority,
                                  {manannan::test::dns_name("host.example.com"), rr_type::a, manannan::dns::rr_class::in, 60, manannan::test::a_rdata(7)}));
    return manannan::dns::append_tsig(writer.finish(), key, hashes.hmac_sha256, now, 300, {});
  }
};

// Certbot inis: none here, and none read.
class NoFiles final : public manannan::daemon::SecretFiles {
 public:
  std::string read(const std::filesystem::path&) override { throw manannan::daemon::SecretFileRefused("not here"); }
  void replace(const std::filesystem::path&, const std::string&) override { throw manannan::daemon::SecretFileRefused("not here"); }
};

}  // namespace

// (e) Every change has a deadline of its own: an UPDATE still waiting for a
// reseed when its deadline passes is answered SERVFAIL, nothing written, and
// counted, though the caller deciding the reseed has not decided it yet. Its
// wait is on injected time, so time is stepped past the deadline, not slept.
TEST(Zones, AnUpdateWaitingForAReseedPastItsDeadlineIsAnsweredServfail) {
  Waiting w;
  manannan::daemon::DagdaStore on_a_store(w.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, w.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  w.agreed.lose();
  manannan::daemon::DagdaStore on_b_store(w.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, w.journal());
  on_b.open();
  w.put_key(on_b);
  manannan::daemon::Updates updates(on_b, w.node, w.sealer, w.hashes.tsig);
  const auto request = w.update();

  bool waited = false;
  bool answered = false;
  // Kept past the hook, so the test ends cleanly however the UPDATE ends.
  std::future<std::vector<std::uint8_t>> answer;
  w.agreed.before_change = [&] {
    // The reseed is decided and held undecided here, past the UPDATE's deadline.
    const auto deadline = w.time.now() + std::chrono::seconds(30);
    answer = std::async(std::launch::async, [&] { return updates.handle(request, w.now, deadline); });
    waited = w.waiting();
    w.time.advance(std::chrono::seconds(31));
    answered = answer.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
  };
  on_b.put_record_set("example.com", mail);
  EXPECT_TRUE(waited);
  EXPECT_TRUE(answered);
  ASSERT_TRUE(answer.valid());
  std::vector<std::uint8_t> response;
  EXPECT_NO_THROW(response = answer.get());
  Message m;
  ASSERT_EQ(manannan::dns::parse_message(response, m), manannan::dns::ParseError::none);
  EXPECT_EQ(m.header.rcode, rcode::servfail);
  EXPECT_EQ(on_b.reseed_waits_refused(), 1u);
  // The reseed agreed 3; the UPDATE wrote nothing.
  EXPECT_EQ(w.agreed_serial(), 3u);
  const auto snapshot = on_b.load();
  EXPECT_EQ(ask(snapshot, "host.example.com.", rr_type::a).answers.size(), 0u);
  EXPECT_EQ(ask(snapshot, "mail.example.com.", rr_type::a).answers.size(), 1u);
}

// (e) The change deadline is the zones' own, as dns.change_deadline sets it
// and the node hands it in: an UPDATE arriving at a zone with a reseed pending
// is still waiting a moment before that deadline from its arrival, and is
// answered SERVFAIL once it is reached, nothing written. Not the 30 s default.
// Here 10 s, a bound no store call of the test comes near in real time.
TEST(Zones, AnUpdateWaitingForAReseedIsAnsweredServfailAtTheConfiguredChangeDeadline) {
  Waiting w;
  const std::chrono::milliseconds change_deadline = std::chrono::seconds(10);
  manannan::daemon::DagdaStore on_a_store(w.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, w.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  w.agreed.lose();
  manannan::daemon::DagdaStore on_b_store(w.b.api());
  Zones on_b(on_b_store, change_deadline, {}, {}, Zones::default_tries, w.journal());
  on_b.open();
  w.put_key(on_b);
  manannan::daemon::Updates updates(on_b, w.node, w.sealer, w.hashes.tsig);
  const auto request = w.update();

  bool waited = false;
  bool early = true;
  bool answered = false;
  // Kept past the hook, so the test ends cleanly however the UPDATE ends.
  std::future<std::vector<std::uint8_t>> answer;
  w.agreed.before_change = [&] {
    // The reseed is decided and held undecided here; the UPDATE arrives now.
    const auto deadline = on_b.deadline_from(w.time.now());
    answer = std::async(std::launch::async, [&] { return updates.handle(request, w.now, deadline); });
    waited = w.waiting();
    w.time.advance(change_deadline - std::chrono::milliseconds(1));
    early = answer.wait_for(std::chrono::milliseconds(200)) == std::future_status::ready;
    w.time.advance(std::chrono::milliseconds(1));
    answered = answer.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
  };
  on_b.put_record_set("example.com", mail);
  EXPECT_TRUE(waited);
  EXPECT_FALSE(early);
  EXPECT_TRUE(answered);
  ASSERT_TRUE(answer.valid());
  std::vector<std::uint8_t> response;
  EXPECT_NO_THROW(response = answer.get());
  Message m;
  ASSERT_EQ(manannan::dns::parse_message(response, m), manannan::dns::ParseError::none);
  EXPECT_EQ(m.header.rcode, rcode::servfail);
  EXPECT_EQ(on_b.reseed_waits_refused(), 1u);
  // The reseed agreed 3; the UPDATE wrote nothing.
  EXPECT_EQ(w.agreed_serial(), 3u);
}

// An update key is merged data of its own, not a part of its zone's agreed
// serial: a sealing is dropped while the zone's reseed is still undecided.
TEST(Zones, ASealingIsDroppedWhileAReseedIsUndecided) {
  Waiting w;
  manannan::daemon::DagdaStore on_a_store(w.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, w.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  w.agreed.lose();
  manannan::daemon::DagdaStore on_b_store(w.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, w.journal());
  on_b.open();
  w.put_key(on_b, true);
  const std::map<std::string, manannan::daemon::Sealer::Octets> serving{{w.node, w.sealer.public_key()}};

  bool dropped = false;
  // Kept past the hook, so the test ends cleanly however the drop ends.
  std::future<std::size_t> resealed;
  w.agreed.before_change = [&] {
    resealed = std::async(std::launch::async, [&] { return manannan::daemon::reseal_update_keys(on_b, w.node, w.sealer, serving); });
    dropped = resealed.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
  };
  on_b.put_record_set("example.com", mail);
  EXPECT_TRUE(dropped);
  ASSERT_TRUE(resealed.valid());
  EXPECT_EQ(resealed.get(), 1u);
  EXPECT_FALSE(manannan::daemon::read_update_keys(on_b, Zones::Bound{}).at(w.name).sealed.count(w.gone));
  EXPECT_EQ(on_b.reseed_waits_refused(), 0u);
  EXPECT_EQ(w.agreed_serial(), 3u);
}

// A change that waited for a reseed and takes the zone inside its landing
// window (Zones::landing_share) has no time left to try: it ends there as a
// timeout, nothing written, rather than agree on the floor and read back a
// write that landed as not known.
TEST(Zones, AZoneTakenInsideTheLandingWindowWritesNothing) {
  Waiting w;
  manannan::daemon::DagdaStore on_a_store(w.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, w.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  const std::string key = "rrset/example.com./www.example.com./A";
  const std::string value = on_a.values("rrset/", Zones::Bound{}).at(key);
  w.agreed.lose();
  manannan::daemon::DagdaStore on_b_store(w.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, w.journal());
  on_b.open();
  const auto span = std::chrono::seconds(30);
  bool waited = false;
  int decided = 0;
  std::future<manannan::daemon::Made> changed;
  w.agreed.before_change = [&] {
    // The reseed is being decided; the change arrives, waits for it, and is
    // let have the zone a quarter of its span after its tries end.
    const auto deadline = w.time.now() + span;
    changed = std::async(std::launch::async, [&, deadline] {
      return on_b.change(
          "example.com", "a set written again",
          [&](const std::optional<StoredRegister>&, const Zones::Bound&) {
            ++decided;
            manannan::daemon::ZoneChange change;
            change.ops.push_back(dagda::heads::RegisterOp::put(key, dagda::store::Bytes(value.begin(), value.end())));
            return std::optional(change);
          },
          deadline);
    });
    waited = w.waiting();
    w.time.advance(span - span / (2 * Zones::landing_share));
  };
  on_b.put_record_set("example.com", mail);
  EXPECT_TRUE(waited);
  ASSERT_TRUE(changed.valid());
  ASSERT_EQ(changed.wait_for(std::chrono::seconds(5)), std::future_status::ready);
  EXPECT_THROW(changed.get(), std::runtime_error);
  EXPECT_EQ(decided, 0);
  EXPECT_EQ(on_b.reseed_waits_refused(), 0u);
  // The reseed agreed 3; the change wrote nothing.
  EXPECT_EQ(w.agreed_serial(), 3u);
}

// A roll past its lifetime is aborted while the zone's reseed is still
// undecided: a roll too is merged data of its own.
TEST(Zones, ARollIsAbortedWhileAReseedIsUndecided) {
  Waiting w;
  manannan::daemon::DagdaStore on_a_store(w.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, w.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  // A roll staged, external, so no ini is claimed; it outlives its lifetime below.
  w.put_key(on_a);
  manannan::test::CountingEntropy entropy;
  manannan::daemon::stage_roll(on_a, "example.com", w.name, w.sealer, {{w.node, w.sealer.public_key()}}, entropy, w.now, true);
  w.agreed.lose();
  manannan::daemon::DagdaStore on_b_store(w.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, w.journal());
  on_b.open();
  NoFiles files;
  const manannan::daemon::RollSettings settings;
  const auto later = w.now + static_cast<std::uint64_t>(settings.lifetime.count()) + 1;

  bool aborted = false;
  // Kept past the hook, so the test ends cleanly however the step ends.
  std::future<std::vector<std::string>> stepped;
  w.agreed.before_change = [&] {
    stepped = std::async(std::launch::async, [&] { return manannan::daemon::step_rolls(on_b, w.node, w.sealer, files, {}, {}, later, settings); });
    aborted = stepped.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
  };
  on_b.put_record_set("example.com", mail);
  EXPECT_TRUE(aborted);
  ASSERT_TRUE(stepped.valid());
  const auto lines = stepped.get();
  ASSERT_EQ(lines.size(), 1u);
  EXPECT_TRUE(lines.front().starts_with("the roll of the update key " + w.name + " outlived its ")) << lines.front();
  const auto held = manannan::daemon::read_update_keys(on_b, Zones::Bound{}).at(w.name);
  ASSERT_TRUE(held.next);
  EXPECT_TRUE(held.next->aborting);
  EXPECT_EQ(on_b.reseed_waits_refused(), 0u);
  EXPECT_EQ(w.agreed_serial(), 3u);
}

// (e) A restart that keeps the agreed serial (a minority restarted, or a
// durable store) does not reseed: the next serial is the agreed one's next,
// though the journal holds an entry past it that no serial names.
TEST(Zones, ARestartThatKeepsTheAgreedSerialDoesNotReseed) {
  Journalled j;
  j.accepts = false;
  {
    manannan::daemon::DagdaStore before_store(j.a.api());
    Zones before(before_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    before.open();
    before.put_zone("example.com", example);
    j.agreed.fail_next = true;
    EXPECT_THROW(before.put_record_set("example.com", www), std::runtime_error);
  }
  manannan::daemon::DagdaStore after_store(j.a.api());
  Zones after(after_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  after.open();
  after.put_record_set("example.com", mail);
  EXPECT_EQ(j.agreed_serial(), 2u);
  EXPECT_EQ(j.served(after), 2u);
  // Two entries at 2: IXFR diffs from the agreed one, never the other.
  EXPECT_EQ(Journalled::ixfr_sets(after, 2), (std::set<std::string>{mail_key}));
  EXPECT_EQ(Journalled::ixfr_sets(after, 1), (std::set<std::string>{}));
}

// Decision 100: a node serves a journalled zone from memory, built from the
// newest snapshot at or below the agreed serial and the chain above it.
// Applying writes nothing shared; a node that has applied nothing builds the
// same zone from the store's snapshot and entries alone.
TEST(Immutable, TheServedZoneIsBuiltFromTheSnapshotAndTheChain) {
  Journalled j;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  // Made before the journal: kept in the store as 0.5 keeps it.
  j.every_member = false;
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  const std::uint32_t before = j.served(on_a);
  manannan::daemon::DagdaStore plain_store(j.a.api());
  Zones plain(plain_store);
  plain.open();
  const auto counted = plain.values("serial/", Zones::Bound{});
  // The first journalled change snapshots the zone as served, and chains to it.
  j.every_member = true;
  on_a.apply_batch("example.com", {mail}, {}, {});
  EXPECT_EQ(j.served(on_a), before + 1);
  EXPECT_EQ(plain.values("snapshot/example.com./" + std::string(20 - std::to_string(before).size(), '0') + std::to_string(before) + "/", Zones::Bound{}).size(),
            1u);
  // Applying wrote nothing shared: the store holds the zone as it was.
  EXPECT_TRUE(plain.values("applied/", Zones::Bound{}).empty());
  EXPECT_EQ(plain.values("serial/", Zones::Bound{}), counted);
  EXPECT_EQ(plain.values("rrset/", Zones::Bound{}).size(), 1u);
  EXPECT_EQ(ask(plain.load(), "mail.example.com.", rr_type::a).answers.size(), 0u);
  // Another node builds the same zone from the store's snapshot and chain.
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_b.open();
  EXPECT_TRUE(dagda::test::wait_until([&] {
    on_b.converge();
    return on_b.settle_pending().empty() && j.served(on_b) == before + 1;
  }));
  const auto snapshot = on_b.load();
  EXPECT_EQ(ask(snapshot, "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, "mail.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(on_b.zone("example.com")->sets.size(), 2u);
}

// Design (f), migration: the first journalled change on a zone kept as 0.5
// keeps it snapshots those keys, settings and every set, and the chain starts
// there. From then on the old keys are never read: one written in the old form
// afterwards is served by no node, built or fresh.
TEST(Immutable, TheFirstChangeSnapshotsTheOldKeys) {
  Journalled j;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  j.every_member = false;
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  on_a.put_record_set("example.com", mail);
  const std::uint32_t before = j.served(on_a);
  j.every_member = true;
  on_a.put_record_set("example.com", ftp);
  manannan::daemon::DagdaStore plain_store(j.a.api());
  Zones plain(plain_store);
  plain.open();
  EXPECT_EQ(plain.values("snapshot/example.com./" + std::string(20 - std::to_string(before).size(), '0') + std::to_string(before) + "/", Zones::Bound{}).size(),
            1u);
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_b.open();
  EXPECT_TRUE(dagda::test::wait_until([&] {
    on_b.converge();
    return on_b.settle_pending().empty() && j.served(on_b) == before + 1;
  }));
  const auto built = on_b.load();
  EXPECT_EQ(ask(built, "example.com.", rr_type::soa).answers.size(), 1u);
  EXPECT_EQ(ask(built, "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(built, "mail.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(built, "ftp.example.com.", rr_type::a).answers.size(), 1u);
  // Written in the old form, by a node without the journal, after the seed.
  const RecordSet stray{"old.example.com.", "A", 60, {"192.0.2.99"}};
  plain.put_record_set("example.com", stray);
  const RecordSet moved{"mail.example.com.", "A", 60, {"192.0.2.26"}};
  on_a.put_record_set("example.com", moved);
  manannan::daemon::DagdaStore fresh_store(j.b.api());
  Zones fresh(fresh_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  fresh.open();
  EXPECT_TRUE(dagda::test::wait_until([&] {
    on_b.converge();
    fresh.converge();
    return on_b.settle_pending().empty() && fresh.settle_pending().empty() && j.served(on_b) == before + 2 && j.served(fresh) == before + 2;
  }));
  for (Zones* node : {&on_a, &on_b, &fresh}) {
    const auto served = node->load();
    EXPECT_TRUE(ask(served, "old.example.com.", rr_type::a).answers.empty());
    EXPECT_EQ(ask(served, "ftp.example.com.", rr_type::a).answers.size(), 1u);
    const auto answer = ask(served, "mail.example.com.", rr_type::a).answers;
    ASSERT_EQ(answer.size(), 1u);
    EXPECT_EQ(answer.front().rdata, (std::vector<std::uint8_t>{192, 0, 2, 26}));
  }
}

// Design (f), condition 4: the snapshot interval, in entries or in octets
// applied, and the journal floor are settings. IXFR answers from the
// versions within the floor's octets and depth, each built from a snapshot at
// or below it: below the newest snapshot under the oldest of them, entries,
// snapshots, their index and damage marks go, and a node building afresh
// builds from what is left.
TEST(Immutable, TheSnapshotIntervalAndJournalFloorAreSettings) {
  const auto four_changes = [](Zones& zones) {
    zones.put_zone("example.com", example);
    zones.put_record_set("example.com", www);
    zones.put_record_set("example.com", mail);
    zones.put_record_set("example.com", ftp);
  };
  const auto serials = [](Zones& plain, const std::string& prefix) {
    std::set<std::uint64_t> found;
    for (const auto& [key, value] : plain.values(prefix, Zones::Bound{})) found.insert(std::stoull(key.substr(prefix.size(), 20)));
    return found;
  };
  {
    // Every second entry; a floor that holds the whole journal.
    Journalled j;
    auto journal = j.journal();
    journal.snapshot_entries = 2;
    journal.snapshot_octets = 0;
    manannan::daemon::DagdaStore on_a_store(j.a.api());
    Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
    on_a.open();
    four_changes(on_a);
    manannan::daemon::DagdaStore plain_store(j.a.api());
    Zones plain(plain_store);
    plain.open();
    EXPECT_EQ(serials(plain, "snapshot/example.com./"), (std::set<std::uint64_t>{2, 4}));
    EXPECT_EQ(serials(plain, "snapshot-index/example.com./"), (std::set<std::uint64_t>{2, 4}));
    EXPECT_EQ(serials(plain, "journal/example.com./"), (std::set<std::uint64_t>{1, 2, 3, 4}));
  }
  {
    // Once an entry's octets are applied: after every entry.
    Journalled j;
    auto journal = j.journal();
    journal.snapshot_octets = 1;
    manannan::daemon::DagdaStore on_a_store(j.a.api());
    Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
    on_a.open();
    four_changes(on_a);
    manannan::daemon::DagdaStore plain_store(j.a.api());
    Zones plain(plain_store);
    plain.open();
    EXPECT_EQ(serials(plain, "snapshot/example.com./"), (std::set<std::uint64_t>{1, 2, 3, 4}));
  }
  {
    // No floor: nothing is kept below the newest snapshot.
    Journalled j;
    auto journal = j.journal();
    journal.snapshot_entries = 2;
    journal.snapshot_octets = 0;
    journal.journal_octets = 0;
    manannan::daemon::DagdaStore on_a_store(j.a.api());
    Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
    on_a.open();
    on_a.put_zone("example.com", example);
    on_a.put_record_set("example.com", www);
    on_a.put_record_set("example.com", mail);
    manannan::daemon::DagdaStore plain_store(j.a.api());
    Zones plain(plain_store);
    plain.open();
    plain.write_values({{"damage/example.com./00000000000000000001", std::string("1")}, {"damage/example.com./00000000000000000004", std::string("1")}});
    on_a.put_record_set("example.com", ftp);
    EXPECT_EQ(serials(plain, "snapshot/example.com./"), (std::set<std::uint64_t>{4}));
    EXPECT_EQ(serials(plain, "snapshot-index/example.com./"), (std::set<std::uint64_t>{4}));
    EXPECT_EQ(serials(plain, "journal/example.com./"), (std::set<std::uint64_t>{4}));
    EXPECT_EQ(serials(plain, "damage/example.com./"), (std::set<std::uint64_t>{4}));
    manannan::daemon::DagdaStore fresh_store(j.b.api());
    Zones fresh(fresh_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
    fresh.open();
    EXPECT_TRUE(dagda::test::wait_until([&] {
      fresh.converge();
      return fresh.settle_pending().empty() && j.served(fresh) == 4u;
    }));
    const auto served = fresh.load();
    EXPECT_EQ(ask(served, "www.example.com.", rr_type::a).answers.size(), 1u);
    EXPECT_EQ(ask(served, "ftp.example.com.", rr_type::a).answers.size(), 1u);
  }
  {
    // A depth of two (Knot's journal-max-depth): IXFR answers from serial 2,
    // built from the snapshot there; below it, nothing is kept.
    Journalled j;
    auto journal = j.journal();
    journal.snapshot_entries = 1;
    journal.snapshot_octets = 0;
    journal.journal_depth = 2;
    manannan::daemon::DagdaStore on_a_store(j.a.api());
    Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
    on_a.open();
    four_changes(on_a);
    manannan::daemon::DagdaStore plain_store(j.a.api());
    Zones plain(plain_store);
    plain.open();
    EXPECT_EQ(serials(plain, "snapshot/example.com./"), (std::set<std::uint64_t>{2, 3, 4}));
    EXPECT_EQ(serials(plain, "journal/example.com./"), (std::set<std::uint64_t>{2, 3, 4}));
  }
}

// An entry brought back late: the one the agreed serial names is kept, since the zone cannot be built without it;
// one a snapshot has by now goes; one nobody numbered is the operator's.
TEST(Immutable, ALateEntryGoesByTheAgreedSerial) {
  using manannan::daemon::LateVerdict;
  Journalled j;
  auto journal = j.journal();
  journal.snapshot_entries = 1;
  journal.snapshot_octets = 0;
  journal.journal_depth = 2;
  manannan::daemon::DagdaStore store(j.a.api());
  Zones zones(store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
  zones.open();
  // The second zone's name holds a "/" (RFC 2317).
  for (const std::string zone : {"example.com.", "0/25.2.0.192.in-addr.arpa."}) {
    zones.put_zone(zone, example);
    for (const char* address : {"192.0.2.1", "192.0.2.2", "192.0.2.3"}) zones.put_record_set(zone, RecordSet{"www." + zone, "A", 60, {address}});
    const auto head = *j.agreed.value("zone-serial/" + zone);
    const std::string serial = std::to_string(std::stoull(head));
    const std::string named = "journal/" + zone + "/" + std::string(20 - serial.size(), '0') + serial + "/";
    const std::string other(64, 'a');
    EXPECT_EQ(zones.late_entry(named + head.substr(head.find(' ') + 1) + "/000000"), LateVerdict::keep) << zone;
    EXPECT_EQ(zones.late_entry(named + other + "/000000"), LateVerdict::ask) << zone;
    EXPECT_EQ(zones.late_entry("journal/" + zone + "/00000000000000000001/" + other + "/000000"), LateVerdict::drop) << zone;
  }
  EXPECT_EQ(zones.late_entry("journal/"), LateVerdict::ask);
}

// Decision 100: a node whose chain is not whole (an entry not here, or gone)
// goes on serving the state it built, whole; it never serves part of the
// chain, nor the store's older keys.
TEST(Immutable, AStalledApplyCannotMixStates) {
  Journalled j;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_b.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  EXPECT_TRUE(dagda::test::wait_until([&] {
    on_b.converge();
    return on_b.settle_pending().empty() && j.served(on_b) == 2u;
  }));
  on_a.put_record_set("example.com", mail);
  on_a.put_record_set("example.com", ftp);
  // Entry 3 gone from the store: b cannot build 4.
  manannan::daemon::DagdaStore plain_store(j.a.api());
  Zones plain(plain_store);
  plain.open();
  std::map<std::string, std::optional<std::string>> gone;
  for (const auto& [key, value] : plain.values("journal/example.com./00000000000000000003/", Zones::Bound{})) gone[key] = std::nullopt;
  ASSERT_FALSE(gone.empty());
  plain.write_values(gone);
  EXPECT_TRUE(dagda::test::wait_until([&] {
    on_b.converge();
    return Journalled::entries(on_b).size() == 3u;
  }));
  EXPECT_FALSE(on_b.settle_pending().empty());
  const auto snapshot = on_b.load();
  EXPECT_EQ(serial_of(snapshot, "example.com."), 2u);
  EXPECT_EQ(ask(snapshot, "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_TRUE(ask(snapshot, "mail.example.com.", rr_type::a).answers.empty());
  EXPECT_TRUE(ask(snapshot, "ftp.example.com.", rr_type::a).answers.empty());
  EXPECT_EQ(j.served(on_a), 4u);
  // A node that has built nothing of it serves none of it, and says which
  // zone and why: in its settle lines (logged at WARN) and its status.
  manannan::daemon::DagdaStore fresh_store(j.b.api());
  Zones fresh(fresh_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  fresh.open();
  const auto lines = fresh.settle_pending();
  ASSERT_EQ(lines.size(), 1u);
  EXPECT_TRUE(lines[0].starts_with("the zone example.com. is not served here")) << lines[0];
  EXPECT_EQ(fresh.unbuilt().count("example.com."), 1u);
  EXPECT_TRUE(fresh.load().origins.empty());
}

// A zone the cluster has and this node cannot build yet is not told as absent
// by the admin API: every read and write of it is refused, 503 by name.
TEST(Immutable, TheAdminSaysAZoneNotBuiltHereIsNotReadyNeverAbsent) {
  Journalled j;
  manannan::daemon::DagdaStore whole_store(j.a.api());
  Zones whole(whole_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  whole.open();
  whole.put_zone("example.com", example);
  whole.put_record_set("example.com", www);
  whole.put_record_set("example.com", mail);
  // Entry 2 gone from the store: a node starting now cannot build 3.
  std::map<std::string, std::optional<std::string>> gone;
  for (const auto& [key, value] : whole.values("journal/example.com./00000000000000000002/", Zones::Bound{})) gone[key] = std::nullopt;
  ASSERT_FALSE(gone.empty());
  whole.write_values(gone);
  manannan::daemon::DagdaStore fresh_store(j.a.api());
  Zones fresh(fresh_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  fresh.open();
  fresh.settle_pending();
  ASSERT_EQ(fresh.unbuilt().count("example.com."), 1u);

  manannan::daemon::DagdaStore log_store(j.a.api());
  manannan::daemon::AdminLog log(log_store);
  log.open();
  manannan::test::CountingEntropy entropy;
  manannan::admin::NodeSources sources;
  sources.bindings = [] { return manannan::daemon::Bindings{}; };
  manannan::admin::StoreBackend backend(fresh, log, j.hashes.sha256, entropy, std::move(sources));
  const auto told = [](const std::function<void()>& call) -> std::string {
    try {
      call();
    } catch (const manannan::admin::ApiError& error) {
      return std::to_string(error.status()) + " " + error.code();
    } catch (const std::exception& error) {
      return error.what();
    }
    return "answered";
  };
  const manannan::admin::Batch batch{backend.new_id(), "example.com.", "", {{manannan::admin::Action::create, ftp}}, "lugh:e", 1};
  EXPECT_EQ(told([&] { backend.zone("example.com"); }), "503 not_built");
  EXPECT_EQ(told([&] { backend.dnssec("example.com"); }), "503 not_built");
  EXPECT_EQ(told([&] { backend.batch("example.com", batch.id); }), "503 not_built");
  EXPECT_EQ(told([&] { backend.create_zone("example.com", example); }), "503 not_built");
  EXPECT_EQ(told([&] { backend.put_zone("example.com", example, 1); }), "503 not_built");
  EXPECT_EQ(told([&] { backend.remove_zone("example.com", 1); }), "503 not_built");
  EXPECT_EQ(told([&] { backend.submit(batch, manannan::admin::Resolved{{ftp}, {}}, 1); }), "503 not_built");
  // One the cluster does not have is still absent.
  EXPECT_FALSE(backend.zone("example.net"));
}

// Decision 100, condition 2: a snapshot whose parts do not hash to its name is
// passed over for the one before it and the entries above; once the chain
// proves its content, it is written again under its name.
TEST(Immutable, ADamagedSnapshotIsPassedOverAndRebuilt) {
  Journalled j;
  auto journal = j.journal();
  journal.snapshot_entries = 1;  // a snapshot after every entry
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  on_a.put_record_set("example.com", mail);
  on_a.put_record_set("example.com", ftp);
  ASSERT_EQ(j.agreed_serial(), 4u);
  manannan::daemon::DagdaStore plain_store(j.a.api());
  Zones plain(plain_store);
  plain.open();
  const auto head_snapshot = plain.values("snapshot/example.com./00000000000000000004/", Zones::Bound{});
  ASSERT_EQ(head_snapshot.size(), 1u);
  ASSERT_EQ(plain.values("snapshot/example.com./00000000000000000003/", Zones::Bound{}).size(), 1u);
  plain.write_values({{head_snapshot.begin()->first, std::string("damaged")}});
  // A node that has built nothing builds 4 from 3's snapshot and entry 4.
  manannan::daemon::DagdaStore fresh_store(j.b.api());
  Zones fresh(fresh_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
  fresh.open();
  EXPECT_TRUE(dagda::test::wait_until([&] {
    fresh.converge();
    return fresh.settle_pending().empty() && j.served(fresh) == 4u;
  }));
  const auto snapshot = fresh.load();
  EXPECT_EQ(ask(snapshot, "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, "mail.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, "ftp.example.com.", rr_type::a).answers.size(), 1u);
  // Written again as it was, so no longer damaged.
  EXPECT_EQ(fresh.values("snapshot/example.com./00000000000000000004/", Zones::Bound{}), head_snapshot);
  EXPECT_TRUE(fresh.damaged().empty());
}

// Decision 100, condition 2: an entry on the agreed chain whose parts do not
// hash to its name is never served. A node goes on serving the state it built
// below it, and one that built nothing serves none of the zone; both name the
// damaged entry.
TEST(Immutable, ADamagedEntryIsNeverServed) {
  Journalled j;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_b.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  on_a.put_record_set("example.com", mail);
  EXPECT_TRUE(dagda::test::wait_until([&] {
    on_b.converge();
    return on_b.settle_pending().empty() && j.served(on_b) == 3u;
  }));
  on_a.put_record_set("example.com", ftp);
  ASSERT_EQ(j.agreed_serial(), 4u);
  manannan::daemon::DagdaStore plain_store(j.a.api());
  Zones plain(plain_store);
  plain.open();
  const auto entry = plain.values("journal/example.com./00000000000000000004/", Zones::Bound{});
  ASSERT_EQ(entry.size(), 1u);
  plain.write_values({{entry.begin()->first, std::string("damaged")}});
  const std::string damaged_key = entry.begin()->first.substr(0, entry.begin()->first.rfind('/') + 1);
  // B looks only once it holds the damaged entry: the whole one, had it come
  // first, B would have built and gone on serving.
  manannan::daemon::DagdaStore plain_b_store(j.b.api());
  Zones plain_b(plain_b_store);
  plain_b.open();
  ASSERT_TRUE(dagda::test::wait_until([&] {
    plain_b.converge();
    const auto held = plain_b.values(entry.begin()->first, Zones::Bound{});
    return held.size() == 1 && held.begin()->second == "damaged";
  }));
  EXPECT_TRUE(dagda::test::wait_until([&] {
    on_b.converge();
    return !on_b.settle_pending().empty() && on_b.damaged().count("example.com.");
  }));
  EXPECT_EQ(on_b.damaged().at("example.com."), std::set<std::string>{damaged_key});
  const auto served = on_b.load();
  EXPECT_EQ(serial_of(served, "example.com."), 3u);
  EXPECT_EQ(ask(served, "mail.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_TRUE(ask(served, "ftp.example.com.", rr_type::a).answers.empty());
  manannan::daemon::DagdaStore fresh_store(j.b.api());
  Zones fresh(fresh_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  fresh.open();
  const auto lines = fresh.settle_pending();
  ASSERT_EQ(lines.size(), 1u);
  EXPECT_TRUE(lines[0].starts_with("the zone example.com. is not served here")) << lines[0];
  EXPECT_TRUE(fresh.load().origins.empty());
  EXPECT_EQ(fresh.damaged().at("example.com."), std::set<std::string>{damaged_key});
  // No node here built 4, so none snapshots past it: still hidden, still named.
  on_b.converge();
  on_b.settle_pending();
  EXPECT_TRUE(plain.values("snapshot/example.com./00000000000000000004/", Zones::Bound{}).empty());
  const auto again = fresh.settle_pending();
  ASSERT_EQ(again.size(), 1u);
  EXPECT_TRUE(again[0].starts_with("the zone example.com. is not served here")) << again[0];
  EXPECT_TRUE(fresh.load().origins.empty());
}

// A node that built through a damaged entry snapshots its state after it, so
// a node building afresh serves the head without the damaged entry.
TEST(Immutable, ANodeThatBuiltADamagedEntrySnapshotsPastIt) {
  Journalled j;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  on_a.put_record_set("example.com", mail);
  on_a.put_record_set("example.com", ftp);
  ASSERT_EQ(j.agreed_serial(), 4u);
  ASSERT_EQ(j.served(on_a), 4u);
  manannan::daemon::DagdaStore plain_store(j.a.api());
  Zones plain(plain_store);
  plain.open();
  const auto entry = plain.values("journal/example.com./00000000000000000004/", Zones::Bound{});
  ASSERT_EQ(entry.size(), 1u);
  plain.write_values({{entry.begin()->first, std::string("damaged")}});
  const std::string damaged_key = entry.begin()->first.substr(0, entry.begin()->first.rfind('/') + 1);
  manannan::daemon::DagdaStore fresh_store(j.b.api());
  Zones fresh(fresh_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  fresh.open();
  EXPECT_TRUE(dagda::test::wait_until([&] {
    fresh.converge();
    return !fresh.settle_pending().empty() && fresh.damaged().count("example.com.");
  }));
  EXPECT_TRUE(fresh.load().origins.empty());
  // A, which built 4, sees the damage named and snapshots past it.
  EXPECT_TRUE(dagda::test::wait_until([&] {
    on_a.converge();
    return on_a.settle_pending().empty() && !plain.values("snapshot/example.com./00000000000000000004/", Zones::Bound{}).empty();
  }));
  EXPECT_TRUE(dagda::test::wait_until([&] {
    fresh.converge();
    return fresh.settle_pending().empty() && j.served(fresh) == 4u;
  }));
  const auto served = fresh.load();
  EXPECT_EQ(ask(served, "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(served, "mail.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(served, "ftp.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(fresh.damaged().at("example.com."), std::set<std::string>{damaged_key});
}

// IXFR's versions (Decision 109): the zone as it stood at each serial on the
// chain from the applied entry, within the journal's depth, built from the
// journal; none above the applied entry or past the depth. A set bound to
// nodes keeps a version the serial's alone: a transfer serves what the
// materialiser stored, not live state (Decision 121); only signing does not.
TEST(Zones, BuildsAVersionOfAZoneFromItsJournalForIxfr) {
  Journalled j;
  Journal journal = j.journal();
  journal.journal_depth = 2;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
  zones.open();
  zones.put_zone("example.com", example);                           // 1
  zones.put_record_set("example.com", www);                         // 2
  zones.put_record_set("example.com", mail);                        // 3
  zones.remove_record_set("example.com", "www.example.com.", "A");  // 4
  const auto keys = [](const std::optional<manannan::daemon::ZoneVersion>& version) {
    std::set<std::string> found;
    if (version)
      for (const auto& stored : version->registers) found.insert(stored.key);
    return found;
  };
  const auto two = zones.version("example.com", 2);
  ASSERT_TRUE(two);
  EXPECT_TRUE(two->fixed);
  EXPECT_EQ(keys(two), (std::set<std::string>{"applied/example.com.", "rrset/example.com./www.example.com./A", "serial/example.com.", "zone/example.com."}));
  const auto built = build_snapshot(two->registers);
  EXPECT_EQ(serial_of(built, "example.com."), 2u);
  EXPECT_EQ(ask(built, "www.example.com.", rr_type::a).answers.size(), 1u);
  const auto four = zones.version("example.com", 4);
  ASSERT_TRUE(four);
  EXPECT_EQ(keys(four), (std::set<std::string>{"applied/example.com.", "rrset/example.com./mail.example.com./A", "serial/example.com.", "zone/example.com."}));
  EXPECT_EQ(serial_of(build_snapshot(four->registers), "example.com."), 4u);
  // Above the applied entry, not on the chain, or past two changes back: none.
  EXPECT_FALSE(zones.version("example.com", 5));
  EXPECT_FALSE(zones.version("example.com", 0));
  EXPECT_FALSE(zones.version("example.com", 1));
  EXPECT_FALSE(zones.version("example.net", 1));
  // A set bound to a node: a transfer serves what was stored for it, so the serial names it.
  zones.put_record_set("example.com", RecordSet{"node.example.com.", "A", 60, {}, {std::string(32, 'b')}});
  const auto five = zones.version("example.com", 5);
  ASSERT_TRUE(five);
  EXPECT_TRUE(five->fixed);
  EXPECT_TRUE(zones.version("example.com", 4)->fixed);
}

// Decision 121 (Decision 117 S1): the materialiser. Each DNS node's pass
// stores what a journalled zone's bound and service sets resolve to, so a
// transfer serves the stored value at the served serial, not live state.
namespace {

const std::string bound_node(32, 'b');
const RecordSet bound{"node.example.com.", "A", 60, {}, {bound_node}};

// What node b answers with, seen from `wall`: active, on a public path, observed now, at 192.0.2.<last>.
Bindings bound_to(int last, const dannan::test::SteppedWall& wall) {
  Bindings bindings;
  bindings.now_ns = static_cast<std::int64_t>(wall.unix_ms()) * 1000000;
  bindings.nodes[bound_node] = NodeView{"192.0.2." + std::to_string(last), "", bindings.now_ns, true, true};
  return bindings;
}

// The zone as a transfer serves it: built from the stored registers at the served serial.
Snapshot stored_build(Zones& zones) {
  const auto version = zones.version("example.com", zones.served_serial("example.com").value_or(0));
  EXPECT_TRUE(version);
  Bindings from_store;
  from_store.from_store = true;
  return build_snapshot(version ? version->registers : std::vector<StoredRegister>{}, from_store);
}

// The addresses `snapshot` answers at node.example.com.
std::set<std::string> addresses(const Snapshot& snapshot) {
  std::set<std::string> found;
  for (const auto& record : ask(snapshot, "node.example.com.", rr_type::a).answers)
    found.insert(std::to_string(record.rdata[0]) + "." + std::to_string(record.rdata[1]) + "." + std::to_string(record.rdata[2]) + "." +
                 std::to_string(record.rdata[3]));
  return found;
}

constexpr std::chrono::seconds interval{60};

// Whether `zones`, settling, comes to serve `serial`: another node's writes
// reach it through the cluster in their own time. A bounded real-time wait
// for loopback delivery, not a timing: nothing is asserted on how long it takes.
bool serves(Zones& zones, std::uint64_t serial, const dannan::test::SteppedWall& wall) {
  return dagda::test::wait_until([&] {
    zones.settle("example.com");
    zones.load(bound_to(7, wall));
    return zones.served_serial("example.com") == serial;
  });
}

}  // namespace

TEST(Materialise, AJournalOffZoneKeepsItsStoredFormByteForByte) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  dannan::test::SteppedWall wall{1700000000000};
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", bound);
  const std::string key = "rrset/example.com./node.example.com./A";
  const std::string today = zones.values("rrset/", Zones::Bound{}).at(key);
  for (int pass = 0; pass < 3; ++pass) zones.materialise(bound_to(7, wall), time.now(), interval);
  EXPECT_EQ(zones.values("rrset/", Zones::Bound{}).at(key), today);
  EXPECT_EQ(zones.materialised_writes(), 0u);
  // The wire form of a set that never resolved is version 1, as before.
  EXPECT_EQ(manannan::daemon::encode_record_set_wire("example.com.", bound).substr(0, 3), std::string("\0W\1", 3));
}

TEST(Materialise, EncodesWhatASetResolvedToAndItsServiceHosts) {
  RecordSet set = bound;
  set.resolved = std::vector<std::string>{"192.0.2.7"};
  EXPECT_EQ(decode_record_set(set.owner, set.type, encode_record_set(set)), set);
  const std::string wire = manannan::daemon::encode_record_set_wire("example.com.", set);
  EXPECT_EQ(wire.substr(0, 3), std::string("\0W\2", 3));
  EXPECT_EQ(decode_record_set(set.owner, set.type, wire), set);
  RecordSet srv{"_sip._udp.example.com.", "SRV", 60, {}};
  srv.service = ServiceBinding{"sip", true, 5060, 10, 5};
  srv.resolved = std::vector<std::string>{"10 5 5060 bbbbbbbbbbbb._sip._udp.example.com."};
  srv.hosts = {"bbbbbbbbbbbb._sip._udp.example.com. A 192.0.2.7"};
  EXPECT_EQ(decode_record_set(srv.owner, srv.type, encode_record_set(srv)), srv);
  EXPECT_EQ(decode_record_set(srv.owner, srv.type, manannan::daemon::encode_record_set_wire("example.com.", srv)), srv);
  // Resolved to nothing is not the same as never resolved.
  set.resolved = std::vector<std::string>{};
  EXPECT_EQ(decode_record_set(set.owner, set.type, encode_record_set(set)), set);
}

TEST(Materialise, WritesASetOnlyAfterTwoPassesAgreeAndTransfersServeIt) {
  Journalled j;
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", bound);
  // An internal set is not transferred, so never materialised.
  RecordSet inside{"inside.example.com.", "A", 60, {}, {bound_node}};
  inside.internal = true;
  zones.put_record_set("example.com", inside);
  const auto before = *zones.served_serial("example.com");
  // Never resolved: queries answer live, a transfer leaves it out and names it.
  EXPECT_EQ(addresses(zones.load(bound_to(7, j.wall))), std::set<std::string>{"192.0.2.7"});
  EXPECT_TRUE(addresses(stored_build(zones)).empty());
  EXPECT_EQ(stored_build(zones).unresolved.size(), 1u);
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  EXPECT_EQ(*zones.served_serial("example.com"), before);
  EXPECT_EQ(zones.materialised_writes(), 0u);
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  EXPECT_EQ(*zones.served_serial("example.com"), before + 1);
  EXPECT_EQ(zones.materialised_writes(), 1u);
  EXPECT_EQ(addresses(stored_build(zones)), std::set<std::string>{"192.0.2.7"});
  EXPECT_TRUE(stored_build(zones).unresolved.empty());
  EXPECT_FALSE(decode_record_set(inside.owner, inside.type, zones.values("rrset/", Zones::Bound{}).at("rrset/example.com./inside.example.com./A")).resolved);
  // Live state moves; the stored value does not until a pass writes it.
  EXPECT_EQ(addresses(zones.load(bound_to(8, j.wall))), std::set<std::string>{"192.0.2.8"});
  EXPECT_EQ(addresses(stored_build(zones)), std::set<std::string>{"192.0.2.7"});
  // Nothing to do when the stored value is the resolution.
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  EXPECT_EQ(*zones.served_serial("example.com"), before + 1);
}

// A service's set is stored as its members answer, with each member's host
// beside an SRV; one that no node offers is stored as resolving to nothing,
// which is not the same as never resolved.
TEST(Materialise, StoresAServiceSetWithItsHostsAndOneNoNodeOffersAsNothing) {
  Journalled j;
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  RecordSet web{"_web._tcp.example.com.", "SRV", 60, {}};
  web.service = ServiceBinding{"web", true, 443, 10, 5};
  zones.put_record_set("example.com", web);
  RecordSet none{"none.example.com.", "A", 60, {}};
  none.service = ServiceBinding{"absent"};
  zones.put_record_set("example.com", none);
  auto bindings = bound_to(7, j.wall);
  bindings.nodes[bound_node].adverts = {{"web", ""}};
  zones.materialise(bindings, time.now(), interval);
  zones.materialise(bindings, time.now(), interval);
  const auto values = zones.values("rrset/", Zones::Bound{});
  const auto stored = decode_record_set(web.owner, web.type, values.at("rrset/example.com./_web._tcp.example.com./SRV"));
  EXPECT_EQ(stored.resolved, std::optional<std::vector<std::string>>(std::vector<std::string>{"10 5 443 bbbbbbbbbbbb._web._tcp.example.com."}));
  EXPECT_EQ(stored.hosts, std::vector<std::string>{"bbbbbbbbbbbb._web._tcp.example.com. A 192.0.2.7"});
  const auto empty = decode_record_set(none.owner, none.type, values.at("rrset/example.com./none.example.com./A"));
  EXPECT_EQ(empty.resolved, std::optional<std::vector<std::string>>(std::vector<std::string>{}));
  // One write for each set: the service set and the one stored as nothing.
  EXPECT_EQ(zones.materialised_writes(), 2u);
}

TEST(Materialise, TwoNodesWhoseViewsDisagreeWriteOnceAnIntervalAndARestoreIsCounted) {
  Journalled j;
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_b.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", bound);
  const auto pass = [&](Zones& zones, int last) {
    zones.load(bound_to(last, j.wall));
    zones.materialise(bound_to(last, j.wall), time.now(), interval);
  };
  pass(on_a, 7);
  pass(on_a, 7);
  ASSERT_EQ(on_a.materialised_writes(), 1u);
  const auto first = *on_a.served_serial("example.com");
  ASSERT_TRUE(serves(on_b, first, j.wall));
  // b sees .8: within the interval of the write it saw, nothing, however many passes.
  for (int i = 0; i < 4; ++i) pass(on_b, 8);
  EXPECT_EQ(on_b.materialised_writes(), 0u);
  EXPECT_EQ(*on_b.served_serial("example.com"), first);
  time.advance(interval);
  pass(on_b, 8);
  EXPECT_EQ(on_b.materialised_writes(), 1u);
  EXPECT_EQ(on_b.materialised_restores(), 0u);
  EXPECT_EQ(*on_b.served_serial("example.com"), first + 1);
  ASSERT_TRUE(serves(on_a, first + 1, j.wall));
  // a sees .7 again: held for an interval from the write it saw, then written back, and counted as a restore.
  for (int i = 0; i < 4; ++i) pass(on_a, 7);
  EXPECT_EQ(on_a.materialised_writes(), 1u);
  time.advance(interval);
  pass(on_a, 7);
  EXPECT_EQ(on_a.materialised_writes(), 2u);
  EXPECT_EQ(on_a.materialised_restores(), 1u);
  EXPECT_EQ(*on_a.served_serial("example.com"), first + 2);
}

TEST(Materialise, TwoNodesPassingAtOnceWriteOnce) {
  Journalled j;
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_b.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", bound);
  on_a.load(bound_to(7, j.wall));
  const auto before = *on_a.served_serial("example.com");
  ASSERT_TRUE(serves(on_b, before, j.wall));
  on_a.materialise(bound_to(7, j.wall), time.now(), interval);
  on_b.materialise(bound_to(7, j.wall), time.now(), interval);
  // Both agree twice; a commits first, and b, decided again, finds the value there.
  on_a.materialise(bound_to(7, j.wall), time.now(), interval);
  on_b.materialise(bound_to(7, j.wall), time.now(), interval);
  EXPECT_EQ(on_a.materialised_writes() + on_b.materialised_writes(), 1u);
  EXPECT_TRUE(serves(on_b, before + 1, j.wall));
  EXPECT_EQ(addresses(stored_build(on_b)), std::set<std::string>{"192.0.2.7"});
}

TEST(Materialise, AnExpiredSetStaysInTransfersUntilAPassRemovesItWhichMovesTheSerial) {
  Journalled j;
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  const std::int64_t expires = (static_cast<std::int64_t>(j.wall.unix_ms()) + 1000) * 1000000;
  const std::string value = encode_record_set(www);
  zones.change("example.com", "a lease", [&](const std::optional<StoredRegister>&, const Zones::Bound&) {
    return std::optional(
        manannan::daemon::ZoneChange{.ops = {dagda::heads::RegisterOp::put(www_key, std::vector<std::uint8_t>(value.begin(), value.end()), {}, expires)}});
  });
  const auto before = *zones.served_serial("example.com");
  j.wall.advance(std::chrono::seconds(2));
  // Queries stop answering at the expiry; the stored content, and the serial, keep it.
  EXPECT_TRUE(ask(zones.load(), "www.example.com.", rr_type::a).answers.empty());
  EXPECT_EQ(ask(stored_build(zones), "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(*zones.served_serial("example.com"), before);
  // The pass removes it, nothing else in the zone changing, and the serial moves.
  zones.materialise(Bindings{}, time.now(), interval);
  EXPECT_EQ(zones.expired_removed(), 1u);
  EXPECT_EQ(*zones.served_serial("example.com"), before + 1);
  EXPECT_TRUE(ask(stored_build(zones), "www.example.com.", rr_type::a).answers.empty());
}

// Decision 122: a materialise write keeps the register's stamp, so the
// conflict order (a CNAME and other data at one name: the later change wins)
// is what it was; the zone's stamp and serial still move. Here the CNAME is
// the later change, and keeps answering, live and in transfers.
TEST(Materialise, AWriteKeepsTheConflictOrderWithTheCnameLaterDecision122) {
  Journalled j;
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", bound);
  zones.put_record_set("example.com", RecordSet{"node.example.com.", "CNAME", 60, {"web.example.net."}});
  const auto cname_answers = [](const Snapshot& snapshot) {
    const auto answers = ask(snapshot, "node.example.com.", rr_type::a).answers;
    return !answers.empty() && answers.front().type == rr_type::cname;
  };
  ASSERT_TRUE(cname_answers(zones.load(bound_to(7, j.wall))));
  const auto before = *zones.served_serial("example.com");
  const auto stamp = zones.zone("example.com")->stamp;
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  ASSERT_EQ(zones.materialised_writes(), 1u);
  EXPECT_EQ(*zones.served_serial("example.com"), before + 1);
  EXPECT_GT(zones.zone("example.com")->stamp, stamp);
  EXPECT_TRUE(cname_answers(zones.load(bound_to(7, j.wall))));
  EXPECT_TRUE(cname_answers(stored_build(zones)));
}

// Decision 122, the other way round (a guard): a bound set later than the
// CNAME keeps winning after the pass writes it.
TEST(Materialise, AWriteKeepsTheConflictOrderWithTheBoundSetsLaterDecision122) {
  Journalled j;
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", RecordSet{"node.example.com.", "CNAME", 60, {"web.example.net."}});
  zones.put_record_set("example.com", bound);
  ASSERT_EQ(addresses(zones.load(bound_to(7, j.wall))), std::set<std::string>{"192.0.2.7"});
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  ASSERT_EQ(zones.materialised_writes(), 1u);
  EXPECT_EQ(addresses(zones.load(bound_to(7, j.wall))), std::set<std::string>{"192.0.2.7"});
  EXPECT_EQ(addresses(stored_build(zones)), std::set<std::string>{"192.0.2.7"});
}

// Decision 122, condition 1: a set due whose register is gone by the time
// the change is decided (here another node removed it, so the first try was
// overtaken) is not written, so no stamp is ever made for it, and is counted.
TEST(Materialise, ASetGoneByTheDecisionIsNotWrittenAndIsCountedDecision122) {
  Journalled j;
  j.accepts = false;
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_b.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", bound);
  on_a.load(bound_to(7, j.wall));
  const auto before = *on_a.served_serial("example.com");
  ASSERT_TRUE(serves(on_b, before, j.wall));
  on_b.materialise(bound_to(7, j.wall), time.now(), interval);
  // A second reader on b waits for a's removal to reach b's store, so b's
  // decision finds the register gone whatever the replication's pace.
  manannan::daemon::DagdaStore probe_store(j.b.api());
  Zones probe(probe_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  probe.open();
  j.agreed.before_change = [&] {
    on_a.remove_record_set("example.com", "node.example.com.", "A");
    EXPECT_TRUE(serves(probe, before + 1, j.wall));
  };
  on_b.materialise(bound_to(7, j.wall), time.now(), interval);
  EXPECT_EQ(on_b.materialised_writes(), 0u);
  EXPECT_EQ(on_b.materialised_absent(), 1u);
  EXPECT_EQ(*on_b.served_serial("example.com"), before + 1);  // a's removal alone
  EXPECT_EQ(on_b.values("rrset/", Zones::Bound{}).count("rrset/example.com./node.example.com./A"), 0u);
}

// Decision 122, condition 3: an entry holding an op this build does not know
// is refused by name, never passed over.
TEST(Immutable, AnEntryWithAnUnknownOpIsRefusedByNameDecision122) {
  Journalled j;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  on_a.put_record_set("example.com", mail);
  ASSERT_EQ(j.agreed_serial(), 3u);
  manannan::daemon::DagdaStore plain_store(j.a.api());
  Zones plain(plain_store);
  plain.open();
  const std::string at = "journal/example.com./00000000000000000003/";
  const auto entry = plain.values(at, Zones::Bound{});
  ASSERT_EQ(entry.size(), 1u);
  std::string body = entry.begin()->second;
  // Its last line, mail's put, made an op this build does not know; under its own digest, and agreed.
  body = body.substr(0, body.rfind("\nput ") + 1) + "frob 00\n";
  std::string digest;
  for (const auto octet : j.hashes.sha256.digest(std::vector<std::uint8_t>(body.begin(), body.end()))) {
    constexpr const char* digits = "0123456789abcdef";
    digest += digits[octet >> 4];
    digest += digits[octet & 15];
  }
  plain.write_values({{at + digest + "/000000", body}});
  j.agreed.change(
      "zone-serial/example.com.", [&](const std::optional<std::string>&) { return std::optional<std::string>("3 " + digest); }, std::chrono::seconds(1));
  manannan::daemon::DagdaStore fresh_store(j.b.api());
  Zones fresh(fresh_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  fresh.open();
  std::vector<std::string> lines;
  // A bounded wait for the entry to reach b through the cluster, not a timing.
  EXPECT_TRUE(dagda::test::wait_until([&] {
    fresh.converge();
    lines = fresh.settle_pending();
    return lines.size() == 1 && lines[0].find("unknown journal op frob") != std::string::npos;
  })) << (lines.empty() ? std::string() : lines[0]);
}

// The review of S1, point 5: a write is counted only by the node whose own
// call turned the agreed serial from the entry it decided at to its own.
// Both nodes decide the same change from the same entry; b's first round is
// not taken, a's pass lands between, and b's second round finds the
// identical entry agreed: whose it is cannot be told, so b counts it unknown.
TEST(Materialise, TheLoserOfARaceCountsNoWriteButAnUnknownOutcome) {
  Journalled j;
  j.accepts = false;
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_b.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", bound);
  on_a.load(bound_to(7, j.wall));
  const auto before = *on_a.served_serial("example.com");
  ASSERT_TRUE(serves(on_b, before, j.wall));
  on_a.materialise(bound_to(7, j.wall), time.now(), interval);
  on_b.materialise(bound_to(7, j.wall), time.now(), interval);
  j.agreed.rerun_next = true;
  j.agreed.between = [&] { on_a.materialise(bound_to(7, j.wall), time.now(), interval); };
  on_b.materialise(bound_to(7, j.wall), time.now(), interval);
  EXPECT_EQ(on_a.materialised_writes(), 1u);
  EXPECT_EQ(on_b.materialised_writes(), 0u);
  EXPECT_EQ(on_b.materialised_unknown(), 1u);
  EXPECT_EQ(*on_b.served_serial("example.com"), before + 1);
}

// Point 5: an outcome not known here is counted as such, never as a write:
// a retried round finding its own first round landed unseen, an agreement
// ending unknown that took effect, and one that may land yet.
TEST(Materialise, AnOutcomeNotKnownIsCountedAsSuchNeverAsAWrite) {
  const auto after = [](const std::function<void(manannan::test::FakeAgreedRegisters&)>& arm) {
    Journalled j;
    j.accepts = false;
    dannan::test::SteppedTime time;
    manannan::daemon::DagdaStore zones_store(j.a.api());
    Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    zones.open();
    zones.put_zone("example.com", example);
    zones.put_record_set("example.com", bound);
    zones.materialise(bound_to(7, j.wall), time.now(), interval);
    arm(j.agreed);
    zones.materialise(bound_to(7, j.wall), time.now(), interval);
    j.agreed.land();
    return std::pair(zones.materialised_writes(), zones.materialised_unknown());
  };
  const std::pair<std::uint64_t, std::uint64_t> unknown{0, 1};
  EXPECT_EQ(after([](auto& agreed) {
              agreed.rerun_next = true;
              agreed.first_lands = true;
            }),
            unknown);
  EXPECT_EQ(after([](auto& agreed) { agreed.unknown_next = true; }), unknown);
  EXPECT_EQ(after([](auto& agreed) { agreed.hold_next = true; }), unknown);
}

// Point 4: wire version 2 and the stamp-keeping op are read only by builds
// that advertise the journal; while any member does not, the pass writes
// nothing.
TEST(Materialise, NothingIsWrittenWhileAMemberDoesNotAdvertiseTheJournal) {
  Journalled j;
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", bound);
  const auto before = *zones.served_serial("example.com");
  j.every_member = false;
  for (int pass = 0; pass < 3; ++pass) zones.materialise(bound_to(7, j.wall), time.now(), interval);
  EXPECT_EQ(zones.materialised_writes(), 0u);
  EXPECT_EQ(*zones.served_serial("example.com"), before);
  EXPECT_FALSE(decode_record_set(bound.owner, bound.type, zones.values("rrset/", Zones::Bound{}).at("rrset/example.com./node.example.com./A")).resolved);
}

// Point 6 (a guard): the sets one pass writes in a zone are one change, one serial.
TEST(Materialise, SeveralSetsAreOneChange) {
  Journalled j;
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", bound);
  zones.put_record_set("example.com", RecordSet{"other.example.com.", "A", 60, {}, {bound_node}});
  const auto before = *zones.served_serial("example.com");
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  EXPECT_EQ(zones.materialised_writes(), 2u);
  EXPECT_EQ(*zones.served_serial("example.com"), before + 1);
  const auto stored = stored_build(zones);
  EXPECT_EQ(addresses(stored), std::set<std::string>{"192.0.2.7"});
  EXPECT_EQ(ask(stored, "other.example.com.", rr_type::a).answers.size(), 1u);
}

namespace {

// Removes example.com.'s journal entry at `serial` from what `api` holds.
void drop_entry(dagda::Context& api, std::uint64_t serial) {
  manannan::daemon::DagdaStore store(api);
  Zones plain(store);
  plain.open();
  std::string padded = std::to_string(serial);
  padded.insert(0, 20 - padded.size(), '0');
  std::map<std::string, std::optional<std::string>> gone;
  for (const auto& [key, value] : plain.values("journal/example.com./" + padded + "/", Zones::Bound{})) gone.emplace(key, std::nullopt);
  ASSERT_FALSE(gone.empty());
  plain.write_values(gone);
}

}  // namespace

// The second review of S1, point 1: a round that put the change to the
// cluster from the entry it was decided at lands unseen, and another node
// agrees its own change on top before the retried round reads the serial.
// On the chain to what is agreed, the change took effect: it is never
// decided again, and is counted unknown, never as nothing written.
TEST(Materialise, AWriteLandedUnseenAndBuiltOnIsCountedUnknownNeverNo) {
  Journalled j;
  j.accepts = false;
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  manannan::daemon::DagdaStore peer_store(j.a.api());
  Zones peer(peer_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  peer.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", bound);
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  const auto before = j.agreed_serial();
  j.agreed.rerun_next = true;
  j.agreed.first_lands = true;
  j.agreed.between = [&] { peer.put_record_set("example.com", www); };
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  EXPECT_EQ(zones.materialised_writes(), 0u);
  EXPECT_EQ(zones.materialised_unknown(), 1u);
  EXPECT_EQ(j.agreed_serial(), before + 2);
}

// Point 1, the admin API: a put, and a zone's creation, that landed unseen
// and were built on are not applied again: the serial rises once for each,
// and the zone just made is not refused as one that exists.
TEST(Zones, AChangeLandedUnseenAndBuiltOnIsNeverAppliedAgain) {
  {
    Journalled j;
    j.accepts = false;
    manannan::daemon::DagdaStore zones_store(j.a.api());
    Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    manannan::daemon::DagdaStore peer_store(j.a.api());
    Zones peer(peer_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    zones.open();
    peer.open();
    zones.put_zone("example.com", example);
    const auto before = j.agreed_serial();
    j.agreed.rerun_next = true;
    j.agreed.first_lands = true;
    j.agreed.between = [&] { peer.put_record_set("example.com", www); };
    zones.put_record_set("example.com", mail);
    EXPECT_EQ(j.agreed_serial(), before + 2);
  }
  {
    Journalled j;
    manannan::daemon::DagdaStore zones_store(j.a.api());
    Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    manannan::daemon::DagdaStore peer_store(j.a.api());
    Zones peer(peer_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    zones.open();
    peer.open();
    j.agreed.rerun_next = true;
    j.agreed.first_lands = true;
    j.agreed.between = [&] { peer.put_record_set("example.com", www); };
    EXPECT_NO_THROW(zones.create_zone("example.com", example));
    EXPECT_EQ(j.agreed_serial(), 2u);
  }
}

// Point 1: after a round that may have taken the change, the agreed serial
// is lost, or the chain to the one agreed cannot be read here: whether the
// change took effect cannot be told, so it is not decided again, and is
// counted unknown.
TEST(Materialise, AChangeWhoseLandingCannotBeReadIsCountedUnknown) {
  const auto after = [](const std::function<void(Journalled&, Zones&)>& between) {
    Journalled j;
    j.accepts = false;
    dannan::test::SteppedTime time;
    manannan::daemon::DagdaStore zones_store(j.a.api());
    Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    manannan::daemon::DagdaStore peer_store(j.a.api());
    Zones peer(peer_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    zones.open();
    peer.open();
    zones.put_zone("example.com", example);
    zones.put_record_set("example.com", bound);
    zones.materialise(bound_to(7, j.wall), time.now(), interval);
    j.agreed.rerun_next = true;
    j.agreed.first_lands = true;
    j.agreed.between = [&] { between(j, peer); };
    zones.materialise(bound_to(7, j.wall), time.now(), interval);
    return std::pair(zones.materialised_writes(), zones.materialised_unknown());
  };
  const std::pair<std::uint64_t, std::uint64_t> unknown{0, 1};
  EXPECT_EQ(after([](Journalled& j, Zones&) { j.agreed.lose(); }), unknown);
  EXPECT_EQ(after([](Journalled& j, Zones& peer) {
              peer.put_record_set("example.com", www);
              drop_entry(j.a.api(), j.agreed_serial());
            }),
            unknown);
}

// Point 2: what a pass knows is counted when its change throws: a set gone
// by the decision when the change is then refused, and a change agreed
// whose settling here then fails, as unknown.
TEST(Materialise, WhatIsKnownIsCountedWhenTheChangeThrows) {
  {
    Journalled j;
    j.accepts = false;
    dannan::test::SteppedTime time;
    manannan::daemon::DagdaStore zones_store(j.a.api());
    Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    manannan::daemon::DagdaStore remover_store(j.a.api());
    Zones remover(remover_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    zones.open();
    remover.open();
    zones.put_zone("example.com", example);
    zones.put_record_set("example.com", bound);
    zones.put_record_set("example.com", RecordSet{"other.example.com.", "A", 60, {}, {bound_node}});
    zones.materialise(bound_to(7, j.wall), time.now(), interval);
    j.agreed.before_change = [&] {
      remover.remove_record_set("example.com", "node.example.com.", "A");
      j.agreed.before_change = [&] { j.agreed.fail_next = true; };  // the retried decision's agreement is not taken
    };
    zones.materialise(bound_to(7, j.wall), time.now(), interval);
    EXPECT_EQ(zones.materialised_absent(), 1u);
    EXPECT_EQ(zones.materialised_writes(), 0u);
  }
  {
    Journalled j;
    dannan::test::SteppedTime time;
    manannan::daemon::DagdaStore zones_store(j.a.api());
    Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    zones.open();
    zones.put_zone("example.com", example);
    zones.put_record_set("example.com", bound);
    zones.materialise(bound_to(7, j.wall), time.now(), interval);
    const auto next = j.agreed_serial() + 1;
    // Agreed, and its entry gone from this node before it settles to it.
    j.agreed.before_change = [&] { drop_entry(j.a.api(), next); };
    zones.materialise(bound_to(7, j.wall), time.now(), interval);
    EXPECT_EQ(j.agreed_serial(), next);
    EXPECT_EQ(zones.materialised_writes(), 0u);
    EXPECT_EQ(zones.materialised_unknown(), 1u);
  }
}

// Point 3: a stamp-keeping put whose register is gone where its entry is
// applied is passed over, the set staying gone, and counted.
TEST(Zones, AKeepAppliedWhereItsRegisterIsGoneIsCounted) {
  Journalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", bound);
  const std::string value = zones.values("rrset/", Zones::Bound{}).at("rrset/example.com./node.example.com./A");
  const std::string gone = "rrset/example.com./gone.example.com./A";
  zones.change("example.com", "a kept set not held", [&](const std::optional<StoredRegister>&, const Zones::Bound&) {
    manannan::daemon::ZoneChange change;
    change.ops.push_back(dagda::heads::RegisterOp::put(gone, dagda::store::Bytes(value.begin(), value.end())));
    change.keep_stamp.insert(gone);
    return std::optional(change);
  });
  EXPECT_EQ(zones.keeps_absent(), 1u);
  EXPECT_EQ(zones.values("rrset/", Zones::Bound{}).count(gone), 0u);
  // Counted once, where the entry is applied to what is served: not again by
  // every build that passes it (an IXFR's version below the served serial).
  const auto kept_at = j.agreed_serial();
  zones.put_record_set("example.com", www);
  ASSERT_TRUE(zones.version("example.com", kept_at));
  ASSERT_TRUE(zones.version("example.com", kept_at));
  EXPECT_EQ(zones.keeps_absent(), 1u);
}

// A change whose outcome was not known, found on the chain to a later agreed
// serial, is made, however far below the snapshot that serial's build starts
// from it sits: it is never decided again.
TEST(Zones, AChangeLandedBelowTheNewestSnapshotIsNeverDecidedAgain) {
  Journalled j;
  j.accepts = false;
  auto journal = j.journal();
  journal.snapshot_entries = 2;
  journal.snapshot_octets = 0;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
  manannan::daemon::DagdaStore peer_store(j.a.api());
  Zones peer(peer_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
  zones.open();
  peer.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", ftp);
  const std::string key = "rrset/example.com./ftp.example.com./A";
  const std::string value = zones.values("rrset/", Zones::Bound{}).at(key);
  const auto ours = j.agreed_serial() + 1;
  j.agreed.unknown_next = true;
  // Before it is read back, others agree past a snapshot above it.
  j.agreed.before_read = [&] {
    peer.put_record_set("example.com", www);
    peer.put_record_set("example.com", mail);
  };
  int decided = 0;
  const auto made = zones.change("example.com", "a set written again", [&](const std::optional<StoredRegister>&, const Zones::Bound&) {
    ++decided;
    manannan::daemon::ZoneChange change;
    change.ops.push_back(dagda::heads::RegisterOp::put(key, dagda::store::Bytes(value.begin(), value.end())));
    return std::optional(change);
  });
  std::set<std::uint64_t> snapshots;
  for (const auto& [index, held] : zones.values("snapshot-index/example.com./", Zones::Bound{}))
    snapshots.insert(std::stoull(index.substr(index.rfind('/') + 1)));
  ASSERT_TRUE(snapshots.count(ours + 1)) << "no snapshot above the change";
  EXPECT_EQ(made, manannan::daemon::Made::unknown);
  EXPECT_EQ(decided, 1);
  EXPECT_EQ(j.agreed_serial(), ours + 2);
}

// A change that landed, its outcome not known, the agreed serial then lost and
// the zone reseeded elsewhere before the read-back: the seed is built from the
// newest chain, which holds it, so whether it took effect is not known. The
// walk reaches the seed, not an entry below it: never decided again.
TEST(Zones, AChangeLandedUnderASeedIsNeverDecidedAgain) {
  Journalled j;
  j.accepts = false;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", ftp);
  const std::string key = "rrset/example.com./ftp.example.com./A";
  const std::string value = zones.values("rrset/", Zones::Bound{}).at(key);
  const auto ours = j.agreed_serial() + 1;
  j.agreed.unknown_next = true;
  // Before it is read back, the agreed serial is lost and a node that never
  // served the zone reseeds it, past the newest chain, ours its head.
  manannan::daemon::DagdaStore peer_store(j.b.api());
  std::unique_ptr<Zones> peer;
  j.agreed.before_read = [&] {
    j.agreed.lose();
    peer = std::make_unique<Zones>(peer_store, std::chrono::seconds(30), std::function<void(const std::string&)>{}, std::function<bool()>{},
                                   Zones::default_tries, j.journal());
    peer->open();
    peer->put_record_set("example.com", mail);
  };
  int decided = 0;
  // Not known: thrown as MayYetBeAgreed, as a reseed's seed cannot say.
  EXPECT_THROW(zones.change("example.com", "a set written again",
                            [&](const std::optional<StoredRegister>&, const Zones::Bound&) {
                              ++decided;
                              manannan::daemon::ZoneChange change;
                              change.ops.push_back(dagda::heads::RegisterOp::put(key, dagda::store::Bytes(value.begin(), value.end())));
                              return std::optional(change);
                            }),
               manannan::daemon::MayYetBeAgreed);
  ASSERT_GT(j.agreed_serial(), ours) << "the zone was not reseeded past the change";
  EXPECT_EQ(decided, 1);
}

// The read-back of a change whose outcome was not known, refused: whether it
// took effect is not known, so it is counted unknown, not as a failure.
TEST(Materialise, AReadBackRefusedAfterAnOutcomeNotKnownIsCountedUnknown) {
  Journalled j;
  j.accepts = false;
  dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", bound);
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  j.agreed.unknown_next = true;
  j.agreed.fail_reads = 1;
  zones.materialise(bound_to(7, j.wall), time.now(), interval);
  EXPECT_EQ(zones.materialised_unknown(), 1u);
  EXPECT_EQ(zones.materialised_writes(), 0u);
}

// What follows an agreed change here (settling, what it writes outside the
// zone, the read-back of an outcome not known) has a window of its own: an
// agreement that takes all the time it is given leaves it Zones::landing_share
// of the change's span, not the floor.
TEST(Zones, WhatFollowsAnAgreementHasAWindowOfItsOwn) {
  Journalled j;
  j.accepts = false;
  dannan::test::SteppedTime time;
  auto journal = j.journal();
  journal.time = &time;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", ftp);
  const std::string key = "rrset/example.com./ftp.example.com./A";
  const std::string value = zones.values("rrset/", Zones::Bound{}).at(key);
  j.agreed.forget_waits();
  // The agreement takes every moment it is let wait.
  j.agreed.before_change = [&] { time.advance(j.agreed.longest()); };
  const auto span = std::chrono::seconds(30);  // the constructor's deadline: the agreement may take all of it
  const auto made = zones.change(
      "example.com", "a set written again",
      [&](const std::optional<StoredRegister>&, const Zones::Bound&) {
        manannan::daemon::ZoneChange change;
        change.ops.push_back(dagda::heads::RegisterOp::put(key, dagda::store::Bytes(value.begin(), value.end())));
        return std::optional(change);
      },
      time.now() + span);
  EXPECT_EQ(made, manannan::daemon::Made::yes);
  EXPECT_GE(j.agreed.last_read_wait(), std::chrono::duration_cast<std::chrono::milliseconds>(span) / Zones::landing_share);
}

// Every store call a change makes, at every call site, is given at most what
// is left of the change's bound, never the constructor's whole deadline: the
// store port's calls are recorded, each with its wait and the steady time it
// was made, through the real adapter. Red is shown by handing the commit of
// the journal entry's parts (the one that also puts journalled_prefix + zone)
// `_deadline` in place of `wait(bound)`: that commit then waits 30000ms
// against 3000ms left.
TEST(Zones, EveryStoreCallOfAChangeWaitsAtMostWhatIsLeftOfItsBound) {
  Journalled j;
  j.accepts = false;
  dannan::test::SteppedTime time;
  auto journal = j.journal();
  journal.time = &time;
  manannan::daemon::DagdaStore real(j.a.api());
  manannan::test::RecordingStore store(real, time);
  Zones zones(store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", ftp);
  const std::string key = "rrset/example.com./ftp.example.com./A";
  const std::string value = zones.values("rrset/", Zones::Bound{}).at(key);
  store.forget();
  // The agreement takes a second of the change's three: what follows it has less left.
  j.agreed.before_change = [&] { time.advance(std::chrono::seconds(1)); };
  const auto deadline = time.now() + std::chrono::seconds(3);
  const auto made = zones.change(
      "example.com", "a set written again",
      [&](const std::optional<StoredRegister>&, const Zones::Bound&) {
        manannan::daemon::ZoneChange change;
        change.ops.push_back(dagda::heads::RegisterOp::put(key, dagda::store::Bytes(value.begin(), value.end())));
        return std::optional(change);
      },
      deadline);
  EXPECT_EQ(made, manannan::daemon::Made::yes);
  const auto calls = store.calls();
  std::set<std::string> names;
  for (const auto& call : calls) {
    names.insert(call.name);
    ASSERT_TRUE(call.wait) << call.name << " waits on nothing inside a change";
    EXPECT_LE(*call.wait, std::chrono::duration_cast<std::chrono::milliseconds>(deadline - call.at)) << call.name;
    EXPECT_GE(*call.wait, std::chrono::milliseconds(1)) << call.name;
  }
  EXPECT_TRUE(names.contains("commit"));
  EXPECT_TRUE(names.contains("list") || names.contains("get"));
}

// Point 4: the pass's bound governs every agreement call of its change, not
// only the wait for a reseed: none is let wait past the interval; and no try
// begins past it. The pass's now and the journal's time are one clock, as
// node.cpp gives both.
TEST(Materialise, EveryCallOfThePassIsBoundedByItsInterval) {
  {
    Journalled j;
    j.accepts = false;
    dannan::test::SteppedTime time;
    auto journal = j.journal();
    journal.time = &time;
    manannan::daemon::DagdaStore zones_store(j.a.api());
    Zones zones(zones_store, std::chrono::minutes(5), {}, {}, Zones::default_tries, journal);
    zones.open();
    zones.put_zone("example.com", example);
    zones.put_record_set("example.com", bound);
    zones.materialise(bound_to(7, j.wall), time.now(), interval);
    j.agreed.forget_waits();
    zones.materialise(bound_to(7, j.wall), time.now(), interval);
    ASSERT_EQ(zones.materialised_writes(), 1u);
    EXPECT_GT(j.agreed.longest(), std::chrono::milliseconds(0));
    EXPECT_LE(j.agreed.longest(), interval);
  }
  {
    Journalled j;
    dannan::test::SteppedTime time;
    auto journal = j.journal();
    journal.time = &time;
    manannan::daemon::DagdaStore zones_store(j.a.api());
    Zones zones(zones_store, std::chrono::minutes(5), {}, {}, Zones::default_tries, journal);
    manannan::daemon::DagdaStore peer_store(j.a.api());
    Zones peer(peer_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    zones.open();
    peer.open();
    zones.put_zone("example.com", example);
    zones.put_record_set("example.com", bound);
    zones.materialise(bound_to(7, j.wall), time.now(), interval);
    const auto now = time.now();
    // The first try overtaken, and the bound passed before the next.
    j.agreed.before_change = [&] {
      peer.put_record_set("example.com", www);
      time.advance(interval * 2);
    };
    const auto before = j.agreed_serial();
    zones.materialise(bound_to(7, j.wall), now, interval);
    EXPECT_EQ(zones.materialised_writes(), 0u);
    EXPECT_EQ(j.agreed_serial(), before + 1);  // the peer's alone
  }
}

// The whole-zone seed (a lost agreed serial, decided on the newest chain):
// its puts of the zone's registers are plain, so a stamp-keeping change
// seeded on it keeps the set rather than passing over a register the empty
// state does not hold.
TEST(Zones, AStampKeepingChangeSeededOnTheWholeZoneKeepsItsSets) {
  Journalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  zones.open();
  zones.put_zone("example.com", example);
  zones.put_record_set("example.com", bound);
  const std::string key = "rrset/example.com./node.example.com./A";
  const std::string value = zones.values("rrset/", Zones::Bound{}).at(key);
  j.agreed.lose();
  manannan::daemon::DagdaStore fresh_store(j.a.api());
  Zones fresh(fresh_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  fresh.open();
  fresh.change("example.com", "a kept set on a seeded zone", [&](const std::optional<StoredRegister>&, const Zones::Bound&) {
    manannan::daemon::ZoneChange change;
    change.ops.push_back(dagda::heads::RegisterOp::put(key, dagda::store::Bytes(value.begin(), value.end())));
    change.keep_stamp.insert(key);
    return std::optional(change);
  });
  EXPECT_EQ(fresh.values("rrset/", Zones::Bound{}).count(key), 1u);
  EXPECT_EQ(fresh.keeps_absent(), 0u);
}

// A change whose agreement ends unknown is read back. Where the agreed serial
// is then lost, or the chain to a later one cannot be read here, whether the
// change took effect cannot be told: it is not decided again, and is counted
// unknown.
TEST(Materialise, AnOutcomeNotKnownWhoseReadingIsLostOrUnreadableIsNeverDecidedAgain) {
  const auto after = [](const std::function<void(Journalled&, Zones&, std::uint64_t)>& before_read) {
    Journalled j;
    j.accepts = false;
    dannan::test::SteppedTime time;
    manannan::daemon::DagdaStore zones_store(j.a.api());
    Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    manannan::daemon::DagdaStore peer_store(j.a.api());
    Zones peer(peer_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    zones.open();
    peer.open();
    zones.put_zone("example.com", example);
    zones.put_record_set("example.com", bound);
    zones.materialise(bound_to(7, j.wall), time.now(), interval);
    const auto ours = j.agreed_serial() + 1;
    j.agreed.unknown_next = true;
    j.agreed.before_read = [&] { before_read(j, peer, ours); };
    zones.materialise(bound_to(7, j.wall), time.now(), interval);
    return std::pair(zones.materialised_writes(), zones.materialised_unknown());
  };
  const std::pair<std::uint64_t, std::uint64_t> unknown{0, 1};
  EXPECT_EQ(after([](Journalled& j, Zones&, std::uint64_t) { j.agreed.lose(); }), unknown);
  EXPECT_EQ(after([](Journalled& j, Zones& peer, std::uint64_t ours) {
              peer.put_record_set("example.com", www);
              drop_entry(j.a.api(), ours);
            }),
            unknown);
}

// S3: a journalled signed zone's changes are signed as they are decided, in
// their own entry; the build serves those signatures and signs only what it
// cannot serve from them, counted by reason; and one entry is bounded.

namespace {

using manannan::daemon::StoredSignature;

constexpr std::uint32_t decided_at = 1700000000;  // Journalled's wall, in seconds

// A Journalled whose zone example.com. is signed (Decision 127's key state,
// signed by `group` for the threshold key), and whose changes sign with
// `zone_signing` while `stored` says every member reads stored signatures.
struct SignedJournalled : Journalled {
  manannan::test::DnssecAdapters dnssec;
  std::shared_ptr<const manannan::dns::Ed25519Key> zone_signing =
      std::make_shared<const manannan::dns::Ed25519Key>(manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer));
  manannan::dns::Ed25519Key group = manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer);
  ThresholdSigned signed_set = threshold_signed(dnssec, zone_signing, group, 0xffffffffu);
  bool stored = true;
  std::uint64_t entry_octets = manannan::daemon::journal_entry_max;
  Journal signed_journal() {
    Journal out = journal();
    out.signing = [this] { return signed_set.keys; };
    out.stored_sigs = [this] { return stored; };
    out.entry_octets = entry_octets;
    return out;
  }
  // The zone made, signed, with its key state.
  void make(Zones& zones) {
    ZoneSettings settings = example;
    settings.dnssec = true;
    zones.put_zone("example.com", settings);
    auto state = signed_set.state;
    state.epoch = 1;
    state.round = 1;
    EXPECT_EQ(zones.put_key_state("example.com.", state), manannan::daemon::Made::yes);
  }
  manannan::daemon::Bindings now() const {
    manannan::daemon::Bindings bindings;
    bindings.now_ns = std::int64_t{decided_at} * 1000000000;
    return bindings;
  }
  Snapshot load(Zones& zones) { return zones.load(now(), signed_set.keys); }
  std::vector<std::uint8_t> dnskey() const { return manannan::daemon::zone_signing_dnskey(*zone_signing); }
  static std::uint64_t at_build(const Snapshot& snapshot) {
    std::uint64_t total = 0;
    for (const auto& [reason, count] : snapshot.signed_at_build) total += count;
    return total;
  }
};

// The answer's RRSIG RDATA over `type`.
std::vector<std::uint8_t> rrsig_over(const std::vector<manannan::dns::Record>& section, std::uint16_t type) {
  for (const auto& r : section)
    if (r.type == rr_type::rrsig && manannan::dns::parse_rrsig(r.rdata)->type_covered == type) return r.rdata;
  return {};
}

// The RRset of `type` in `section`.
manannan::dns::RRset rrset_in(const std::vector<manannan::dns::Record>& section, std::uint16_t type) {
  manannan::dns::RRset rrset;
  for (const auto& r : section)
    if (r.type == type) {
      rrset = {r.name, r.type, r.klass, r.ttl, rrset.rdatas};
      rrset.rdatas.push_back(r.rdata);
    }
  return rrset;
}

// The octets of the journal entry at `serial`: the sum of its parts' values.
std::uint64_t entry_size(Zones& zones, std::uint64_t serial) {
  std::string padded = std::to_string(serial);
  padded.insert(0, 20 - padded.size(), '0');
  std::uint64_t total = 0;
  for (const auto& [key, value] : zones.values("journal/example.com./" + padded + "/", Zones::Bound{})) total += value.size();
  return total;
}

// A store that runs `before` ahead of each commit that writes a journal part,
// with its count from 1; it may throw, as a node lost mid-commit.
class JournalCommits final : public manannan::daemon::Store {
 public:
  JournalCommits(Store& store, std::function<void(int)> before) : _store(store), _before(std::move(before)) {}

  dagda::SpaceOpened open(const manannan::daemon::Space& space, std::chrono::milliseconds wait) override { return _store.open(space, wait); }
  dagda::RegisterEvidence commit(const dagda::heads::SpaceId& space, std::vector<dagda::heads::RegisterOp> ops, std::chrono::milliseconds wait) override {
    if (std::any_of(ops.begin(), ops.end(), [](const auto& op) { return op.kind == dagda::heads::RegisterOp::Kind::put && op.key.starts_with("journal/"); }))
      _before(++commits);
    return _store.commit(space, std::move(ops), wait);
  }
  dagda::RegisterRead get(const dagda::heads::SpaceId& space, const std::string& key, std::chrono::milliseconds wait) override {
    return _store.get(space, key, wait);
  }
  dagda::RegisterRead get_register(const dagda::heads::SpaceId& space, const std::string& key, std::chrono::milliseconds wait) override {
    return _store.get_register(space, key, wait);
  }
  dagda::RegisterList list(const dagda::heads::SpaceId& space, const std::string& prefix, dannan::sched::Cursor<std::string> from, std::size_t operations,
                           std::chrono::milliseconds wait) override {
    return _store.list(space, prefix, std::move(from), operations, wait);
  }
  dagda::HeadReadEvidence read_head(const dagda::heads::SpaceId& space, dagda::HeadRead how, std::chrono::milliseconds wait) override {
    return _store.read_head(space, how, wait);
  }
  dagda::CaughtUp caught_up(const dagda::heads::SpaceId& space, std::chrono::milliseconds wait) override { return _store.caught_up(space, wait); }
  dagda::HeadWatch watch(const dagda::heads::SpaceId& space, boost::asio::any_io_executor executor,
                         std::function<void(dagda::heads::HeadMoved)> notice) override {
    return _store.watch(space, std::move(executor), std::move(notice));
  }
  void unwatch(const dagda::heads::SpaceId& space, std::uint64_t token) override { _store.unwatch(space, token); }
  dagda::lease::Acquisition acquire_lease(const std::string& scope, const std::string& name, std::chrono::milliseconds wait) override {
    return _store.acquire_lease(scope, name, wait);
  }
  std::optional<dagda::lease::Lease> read_lease(const std::string& scope, const std::string& name) const override { return _store.read_lease(scope, name); }
  dagda::lease::Standing standing(const std::string& scope, const std::string& name, const dagda::lease::Lease& mine) const override {
    return _store.standing(scope, name, mine);
  }

  int commits = 0;

 private:
  Store& _store;
  std::function<void(int)> _before;
};

}  // namespace

TEST(Zones, AStoredSignatureHasARegisterOfItsOwnAndReadsBackAsWritten) {
  const manannan::test::DnssecAdapters dnssec;
  EXPECT_EQ(manannan::daemon::signature_key("example.com.", "", "www.example.com.", "A"), "sig/example.com.//www.example.com./A");
  EXPECT_EQ(manannan::daemon::signature_key("example.com.", "office", "www.example.com.", "TYPE65"), "sig/example.com./office/www.example.com./TYPE65");
  const StoredSignature signature{4711, std::string(64, 'c'), {1, 2, 3, 250}};
  EXPECT_EQ(manannan::daemon::decode_stored_signature(manannan::daemon::encode_stored_signature(signature)), signature);
  EXPECT_THROW(manannan::daemon::decode_stored_signature("not a signature"), std::runtime_error);
  // The digest is of the set in canonical form: 64 hex digits, whatever the
  // records' order, another for other records.
  const auto www_name = *manannan::dns::Name::from_text("www.example.com.");
  const manannan::dns::RRset one{www_name, rr_type::a, manannan::dns::rr_class::in, 60, {{192, 0, 2, 1}, {192, 0, 2, 2}}};
  const manannan::dns::RRset reordered{www_name, rr_type::a, manannan::dns::rr_class::in, 60, {{192, 0, 2, 2}, {192, 0, 2, 1}}};
  const manannan::dns::RRset other{www_name, rr_type::a, manannan::dns::rr_class::in, 60, {{192, 0, 2, 3}}};
  const auto digest = manannan::daemon::rrset_digest(one, dnssec.sha256);
  EXPECT_EQ(digest.size(), 64u);
  EXPECT_EQ(manannan::daemon::rrset_digest(reordered, dnssec.sha256), digest);
  EXPECT_NE(manannan::daemon::rrset_digest(other, dnssec.sha256), digest);
}

TEST(Zones, ADecidedChangeStoresTheSignaturesOfWhatItChanges) {
  SignedJournalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  zones.put_record_set("example.com", www);
  const auto snapshot = j.load(zones);
  const auto answers = ask_signed(snapshot, "www.example.com.", rr_type::a).answers;
  // The set and the SOA, each by this node's zone-signing key (Ed25519, from
  // an hour before the decision), over the set as served.
  for (const auto& [owner, type, mnemonic] :
       std::vector<std::tuple<std::string, std::uint16_t, std::string>>{{"www.example.com.", rr_type::a, "A"}, {"example.com.", rr_type::soa, "SOA"}}) {
    const auto held = zones.values(manannan::daemon::signature_key("example.com.", "", owner, mnemonic), Zones::Bound{});
    ASSERT_EQ(held.size(), 1u) << owner << " " << mnemonic;
    const auto stored = manannan::daemon::decode_stored_signature(held.begin()->second);
    const auto rrsig = manannan::dns::parse_rrsig(stored.rrsig);
    ASSERT_TRUE(rrsig);
    EXPECT_EQ(rrsig->algorithm, manannan::dns::algorithm_ed25519);
    EXPECT_EQ(rrsig->key_tag, manannan::dns::key_tag(j.dnskey()));
    EXPECT_EQ(stored.key_tag, rrsig->key_tag);
    EXPECT_EQ(rrsig->inception, decided_at - 3600);
    EXPECT_GT(rrsig->expiration, decided_at);
    const auto served = rrset_in(type == rr_type::a ? answers : ask_signed(snapshot, owner, type).answers, type);
    EXPECT_EQ(stored.digest, manannan::daemon::rrset_digest(served, j.dnssec.sha256));
    EXPECT_TRUE(manannan::dns::verify_rrsig(served, stored.rrsig, j.dnskey(), j.dnssec.ed25519));
  }
  // The denial record of the owner it changed.
  EXPECT_EQ(zones.values("denial/example.com.//www.example.com.", Zones::Bound{}).size(), 1u);
}

TEST(Zones, TheBuildServesTheStoredSignaturesAndSignsNothingItself) {
  SignedJournalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  zones.put_record_set("example.com", www);
  const auto snapshot = j.load(zones);
  EXPECT_EQ(snapshot.signed_zones, std::vector<std::string>{"example.com."});
  const auto held = zones.values(manannan::daemon::signature_key("example.com.", "", "www.example.com.", "A"), Zones::Bound{});
  ASSERT_EQ(held.size(), 1u);
  EXPECT_EQ(rrsig_over(ask_signed(snapshot, "www.example.com.", rr_type::a).answers, rr_type::a),
            manannan::daemon::decode_stored_signature(held.begin()->second).rrsig);
  EXPECT_EQ(SignedJournalled::at_build(snapshot), 0u);
}

TEST(Zones, TheBuildSignsWhatNoStoredSignatureCoversAndSaysWhy) {
  using manannan::dns::Ed25519Key;
  const manannan::test::DnssecAdapters dnssec;
  const auto zone_signing = std::make_shared<const Ed25519Key>(Ed25519Key::generate(dnssec.ed25519_signer));
  const Ed25519Key group = Ed25519Key::generate(dnssec.ed25519_signer);
  const Ed25519Key gone = Ed25519Key::generate(dnssec.ed25519_signer);  // a key no longer in the DNSKEY set
  const auto signed_set = threshold_signed(dnssec, zone_signing, group, 0xffffffffu);
  const auto dnskey = manannan::daemon::zone_signing_dnskey(*zone_signing);
  const auto origin = *manannan::dns::Name::from_text("example.com.");
  ZoneSettings settings = example;
  settings.dnssec = true;
  std::vector<StoredRegister> registers{zone_register("example.com.", settings, stamp_at(1))};
  // One owner for each reason: none stored, another set signed, a key not in
  // the DNSKEY set, and a signature with less than a quarter of its window left.
  const auto sign = [&](const std::string& owner, std::vector<std::uint8_t> address, const Ed25519Key& key, manannan::dns::SignatureWindow window) {
    const manannan::dns::RRset set{*manannan::dns::Name::from_text(owner), rr_type::a, manannan::dns::rr_class::in, 60, {std::move(address)}};
    const auto tag = manannan::dns::key_tag(manannan::daemon::zone_signing_dnskey(key));
    return StoredRegister{manannan::daemon::signature_key("example.com.", "", owner, "A"),
                          manannan::daemon::encode_stored_signature(
                              {tag, manannan::daemon::rrset_digest(set, dnssec.sha256), manannan::dns::sign_rrset(set, key, tag, origin, window)}),
                          stamp_at(2), std::string(32, 'a')};
  };
  const manannan::dns::SignatureWindow lasting{key_set_now - 3600, key_set_now + 30 * 86400};
  const manannan::dns::SignatureWindow ending{key_set_now - 29 * 86400, key_set_now + 86400};
  for (const auto& name : {"none", "digest", "key", "expiring"})
    registers.push_back(set_register("example.com.", {std::string(name) + ".example.com.", "A", 60, {"192.0.2.1"}}, stamp_at(2)));
  registers.push_back(sign("digest.example.com.", {192, 0, 2, 99}, *zone_signing, lasting));
  registers.push_back(sign("key.example.com.", {192, 0, 2, 1}, gone, lasting));
  registers.push_back(sign("expiring.example.com.", {192, 0, 2, 1}, *zone_signing, ending));
  const auto snapshot = build_snapshot(with_key_state(registers, signed_set), at_key_set_now(), signed_set.keys);
  EXPECT_TRUE(snapshot.repairs.empty()) << snapshot.repairs.front();
  EXPECT_EQ(snapshot.signed_at_build.count("digest") ? snapshot.signed_at_build.at("digest") : 0u, 1u);
  EXPECT_EQ(snapshot.signed_at_build.count("key") ? snapshot.signed_at_build.at("key") : 0u, 1u);
  EXPECT_EQ(snapshot.signed_at_build.count("expiring") ? snapshot.signed_at_build.at("expiring") : 0u, 1u);
  EXPECT_GE(snapshot.signed_at_build.count("none stored") ? snapshot.signed_at_build.at("none stored") : 0u, 1u);
  // Each is served signed by this node's key, valid over what is served.
  for (const auto& name : {"none", "digest", "key", "expiring"}) {
    const auto answers = ask_signed(snapshot, std::string(name) + ".example.com.", rr_type::a).answers;
    EXPECT_TRUE(signed_by(answers, rr_type::a, dnskey, dnssec.ed25519)) << name;
    EXPECT_EQ(manannan::dns::parse_rrsig(rrsig_over(answers, rr_type::a))->expiration, signed_set.keys.window.expiration) << name;
  }
}

// A signed zone's accepted change is answered signed, though no entry holds
// its signatures yet; a set taken away is denied with records that verify.
TEST(Zones, ASignedZoneAnswersAnAcceptedChangeSignedWhileCutOff) {
  SignedJournalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  zones.publish_keys("a", {j.dnskey()});
  zones.put_record_set("example.com", www);
  const auto agreed = serial_of(j.load(zones), "example.com.");
  j.agreed.cut_off = true;
  RecordSet moved = www;
  moved.records = {"192.0.2.99"};
  zones.put_record_set("example.com", moved);
  zones.put_record_set("example.com", mail);
  const auto snapshot = j.load(zones);
  EXPECT_EQ(serial_of(snapshot, "example.com."), agreed);
  for (const auto* name : {"www", "mail"}) {
    const auto answers = ask_signed(snapshot, std::string(name) + ".example.com.", rr_type::a).answers;
    EXPECT_TRUE(signed_by(answers, rr_type::a, j.dnskey(), j.dnssec.ed25519)) << name;
  }
  EXPECT_EQ(rrset_in(ask_signed(snapshot, "www.example.com.", rr_type::a).answers, rr_type::a).rdatas,
            (std::vector<std::vector<std::uint8_t>>{{192, 0, 2, 99}}));
  j.agreed.cut_off = false;
  zones.settle("example.com");
  EXPECT_GT(serial_of(j.load(zones), "example.com."), agreed);
}

// Decision 171: under the agreed serial a secondary is sent the agreed
// content, signed as it was decided, while a change waits to be numbered.
TEST(Zones, ASignedZoneIsTransferredAsAgreedWhileAChangeWaits) {
  SignedJournalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  zones.publish_keys("a", {j.dnskey()});
  ZoneSettings settings = example;
  settings.dnssec = true;
  settings.acl = {AclRule{"transfer", {}, {}, false}};
  zones.put_zone("example.com", settings);
  zones.put_record_set("example.com", www);
  const auto agreed = serial_of(j.load(zones), "example.com.");
  j.agreed.cut_off = true;
  RecordSet moved = www;
  moved.records = {"192.0.2.99"};
  zones.put_record_set("example.com", moved);
  zones.put_record_set("example.com", mail);

  const manannan::test::SealingAdapters adapters;
  const auto sealer = adapters.hybrid(9);
  manannan::daemon::Transfers transfers(zones, std::string(32, 'a'), sealer, j.hashes.tsig, 1232, {});
  manannan::dns::Writer writer;
  ASSERT_TRUE(writer.add_question({manannan::test::dns_name("example.com"), manannan::dns::rr_type_axfr, manannan::dns::rr_class::in}));
  std::vector<manannan::dns::Record> sent;
  const auto snapshot = j.load(zones);
  for (const auto& octets : transfers.handle(writer.finish(), std::vector<std::uint8_t>{192, 0, 2, 5}, true, *snapshot.catalog, "", decided_at)) {
    Message message;
    ASSERT_EQ(manannan::dns::parse_message(octets, message, manannan::dns::ParseLimits{.max_records = 256}), manannan::dns::ParseError::none);
    sent.insert(sent.end(), message.answers.begin(), message.answers.end());
  }
  ASSERT_FALSE(sent.empty());
  const auto& soa = sent.front().rdata;
  ASSERT_GE(soa.size(), 20u);
  const auto* serial = soa.data() + soa.size() - 20;
  EXPECT_EQ(std::uint32_t{serial[0]} << 24 | std::uint32_t{serial[1]} << 16 | std::uint32_t{serial[2]} << 8 | serial[3], agreed);
  // The agreed www alone, with a signature that verifies; no sign of mail.
  std::vector<manannan::dns::Record> at_www;
  for (const auto& r : sent) {
    if (r.name.to_text() == "www.example.com.") at_www.push_back(r);
    EXPECT_NE(r.name.to_text(), "mail.example.com.");
  }
  EXPECT_EQ(rrset_in(at_www, rr_type::a).rdatas, (std::vector<std::vector<std::uint8_t>>{{192, 0, 2, 1}}));
  EXPECT_TRUE(signed_by(at_www, rr_type::a, j.dnskey(), j.dnssec.ed25519));
  EXPECT_EQ(transfers.stored_build_failures(), 0u);
}

TEST(Zones, AZoneSigningKeyStaysInTheDnskeySetWhileAStoredSignatureNamesIt) {
  SignedJournalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  zones.publish_keys("a", {j.dnskey()});
  zones.put_record_set("example.com", www);
  // The key rolled: the next is published in its place, yet the old one's
  // signatures are still served, so it stays published beside it.
  const auto next = manannan::dns::Ed25519Key::generate(j.dnssec.ed25519_signer);
  zones.publish_keys("a", {manannan::daemon::zone_signing_dnskey(next)});
  std::multiset<std::string> published;
  for (const auto& [key, value] : zones.values("dnskey/", Zones::Bound{}))
    for (std::size_t at = 0; at <= value.size();) {
      const auto comma = std::min(value.find(',', at), value.size());
      published.insert(value.substr(at, comma - at));
      at = comma + 1;
    }
  EXPECT_EQ(published.count(hex_of(j.dnskey())), 1u);
  EXPECT_EQ(published.count(hex_of(manannan::daemon::zone_signing_dnskey(next))), 1u);
}

TEST(Zones, NothingIsStoredWhileAMemberCannotReadStoredSignatures) {
  SignedJournalled j;
  j.stored = false;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  zones.put_record_set("example.com", www);
  EXPECT_TRUE(zones.values("sig/", Zones::Bound{}).empty());
  EXPECT_TRUE(zones.values("denial/", Zones::Bound{}).empty());
  const auto snapshot = j.load(zones);
  EXPECT_TRUE(signed_by(ask_signed(snapshot, "www.example.com.", rr_type::a).answers, rr_type::a, j.dnskey(), j.dnssec.ed25519));
  EXPECT_GE(snapshot.signed_at_build.count("none stored") ? snapshot.signed_at_build.at("none stored") : 0u, 2u);
}

// A stored signature that does not decode is as none stored: the set is
// signed at build, and the build goes on.
TEST(Zones, AStoredSignatureThatCannotBeReadIsSignedAgainAtBuild) {
  SignedJournalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  zones.put_record_set("example.com", www);
  auto version = zones.version("example.com", j.served(zones));
  ASSERT_TRUE(version);
  const auto key = manannan::daemon::signature_key("example.com.", "", "www.example.com.", "A");
  const auto held = std::find_if(version->registers.begin(), version->registers.end(), [&](const auto& r) { return r.key == key; });
  ASSERT_NE(held, version->registers.end());
  // As stored, it is served: nothing for www is signed at build.
  EXPECT_EQ(SignedJournalled::at_build(build_snapshot(version->registers, j.now(), j.signed_set.keys)), 0u);
  held->value = "damaged";
  const auto snapshot = build_snapshot(version->registers, j.now(), j.signed_set.keys);
  EXPECT_TRUE(signed_by(ask_signed(snapshot, "www.example.com.", rr_type::a).answers, rr_type::a, j.dnskey(), j.dnssec.ed25519));
  EXPECT_GE(snapshot.signed_at_build.count("none stored") ? snapshot.signed_at_build.at("none stored") : 0u, 1u);
}

TEST(Zones, ADecisionTakenAgainSignsAgainAndOnlyTheCommittedSignaturesAreServed) {
  SignedJournalled j;
  j.accepts = false;
  manannan::daemon::DagdaStore first_store(j.a.api());
  Zones first(first_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  manannan::daemon::DagdaStore second_store(j.a.api());
  Zones second(second_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  first.open();
  second.open();
  j.make(first);
  // First's change is overtaken by second's, and decided again under the next serial.
  j.agreed.before_change = [&] { second.put_record_set("example.com", mail); };
  first.put_record_set("example.com", www);
  const auto snapshot = j.load(first);
  const auto served = rrset_in(ask_signed(snapshot, "example.com.", rr_type::soa).answers, rr_type::soa);
  const auto held = first.values(manannan::daemon::signature_key("example.com.", "", "example.com.", "SOA"), Zones::Bound{});
  ASSERT_EQ(held.size(), 1u);
  const auto stored = manannan::daemon::decode_stored_signature(held.begin()->second);
  // The SOA's stored signature is over the serial the retried decision took.
  EXPECT_EQ(stored.digest, manannan::daemon::rrset_digest(served, j.dnssec.sha256));
  EXPECT_EQ(rrsig_over(ask_signed(snapshot, "example.com.", rr_type::soa).answers, rr_type::soa), stored.rrsig);
  EXPECT_EQ(SignedJournalled::at_build(snapshot), 0u);
}

TEST(Zones, ASignedJournalledZoneDiffsFromStoredSignatures) {
  SignedJournalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  zones.put_record_set("example.com", www);
  zones.put_record_set("example.com", mail);
  const auto from = j.served(zones) - 1;
  const auto version = zones.version("example.com", from);
  ASSERT_TRUE(version);
  // Signed from what the entries store, a version names its content alone.
  EXPECT_TRUE(version->fixed);
  EXPECT_TRUE(std::any_of(version->registers.begin(), version->registers.end(), [](const auto& r) { return r.key.starts_with("sig/example.com./"); }));
  EXPECT_EQ(zones.signed_ixfr_fallbacks(), 0u);
  // Without them (a member could not read them), AXFR, counted.
  SignedJournalled k;
  k.stored = false;
  manannan::daemon::DagdaStore other_store(k.a.api());
  Zones other(other_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, k.signed_journal());
  other.open();
  k.make(other);
  other.put_record_set("example.com", www);
  other.put_record_set("example.com", mail);
  const auto unfixed = other.version("example.com", k.served(other) - 1);
  EXPECT_TRUE(!unfixed || !unfixed->fixed);
  EXPECT_EQ(other.signed_ixfr_fallbacks(), 1u);
}

// S4: stored signatures are signed again in counted changes of their own
// once half their window is left, a key on its way out first, in batches.

namespace {

// A SignedJournalled whose stored signatures last 14 days from an hour
// before decided_at, as the node signs them.
struct Refreshing : SignedJournalled {
  static constexpr std::chrono::seconds interval{60};
  dannan::test::SteppedTime time;
  Refreshing() { signed_set.keys.window = {decided_at - 3600, decided_at - 3600 + 14 * 86400}; }
  // Built at the stepped wall, not at decided_at.
  Snapshot load(Zones& zones) {
    manannan::daemon::Bindings bindings;
    bindings.now_ns = static_cast<std::int64_t>(wall.unix_ms()) * 1000000;
    return zones.load(bindings, signed_set.keys);
  }
  // Every stored signature of the zone, by register.
  static std::map<std::string, std::string> signatures(Zones& zones) {
    std::map<std::string, std::string> out;
    for (const char* prefix : {"sig/example.com./", "denial/example.com./"})
      for (const auto& [key, value] : zones.values(prefix, Zones::Bound{})) out.emplace(key, value);
    return out;
  }
  static std::map<std::string, std::string> sets(Zones& zones) {
    std::map<std::string, std::string> out;
    for (const auto& [key, value] : zones.values("rrset/example.com./", Zones::Bound{})) out.emplace(key, value);
    return out;
  }
  static std::uint32_t inception(const std::string& value) {
    return manannan::dns::parse_rrsig(manannan::daemon::decode_stored_signature(value).rrsig)->inception;
  }
  // The wall moved on to where signatures made at decided_at are due, plus `more` seconds.
  void past_half(std::int64_t more) { wall.advance(std::chrono::seconds(7 * 86400 - 3600 + more)); }
  std::size_t refresh(Zones& zones, const std::string& node = "a", std::size_t batch = manannan::daemon::refresh_batch) {
    return zones.refresh(node, time.now(), interval, batch);
  }
};

// A node whose stagger in example.com. is at least two seconds.
std::string staggered_node() {
  for (char c = 'a'; c <= 'z'; ++c)
    if (manannan::daemon::refresh_stagger(std::string(1, c), "example.com.", Refreshing::interval) >= 2) return std::string(1, c);
  return {};  // LCOV_EXCL_LINE: one of 26 always is
}

}  // namespace

TEST(Zones, AQuietZoneIsRefreshedOnceHalfItsWindowIsLeftInOneCountedEntry) {
  Refreshing j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  zones.put_record_set("example.com", www);
  (void)j.load(zones);
  const auto before = Refreshing::signatures(zones);
  const auto sets = Refreshing::sets(zones);
  const auto serial = j.served(zones);
  // Nothing due: no entry.
  const auto entries = Journalled::entries(zones).size();
  EXPECT_EQ(j.refresh(zones), 0u);
  EXPECT_EQ(Journalled::entries(zones).size(), entries);
  // From the stagger on past half the window, one entry signs every stored signature again.
  const auto node = staggered_node();
  const auto stagger = manannan::daemon::refresh_stagger(node, "example.com.", Refreshing::interval);
  j.past_half(stagger - 1);
  EXPECT_EQ(j.refresh(zones, node), 0u);
  j.wall.advance(std::chrono::seconds(1));
  EXPECT_EQ(j.refresh(zones, node), before.size());
  EXPECT_EQ(zones.refreshed_entries(), 1u);
  EXPECT_EQ(zones.refreshed_signatures(), before.size());
  EXPECT_EQ(j.served(zones), serial + 1);
  const auto after = Refreshing::signatures(zones);
  ASSERT_EQ(after.size(), before.size());
  const auto now = static_cast<std::uint32_t>(j.wall.unix_ms() / 1000);
  for (const auto& [key, value] : after) {
    EXPECT_NE(value, before.at(key)) << key;
    EXPECT_EQ(Refreshing::inception(value), now - 3600) << key;
  }
  // Only the signatures: every record set as it was.
  EXPECT_EQ(Refreshing::sets(zones), sets);
  // Served from what the entry stores, signing nothing at build; IXFR across it carries them.
  EXPECT_EQ(SignedJournalled::at_build(j.load(zones)), 0u);
  const auto version = zones.version("example.com", serial);
  ASSERT_TRUE(version);
  EXPECT_TRUE(version->fixed);
  // Then none due.
  EXPECT_EQ(j.refresh(zones, node), 0u);
  EXPECT_EQ(zones.refreshed_entries(), 1u);
}

TEST(Zones, NoRefreshWhileAMemberCannotReadStoredSignatures) {
  Refreshing j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  zones.put_record_set("example.com", www);
  (void)j.load(zones);
  ASSERT_FALSE(Refreshing::signatures(zones).empty());
  // Stored, and then a member joins that cannot read them.
  j.stored = false;
  const auto serial = j.served(zones);
  j.past_half(Refreshing::interval.count());
  EXPECT_EQ(j.refresh(zones), 0u);
  EXPECT_EQ(j.served(zones), serial);
}

TEST(Zones, ANodeWhoseKeyIsNotInTheDnskeySetRefreshesNothing) {
  Refreshing j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  zones.put_record_set("example.com", www);
  (void)j.load(zones);
  const auto before = Refreshing::signatures(zones);
  const auto serial = j.served(zones);
  const auto entries = Journalled::entries(zones).size();
  // Its zone-signing key is one the threshold key has not signed in.
  j.signed_set.keys.zone_signing = std::make_shared<const manannan::dns::Ed25519Key>(manannan::dns::Ed25519Key::generate(j.dnssec.ed25519_signer));
  j.past_half(Refreshing::interval.count());
  EXPECT_EQ(j.refresh(zones), 0u);
  EXPECT_EQ(zones.refreshed_entries(), 0u);
  EXPECT_EQ(Journalled::entries(zones).size(), entries);
  EXPECT_EQ(j.served(zones), serial);
  EXPECT_EQ(Refreshing::signatures(zones), before);
}

TEST(Zones, ARefreshSignsAtMostItsBatchInOneEntry) {
  Refreshing j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  zones.put_record_set("example.com", www);
  zones.put_record_set("example.com", mail);
  zones.put_record_set("example.com", ftp);
  (void)j.load(zones);
  const auto due = Refreshing::signatures(zones).size();
  ASSERT_GT(due, 4u);
  j.past_half(Refreshing::interval.count());
  std::size_t passes = 0;
  for (std::size_t signed_again; (signed_again = j.refresh(zones, "a", 2)) > 0; ++passes) {
    EXPECT_LE(signed_again, 2u);
    ASSERT_LT(passes, due);
  }
  EXPECT_GE(passes, (due - 1) / 2);
  EXPECT_EQ(zones.refreshed_entries(), passes);
  const auto now = static_cast<std::uint32_t>(j.wall.unix_ms() / 1000);
  for (const auto& [key, value] : Refreshing::signatures(zones)) EXPECT_EQ(Refreshing::inception(value), now - 3600) << key;
}

TEST(Zones, AKeyOnItsWayOutHasItsSignaturesRefreshedFirstAndThenLeaves) {
  Refreshing j;
  // Both zone-signing keys in the DNSKEY set the threshold key signed, as in a roll.
  const auto other = std::make_shared<const manannan::dns::Ed25519Key>(manannan::dns::Ed25519Key::generate(j.dnssec.ed25519_signer));
  const auto window = j.signed_set.keys.window;
  j.signed_set = threshold_signed(j.dnssec, j.zone_signing, j.group, 0xffffffffu, 3600, false, {manannan::daemon::zone_signing_dnskey(*other)});
  j.signed_set.keys.window = window;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  const auto first = j.signed_set.keys.zone_signing;
  zones.publish_keys("a", {j.dnskey()});
  zones.put_record_set("example.com", www);
  // A day on, signing with another key, mail is added; then the first is
  // current again, and the other, still named, stays published, on its way out.
  j.wall.advance(std::chrono::hours(24));
  j.signed_set.keys.zone_signing = other;
  zones.publish_keys("a", {manannan::daemon::zone_signing_dnskey(*other)});
  zones.put_record_set("example.com", mail);
  j.signed_set.keys.zone_signing = first;
  zones.publish_keys("a", {manannan::daemon::zone_signing_dnskey(*first)});
  (void)j.load(zones);
  const auto before = Refreshing::signatures(zones);
  // Past half www's window, not mail's: one at a time, the other key's go
  // first, though www's is due and expires sooner.
  j.past_half(Refreshing::interval.count() - 86400 + 3600);
  const auto other_tag = manannan::dns::key_tag(manannan::daemon::zone_signing_dnskey(*other));
  std::size_t by_other = 0;
  for (const auto& [key, value] : before)
    if (manannan::daemon::decode_stored_signature(value).key_tag == other_tag) ++by_other;
  ASSERT_GT(by_other, 0u);
  EXPECT_EQ(j.refresh(zones, "a", 1), 1u);
  // None by the current key changed: the one signed again was by the other.
  for (const auto& [key, value] : Refreshing::signatures(zones)) {
    if (before.count(key) && manannan::daemon::decode_stored_signature(before.at(key)).key_tag != other_tag) {
      EXPECT_EQ(value, before.at(key)) << key;
    }
  }
  while (j.refresh(zones, "a", 1) > 0) {
  }
  for (const auto& [key, value] : Refreshing::signatures(zones)) EXPECT_NE(manannan::daemon::decode_stored_signature(value).key_tag, other_tag) << key;
  // Named by none now, it leaves the DNSKEY set.
  zones.publish_keys("a", {manannan::daemon::zone_signing_dnskey(*first)});
  for (const auto& [key, value] : zones.values("dnskey/", Zones::Bound{}))
    EXPECT_EQ(value.find(hex_of(manannan::daemon::zone_signing_dnskey(*other))), std::string::npos) << value;
}

TEST(Zones, TwoNodesDueTogetherMakeOneRefreshAndServeTheSameSignatures) {
  Refreshing j;
  j.accepts = false;
  manannan::daemon::DagdaStore first_store(j.a.api());
  Zones first(first_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  manannan::daemon::DagdaStore second_store(j.a.api());
  Zones second(second_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  first.open();
  second.open();
  j.make(first);
  first.put_record_set("example.com", www);
  (void)j.load(first);
  // The second serves the zone by settling onto it, as a node does.
  ASSERT_TRUE(dagda::test::wait_until([&] {
    second.settle("example.com");
    return j.served(second) == j.served(first);
  }));
  j.past_half(Refreshing::interval.count());
  // The second decides; the first's refresh, a second later and so not the
  // same entry, is agreed before the second's proposal, which is declined: it
  // settles, weighs again, finds none due. (Decided at one instant, the two
  // would be the same entry, made once.)
  std::size_t by_first = 0;
  j.agreed.before_change = [&] {
    j.wall.advance(std::chrono::seconds(1));
    by_first = j.refresh(first);
  };
  EXPECT_EQ(j.refresh(second), 0u);
  EXPECT_GT(by_first, 0u);
  EXPECT_EQ(first.refreshed_entries(), 1u);
  EXPECT_EQ(second.refreshed_entries(), 0u);
  EXPECT_TRUE(dagda::test::wait_until([&] {
    first.settle("example.com");
    second.settle("example.com");
    return j.served(second) == j.served(first);
  }));
  const auto on_first = j.load(first);
  const auto on_second = j.load(second);
  EXPECT_EQ(serial_of(on_first, "example.com."), serial_of(on_second, "example.com."));
  for (const auto& [owner, type] : std::vector<std::pair<std::string, std::uint16_t>>{{"www.example.com.", rr_type::a}, {"example.com.", rr_type::soa}})
    EXPECT_EQ(rrsig_over(ask_signed(on_first, owner, type).answers, type), rrsig_over(ask_signed(on_second, owner, type).answers, type)) << owner;
  EXPECT_EQ(SignedJournalled::at_build(on_first) + SignedJournalled::at_build(on_second), 0u);
}

TEST(Zones, ARefreshPastTheEntryBoundHalvesItsBatchAndOneAlonePastItIsSaid) {
  Refreshing j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  zones.put_record_set("example.com", www);
  zones.put_record_set("example.com", mail);
  (void)j.load(zones);
  const auto due = Refreshing::signatures(zones).size();
  ASSERT_GE(due, 4u);
  // The largest entry that refreshes one signature, measured by refreshing each alone.
  j.past_half(Refreshing::interval.count());
  std::uint64_t one = 0;
  for (std::size_t passes = 0; j.refresh(zones, "a", 1) > 0; ++passes) {
    ASSERT_LT(passes, due);
    one = std::max(one, entry_size(zones, j.served(zones)));
  }
  ASSERT_GT(one, 0u);
  // Due again; under a bound one signature's entry fits and two do not, the batch is halved to fit.
  j.wall.advance(std::chrono::seconds(7 * 86400));
  std::vector<std::string> warned;
  j.entry_octets = one;
  Zones bounded(zones_store, std::chrono::seconds(30), [&](const std::string& line) { warned.push_back(line); }, {}, Zones::default_tries, j.signed_journal());
  bounded.open();
  // A fresh instance serves the zone once it has read the journal.
  bounded.converge();
  bounded.settle("example.com");
  (void)j.load(bounded);
  const auto signed_again = j.refresh(bounded, "a", due);
  EXPECT_GE(signed_again, 1u);
  EXPECT_LT(signed_again, due);
  EXPECT_EQ(bounded.refreshed_signatures(), signed_again);
  EXPECT_TRUE(warned.empty());
  // Under a bound no single signature's entry fits: nothing is written, and that is said.
  j.entry_octets = 64;
  Zones tight(zones_store, std::chrono::seconds(30), [&](const std::string& line) { warned.push_back(line); }, {}, Zones::default_tries, j.signed_journal());
  tight.open();
  tight.converge();
  tight.settle("example.com");
  (void)j.load(tight);
  const auto serial = j.served(tight);
  EXPECT_EQ(j.refresh(tight, "a", due), 0u);
  EXPECT_EQ(j.served(tight), serial);
  EXPECT_TRUE(std::any_of(warned.begin(), warned.end(),
                          [](const std::string& line) { return line == "cannot refresh example.com.'s signatures: one alone passes the entry bound"; }));
}

TEST(Zones, ARecordSetInALaterWireFormIsRefused) {
  const std::string later("\0W\3", 3);
  try {
    (void)manannan::daemon::decode_record_set("www.example.com.", "A", later + std::string(8, '\0'));
    ADD_FAILURE() << "a later wire form was read";
  } catch (const std::runtime_error& refused) {
    EXPECT_EQ(std::string(refused.what()), "the record set www.example.com. A is of a later wire form");
  }
}

// The journal's text forms read back what they wrote, an expiry included,
// and each body that is not one is refused, naming what cannot be read.
TEST(Journal, ItsTextFormsReadBackAndRefuseWhatIsNotOne) {
  using dagda::heads::RegisterOp;
  const auto refused = [](const std::function<void()>& parse) {
    try {
      parse();
    } catch (const std::runtime_error& error) {
      return std::string(error.what());
    }
    return std::string("not refused");
  };
  dagda::heads::Register held;
  held.value = {0x76};
  held.stamp = 7;
  held.expires_ns = 5000;
  const auto snapshot = manannan::daemon::parse_snapshot(manannan::daemon::snapshot_body({{"k", held}}, std::nullopt));
  EXPECT_FALSE(snapshot.after);
  ASSERT_EQ(snapshot.registers.count("k"), 1u);
  EXPECT_EQ(snapshot.registers.at("k").expires_ns, std::optional<std::int64_t>(5000));
  EXPECT_EQ(snapshot.registers.at("k").stamp, 7u);
  EXPECT_EQ(refused([] { (void)manannan::daemon::parse_snapshot("a list\n"); }), "a snapshot cannot be read: not one");

  manannan::daemon::ZoneChange change;
  change.ops.push_back(RegisterOp::put("k", {0x76}, {}, 5000));
  change.ops.push_back(RegisterOp::remove("gone"));
  const auto entry = manannan::daemon::parse_entry(manannan::daemon::entry_body(std::nullopt, change));
  EXPECT_FALSE(entry.prev);
  EXPECT_EQ(entry.zone, manannan::daemon::JournalEntry::Zone::keep);
  ASSERT_EQ(entry.ops.size(), 2u);
  EXPECT_EQ(entry.ops[0].expires_ns, std::optional<std::int64_t>(5000));
  EXPECT_EQ(entry.ops[1].kind, RegisterOp::Kind::remove);
  // A journalled change names no condition.
  manannan::daemon::ZoneChange conditioned;
  conditioned.ops.push_back(RegisterOp::put("k", {0x76}, {}, {}, dagda::heads::RegisterExpect::absent()));
  EXPECT_THROW((void)manannan::daemon::entry_body(std::nullopt, conditioned), std::invalid_argument);
  const std::string head = "manannan-journal 1\nprev none\n";
  EXPECT_EQ(refused([] { (void)manannan::daemon::parse_entry("a list\nof\nthings\n"); }), "a journal entry cannot be read: not one");
  EXPECT_EQ(refused([&] { (void)manannan::daemon::parse_entry(head + "zone moved\n"); }), "a journal entry cannot be read: zone moved");
  EXPECT_EQ(refused([&] { (void)manannan::daemon::parse_entry(head + "zone keep\nput 6b\n"); }), "a journal entry cannot be read: not a write");
}

TEST(Zones, AChangeAtTheEntryBoundIsWrittenAndOnePastItRefused) {
  // The entry www's change makes, measured.
  std::uint64_t size = 0;
  {
    Journalled j;
    manannan::daemon::DagdaStore zones_store(j.a.api());
    Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
    zones.open();
    zones.put_zone("example.com", example);
    zones.put_record_set("example.com", www);
    size = entry_size(zones, 2);
    ASSERT_GT(size, 0u);
  }
  for (const auto bound : {size, size - 1}) {
    Journalled j;
    manannan::daemon::DagdaStore zones_store(j.a.api());
    Journal journal = j.journal();
    journal.entry_octets = bound;
    Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, journal);
    zones.open();
    zones.put_zone("example.com", example);
    if (bound == size) {
      zones.put_record_set("example.com", www);
      EXPECT_EQ(j.served(zones), 2u);
      EXPECT_EQ(zones.entries_refused_too_large(), 0u);
    } else {
      EXPECT_THROW(zones.put_record_set("example.com", www), manannan::daemon::EntryTooLarge);
      EXPECT_EQ(zones.entries_refused_too_large(), 1u);
      EXPECT_EQ(j.served(zones), 1u);
      EXPECT_EQ(j.agreed_serial(), 1u);
      EXPECT_EQ(Journalled::entries(zones).size(), 1u);
    }
  }
}

TEST(Zones, ASeedPastTheBoundIsServedWholeOrNotAtAll) {
  Journalled j;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_b.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  // b builds and serves it too, at 2 (Decision 100).
  EXPECT_TRUE(dagda::test::wait_until([&] {
    on_b.settle("example.com");
    return !ask(on_b.load(), "example.com.", rr_type::soa).answers.empty();
  }));
  EXPECT_EQ(j.served(on_b), 2u);
  // The agreed serial lost: the next change seeds the whole zone, written in
  // parts of a bound far below it, one commit each.
  j.agreed.lose();
  Journal small = j.journal();
  small.entry_octets = 512;
  // A reader on b while the seed is part written serves the zone as it was.
  std::optional<std::uint32_t> read_meanwhile;
  bool mail_meanwhile = true;
  manannan::daemon::DagdaStore seeding_store(j.a.api());
  JournalCommits reading(seeding_store, [&](int commit) {
    if (commit != 2) return;
    on_b.converge();
    on_b.settle("example.com");
    const auto snapshot = on_b.load();
    read_meanwhile = serial_of(snapshot, "example.com.");
    mail_meanwhile = !ask(snapshot, "mail.example.com.", rr_type::a).answers.empty();
  });
  Zones seeding(reading, std::chrono::seconds(30), {}, {}, Zones::default_tries, small);
  seeding.open();
  seeding.put_record_set("example.com", mail);
  // Parts of 512 octets, part 0 last: the read above ran before it landed.
  EXPECT_GE(reading.commits, 2);
  EXPECT_EQ(read_meanwhile, std::optional<std::uint32_t>{2u});
  EXPECT_FALSE(mail_meanwhile);
  EXPECT_EQ(j.served(seeding), j.agreed_serial());
  EXPECT_EQ(ask(seeding.load(), "mail.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(seeding.load(), "www.example.com.", rr_type::a).answers.size(), 1u);
}

TEST(Zones, ASeedLostBetweenItsPartsLeavesTheZoneAsItWas) {
  Journalled j;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  manannan::daemon::DagdaStore on_b_store(j.b.api());
  Zones on_b(on_b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_b.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  // b builds and serves it too, at 2 (Decision 100).
  EXPECT_TRUE(dagda::test::wait_until([&] {
    on_b.settle("example.com");
    return !ask(on_b.load(), "example.com.", rr_type::soa).answers.empty();
  }));
  EXPECT_EQ(j.served(on_b), 2u);
  j.agreed.lose();
  Journal small = j.journal();
  small.entry_octets = 512;
  manannan::daemon::DagdaStore seeding_store(j.a.api());
  // The node writing the seed is lost at its second part.
  JournalCommits lost(seeding_store, [](int commit) {
    if (commit == 2) throw std::runtime_error("lost between the seed's parts");
  });
  Zones seeding(lost, std::chrono::seconds(30), {}, {}, Zones::default_tries, small);
  seeding.open();
  const auto before = Journalled::entries(on_a);
  EXPECT_THROW(seeding.put_record_set("example.com", mail), std::runtime_error);
  // The parts it wrote: an entry of its own, never agreed.
  std::set<std::string> dropped;
  for (const auto& entry : Journalled::entries(on_a))
    if (!before.count(entry)) dropped.insert(entry);
  EXPECT_EQ(dropped.size(), 1u);
  EXPECT_EQ(lost.commits, 2);
  // Neither node serves any of it.
  for (Zones* zones : {&on_a, &on_b}) {
    zones->converge();
    zones->settle("example.com");
    const auto snapshot = zones->load();
    EXPECT_EQ(serial_of(snapshot, "example.com."), 2u);
    EXPECT_TRUE(ask(snapshot, "mail.example.com.", rr_type::a).answers.empty());
    EXPECT_EQ(ask(snapshot, "www.example.com.", rr_type::a).answers.size(), 1u);
  }
  // The next change is served whole.
  on_a.put_record_set("example.com", ftp);
  const auto snapshot = on_a.load();
  EXPECT_EQ(serial_of(snapshot, "example.com."), j.agreed_serial());
  EXPECT_EQ(ask(snapshot, "www.example.com.", rr_type::a).answers.size(), 1u);
  EXPECT_EQ(ask(snapshot, "ftp.example.com.", rr_type::a).answers.size(), 1u);
  // The dropped seed's parts are swept once the agreed serial passes them, as
  // every entry no serial names is: none is left in the store.
  on_a.settle("example.com");
  for (const auto& entry : Journalled::entries(on_a)) EXPECT_FALSE(dropped.count(entry)) << entry;
}

// A zone shaped as the largest one served (a CNAME, three SRV sets, the apex
// A set of four and one host's A; documentation addresses), signed, with the
// mail records it is to take: its seed entry, stored signatures in it, is
// measured and kept far below the bound.
TEST(Zones, ASignedZoneOfTheLargestShapeSeedsInOneSmallEntry) {
  SignedJournalled j;
  manannan::daemon::DagdaStore zones_store(j.a.api());
  Zones zones(zones_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.signed_journal());
  zones.open();
  j.make(zones);
  const std::vector<RecordSet> sets{
      {"_" + std::string(32, 'a') + ".example.com.", "CNAME", 300, {std::string(32, 'b') + "." + std::string(32, 'c') + ".acm-validations.example.net."}},
      {"_sip._udp.example.com.", "SRV", 300, {"10 10 5060 host.example.com."}},
      {"_sip._tcp.example.com.", "SRV", 300, {"10 10 5060 host.example.com."}},
      {"_sips._tcp.example.com.", "SRV", 300, {"10 10 5061 host.example.com."}},
      {"example.com.", "A", 300, {"192.0.2.1", "192.0.2.2", "198.51.100.3", "203.0.113.4"}},
      {"host.example.com.", "A", 300, {"192.0.2.1"}},
      {"mx.example.com.", "A", 300, {"192.0.2.1"}},
      {"mail.example.com.", "A", 300, {"192.0.2.1"}},
      {"admin.mail.example.com.", "A", 300, {"192.0.2.1"}},
      {"example.com.", "MX", 300, {"10 mx.example.com."}},
      {"example.com.", "TXT", 300, {"\"v=spf1 mx -all\""}},
      {"_dmarc.example.com.", "TXT", 300, {"\"v=DMARC1; p=none; rua=mailto:dmarc@example.com\""}},
      {"_smtp._tls.example.com.", "TXT", 300, {"\"v=TLSRPTv1; rua=mailto:tlsrpt@example.com\""}},
      {"e.mail._domainkey.example.com.", "TXT", 300, {"\"v=DKIM1; k=ed25519; p=" + std::string(44, 'A') + "\""}},
      {"r.mail._domainkey.example.com.", "TXT", 300, {"\"v=DKIM1; k=rsa; p=" + std::string(230, 'A') + "\" \"" + std::string(162, 'A') + "\""}},
  };
  zones.apply_batch("example.com", sets, {}, {});
  // A seed of the whole zone, as a lost agreed serial forces.
  j.agreed.lose();
  zones.put_record_set("example.com", www);
  const auto seed = entry_size(zones, j.agreed_serial());
  ::testing::Test::RecordProperty("signed_seed_entry_octets", std::to_string(seed));
  EXPECT_FALSE(zones.values("sig/example.com./", Zones::Bound{}).empty());
  EXPECT_LT(seed, 64u * 1024u);
  EXPECT_LT(seed * 1000, manannan::daemon::journal_entry_max);
}

// A seed that keeps failing leaves no more than its last attempt: each new
// attempt clears the parts of an earlier one, which could never land (its
// first part, written last, is missing).
TEST(Zones, ASeedFailingTwiceLeavesOnlyItsLastAttempt) {
  Journalled j;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  j.agreed.lose();
  Journal small = j.journal();
  small.entry_octets = 512;
  manannan::daemon::DagdaStore seeding_store(j.a.api());
  int lost_at = 2;
  JournalCommits lost(seeding_store, [&](int commit) {
    if (commit == lost_at) throw std::runtime_error("lost between the seed's parts");
  });
  Zones seeding(lost, std::chrono::seconds(30), {}, {}, Zones::default_tries, small);
  seeding.open();
  const auto before = Journalled::entries(on_a);
  const auto dropped_now = [&] {
    std::set<std::string> dropped;
    for (const auto& entry : Journalled::entries(on_a))
      if (!before.count(entry)) dropped.insert(entry);
    return dropped;
  };
  EXPECT_THROW(seeding.put_record_set("example.com", mail), std::runtime_error);
  const auto first = dropped_now();
  EXPECT_EQ(first.size(), 1u);
  // Lost again, at the second part of the next attempt, with no change between.
  lost_at = lost.commits + 2;
  EXPECT_THROW(seeding.put_record_set("example.com", ftp), std::runtime_error);
  const auto second = dropped_now();
  EXPECT_EQ(second.size(), 1u);
  for (const auto& entry : first) EXPECT_FALSE(second.count(entry)) << entry;
  // Nothing of either is served.
  const auto snapshot = on_a.load();
  EXPECT_EQ(serial_of(snapshot, "example.com."), 2u);
  EXPECT_TRUE(ask(snapshot, "mail.example.com.", rr_type::a).answers.empty());
  EXPECT_TRUE(ask(snapshot, "ftp.example.com.", rr_type::a).answers.empty());
}

// Two nodes seeding the zone at once: neither clears the other's parts (an
// attempt clears only its own node's), so whichever is agreed is served
// whole, and the other is decided again after it; never a torn entry.
TEST(Zones, TwoSeedsAtOnceNeverServeATornEntry) {
  Journalled j;
  manannan::daemon::DagdaStore on_a_store(j.a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, j.journal());
  on_a.open();
  on_a.put_zone("example.com", example);
  on_a.put_record_set("example.com", www);
  j.agreed.lose();
  Journal small = j.journal();
  small.entry_octets = 512;
  // b's whole seed runs between a's first and second part.
  manannan::daemon::DagdaStore b_store(j.b.api());
  Zones on_b(b_store, std::chrono::seconds(30), {}, {}, Zones::default_tries, small);
  on_b.open();
  std::set<std::string> a_parts_before;
  std::set<std::string> a_parts_after;
  const auto journal_keys = [&] {
    std::set<std::string> keys;
    for (const auto& [key, value] : on_a.values("journal/example.com./", Zones::Bound{})) keys.insert(key);
    return keys;
  };
  manannan::daemon::DagdaStore seeding_store(j.a.api());
  const auto before_seed = journal_keys();
  JournalCommits interleaved(seeding_store, [&](int commit) {
    if (commit != 2) return;
    for (const auto& key : journal_keys())
      if (!before_seed.count(key)) a_parts_before.insert(key);
    EXPECT_TRUE(dagda::test::wait_until([&] {
      on_b.converge();
      return !Journalled::entries(on_b).empty();
    }));
    on_b.put_record_set("example.com", ftp);
    on_a.converge();
    a_parts_after = journal_keys();
  });
  Zones seeding(interleaved, std::chrono::seconds(30), {}, {}, Zones::default_tries, small);
  seeding.open();
  seeding.put_record_set("example.com", mail);
  EXPECT_GT(interleaved.commits, 2);
  // a's first part survived b's seed.
  ASSERT_FALSE(a_parts_before.empty());
  for (const auto& key : a_parts_before) EXPECT_TRUE(a_parts_after.count(key)) << key;
  // Both changes are served, whole, at the agreed serial, on both nodes.
  for (Zones* zones : {&on_a, &on_b}) {
    EXPECT_TRUE(dagda::test::wait_until([&] {
      zones->converge();
      zones->settle("example.com");
      return !ask(zones->load(), "mail.example.com.", rr_type::a).answers.empty();
    }));
    const auto snapshot = zones->load();
    EXPECT_EQ(serial_of(snapshot, "example.com."), j.agreed_serial());
    for (const auto* name : {"www.example.com.", "mail.example.com.", "ftp.example.com."})
      EXPECT_EQ(ask(snapshot, name, rr_type::a).answers.size(), 1u) << name;
  }
}
