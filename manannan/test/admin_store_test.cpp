//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin API's backend over the store (spec 11.1): a change batch and its
// record written in one commit, its status PENDING until each live serving
// node has acknowledged it from the snapshot it serves, INSYNC after, and
// SUPERSEDED once a set it wrote holds something else; on a two-node cluster
// on loopback.

#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "manannan/admin/store_backend.h"
#include "manannan/daemon/admin_log.h"
#include "manannan/daemon/dagda_store.h"
#include "manannan/daemon/majority.h"
#include "manannan/daemon/upstream.h"
#include "manannan/daemon/zones.h"
#include "manannan/dns/dnssec.h"
#include "manannan/test/fixtures/crypto.h"

namespace {
using namespace manannan::admin;
using manannan::daemon::AdminLog;
using manannan::daemon::owed_acknowledgements;
using manannan::daemon::RecordSet;
using manannan::daemon::SetKey;
using manannan::daemon::Zones;
using manannan::daemon::ZoneSettings;

const ZoneSettings example{"ns1.example.com.", "hostmaster.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com.", "ns2.example.net."}};
const std::string node_a(32, 'a');
const std::string node_b(32, 'b');

std::int64_t now_ns() { return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

NodeInfo serving_node(const std::string& id) {
  NodeInfo node{id};
  node.active = node.serves = true;
  return node;
}

// The node's side, over `roster`, with no threshold key; what it is warned of kept in `warnings`.
NodeSources sources(std::vector<NodeInfo>& roster, std::vector<std::string>& warnings) {
  NodeSources out;
  out.nodes = [&roster] { return roster; };
  out.majority = [] { return manannan::daemon::Majority{true, 1, 1, 1}; };
  out.status = [] { return ClusterStatus{node_a, "0.5.0", {}, 0, {"a repair"}}; };
  out.key = [] { return std::nullopt; };
  out.signed_set = [](const std::string&) { return std::nullopt; };
  // node_a has recorded an IPv4 address, for the sets bound to it.
  out.bindings = [] {
    manannan::daemon::Bindings bindings;
    bindings.now_ns = now_ns();
    bindings.nodes[node_a] = {"192.0.2.10", "", now_ns(), true, true};
    return bindings;
  };
  out.warn = [&warnings](const std::string& line) { warnings.push_back(line); };
  return out;
}

// A batch as the route makes it, its changes keyed.
Batch batch_of(Backend& backend, std::vector<Change> changes, std::string comment = "web") {
  for (auto& change : changes) change.set = keyed(change.set);
  return {backend.new_id(), "example.com.", std::move(comment), std::move(changes), "lugh:e", now_ns()};
}

TEST(AdminStore, AcknowledgementsOwedAreThoseOfRecordsNotYetAcknowledged) {
  const std::string one = "batch/example.com./" + std::string(32, '1');
  const std::string two = "batch/example.com./" + std::string(32, '2');
  const std::vector<std::string> keys{one, one + "/ack/" + node_a, two, two + "/ack/" + node_b};
  EXPECT_EQ(owed_acknowledgements(keys, node_a), std::vector<std::string>{two + "/ack/" + node_a});
  EXPECT_EQ(owed_acknowledgements(keys, node_b), std::vector<std::string>{one + "/ack/" + node_b});
  // An acknowledgement alone is not a record, and a key that is not a batch's is passed over.
  EXPECT_TRUE(owed_acknowledgements({one + "/ack/" + node_b, "batch/nothing"}, node_a).empty());
  EXPECT_THROW(manannan::daemon::batch_key("example.com", "nope"), std::invalid_argument);
  EXPECT_EQ(manannan::daemon::batch_key("Example.COM", std::string(32, 'f')), "batch/example.com./" + std::string(32, 'f'));
}

TEST(AdminStore, ABatchRecordReadsBackAndRefusesWhatIsNotOne) {
  const manannan::test::Sha256Ports crypto;
  Batch batch{std::string(32, 'c'), "example.com.", "", {{Action::create, {"www.example.com.", "A", 60, {"192.0.2.1"}}}}, "lugh:e", 7};
  batch.changes.push_back({Action::remove, {"old.example.com.", "A", 60, {"192.0.2.9"}, {}, false, std::nullopt, "office"}});
  batch.changes.push_back({Action::upsert, {"mx.example.com.", "MX", 60, {"10 mx.example.net."}}});
  const Resolved resolved{{batch.changes[0].set}, {SetKey{"old.example.com.", "A", "office"}}};
  std::vector<BatchWrite> writes;
  const auto read = read_batch_record("example.com.", batch.id, encode_batch_record(batch, resolved, crypto.sha256), &writes);
  EXPECT_EQ(read.submitted_by, "lugh:e");
  EXPECT_EQ(read.submitted_ns, 7);
  EXPECT_TRUE(read.comment.empty());
  ASSERT_EQ(read.changes.size(), 3u);
  EXPECT_EQ(read.changes[1].action, Action::remove);
  EXPECT_EQ(read.changes[1].set.view, "office");
  EXPECT_EQ(read.changes[2].action, Action::upsert);
  ASSERT_EQ(writes.size(), 2u);
  EXPECT_EQ(writes[0].digest.size(), 64u);
  EXPECT_EQ(writes[1].key, (SetKey{"old.example.com.", "A", "office"}));
  EXPECT_TRUE(writes[1].digest.empty());
  // Without a place for the writes, the batch alone.
  EXPECT_EQ(read_batch_record("example.com.", batch.id, encode_batch_record(batch, resolved, crypto.sha256), nullptr).changes.size(), 3u);

  for (const auto* bad :
       {"not json", R"({"submitted_by":"x","submitted_ns":"1","changes":[],"writes":[]})", R"({"submitted_by":"x","submitted_ns":1,"changes":{},"writes":[]})",
        R"({"submitted_by":"x","submitted_ns":1,"changes":[{"name":"a.","type":"A","action":"RENAME"}],"writes":[]})",
        R"({"submitted_by":"x","submitted_ns":1,"changes":[{"name":"a.","type":"A","view":1,"action":"CREATE"}],"writes":[]})",
        R"({"submitted_by":"x","submitted_ns":1,"changes":[],"writes":[],"extra":1})"})
    EXPECT_THROW(read_batch_record("example.com.", batch.id, bad, nullptr), std::runtime_error) << bad;
}

// A batch recorded before its type had a mnemonic named it TYPEnnn: read
// back, the type is the mnemonic the zone's sets now carry, so the batch is
// not taken as superseded for the spelling alone.
TEST(AdminStore, ABatchRecordReadsATypeUnderItsMnemonic) {
  std::vector<BatchWrite> writes;
  const auto read = read_batch_record("example.com.", std::string(32, 'c'),
                                      R"({"submitted_by":"x","submitted_ns":1,
                                          "changes":[{"name":"t.example.com.","type":"TYPE52","action":"UPSERT"}],
                                          "writes":[{"name":"t.example.com.","type":"TYPE52","digest":"ab"},{"name":"u.example.com.","type":"TYPE65280"}]})",
                                      &writes);
  ASSERT_EQ(read.changes.size(), 1u);
  EXPECT_EQ(read.changes[0].set.type, "TLSA");
  ASSERT_EQ(writes.size(), 2u);
  EXPECT_EQ(writes[0].key.type, "TLSA");
  EXPECT_EQ(writes[1].key.type, "TYPE65280");
}

TEST(AdminStore, ABatchIsPendingUntilEveryServingNodeHoldsItThenInSync) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  auto& b = cluster.add("b");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  bool every_member = false;
  manannan::daemon::DagdaStore on_a_store(a.api());
  Zones on_a(on_a_store, std::chrono::seconds(30), {}, [&] { return every_member; });
  manannan::daemon::DagdaStore on_b_store(b.api());
  Zones on_b(on_b_store);
  on_a.open();
  on_b.open();
  std::vector<NodeInfo> roster{serving_node(node_a), serving_node(node_b), NodeInfo{std::string(32, 'c')}};
  manannan::daemon::DagdaStore log_store(a.api());
  AdminLog log(log_store);
  log.open();
  std::vector<std::string> warnings;
  const manannan::test::Sha256Ports crypto;
  manannan::test::CountingEntropy entropy;

  StoreBackend backend(on_a, log, crypto.sha256, entropy, sources(roster, warnings));

  backend.create_zone("example.com", example);
  EXPECT_THROW(backend.create_zone("example.com", example), manannan::daemon::AlreadyExists);
  const auto stamp = [&backend] { return backend.zone("example.com")->stamp; };
  EXPECT_EQ(backend.origins(), std::vector<std::string>{"example.com."});
  ASSERT_TRUE(backend.zone("example.com"));
  const auto id = backend.new_id();
  EXPECT_EQ(id.size(), 32u);
  EXPECT_NE(id, backend.new_id());

  const RecordSet www{"www.example.com.", "A", 60, {"192.0.2.1"}};
  auto batch = batch_of(backend, {{Action::create, www}});
  backend.submit(batch, {{www}, {}}, stamp());
  auto held = backend.batch("example.com", batch.id);
  ASSERT_TRUE(held);
  EXPECT_EQ(held->status, BatchStatus::pending);
  EXPECT_EQ(held->behind, (std::vector<std::string>{node_a, node_b}));
  EXPECT_EQ(held->comment, "web");
  EXPECT_EQ(backend.zone("example.com")->sets.size(), 1u);

  // a serves it and acknowledges it once; b, once its replica holds it.
  EXPECT_EQ(on_a.acknowledge(node_a, on_a.load().batches, now_ns()), 1u);
  EXPECT_EQ(on_a.acknowledge(node_a, on_a.load().batches, now_ns()), 0u);
  EXPECT_EQ(backend.batch("example.com", batch.id)->behind, std::vector<std::string>{node_b});
  EXPECT_TRUE(dagda::test::wait_until([&] { return on_b.acknowledge(node_b, on_b.load().batches, now_ns()) == 1; })) << "b never held the batch";
  EXPECT_TRUE(dagda::test::wait_until([&] { return backend.batch("example.com", batch.id)->status == BatchStatus::insync; }))
      << "a never saw b's acknowledgement";
  // A node that is down, or no longer serves, holds nothing back.
  roster[1].active = false;
  EXPECT_EQ(backend.batch("example.com", batch.id)->status, BatchStatus::insync);

  // A later change to the set it wrote supersedes it; so does a set it removed coming back.
  on_a.put_record_set("example.com", {"www.example.com", "A", 60, {"192.0.2.2"}});
  EXPECT_EQ(backend.batch("example.com", batch.id)->status, BatchStatus::superseded);
  const RecordSet moved{"www.example.com.", "A", 60, {"192.0.2.2"}};
  auto removal = batch_of(backend, {{Action::remove, moved}});
  backend.submit(removal, {{}, {SetKey{"www.example.com.", "A"}}}, stamp());
  EXPECT_EQ(backend.batch("example.com", removal.id)->status, BatchStatus::pending);
  on_a.put_record_set("example.com", moved);
  EXPECT_EQ(backend.batch("example.com", removal.id)->status, BatchStatus::superseded);
  // A set it wrote, removed since.
  auto mail = batch_of(backend, {{Action::create, {"mail.example.com.", "A", 60, {"192.0.2.25"}}}});
  backend.submit(mail, {{{"mail.example.com.", "A", 60, {"192.0.2.25"}}}, {}}, stamp());
  on_a.remove_record_set("example.com", "mail.example.com", "A");
  EXPECT_EQ(backend.batch("example.com", mail.id)->status, BatchStatus::superseded);

  // A record past the store's bound is refused before anything is written.
  auto large = batch_of(backend, {{Action::create, {"big.example.com.", "A", 60, {"192.0.2.3"}}}}, std::string(most_batch_record, 'x'));
  try {
    backend.submit(large, {{{"big.example.com.", "A", 60, {"192.0.2.3"}}}, {}}, stamp());
    ADD_FAILURE() << "a batch past the bound was taken";
  } catch (const ApiError& error) {
    EXPECT_EQ(error.code(), "too_large");
  }
  EXPECT_FALSE(backend.batch("example.com", large.id));

  // A set bound to a node whose address this node knows is taken, checked
  // against the node's bindings and not an empty view of the nodes.
  const RecordSet bound{"mx1.example.com.", "A", 60, {}, {node_a}};
  auto binding = batch_of(backend, {{Action::create, bound}});
  EXPECT_NO_THROW(backend.submit(binding, {{bound}, {}}, stamp()));
  // A set whose text passes the store's bound is written in wire form once
  // every member reads it, and refused before; one past it even so is
  // refused; nothing refused is written.
  std::string escaped = "\"";
  for (int octet = 0; octet < 255; ++octet) escaped += "\\001";
  escaped += '"';
  const auto strings = [&](std::size_t n) {
    std::string text = escaped;
    for (std::size_t i = 1; i < n; ++i) text += " " + escaped;
    return text;
  };
  const RecordSet wide{"wide.example.com.", "TXT", 60, {strings(250)}};
  auto early = batch_of(backend, {{Action::create, wide}});
  try {
    backend.submit(early, {{wide}, {}}, stamp());
    ADD_FAILURE() << "wire form was written before every member reads it";
  } catch (const ApiError& error) {
    EXPECT_EQ(error.code(), "too_large");
  }
  EXPECT_FALSE(backend.batch("example.com", early.id));
  every_member = true;
  auto taken = batch_of(backend, {{Action::create, wide}});
  backend.submit(taken, {{wide}, {}}, stamp());
  ASSERT_TRUE(backend.batch("example.com", taken.id));
  // Its digest is the set's, not the form's: a member that cannot read wire
  // form coming does not make it superseded.
  every_member = false;
  EXPECT_NE(backend.batch("example.com", taken.id)->status, BatchStatus::superseded);
  every_member = true;
  const RecordSet wider{"wider.example.com.", "TXT", 60, {strings(200), strings(201)}};
  auto refused = batch_of(backend, {{Action::create, wider}});
  try {
    backend.submit(refused, {{wider}, {}}, stamp());
    ADD_FAILURE() << "a set past the store's bound in wire form was taken";
  } catch (const ApiError& error) {
    EXPECT_EQ(error.code(), "too_large");
  }
  EXPECT_FALSE(backend.batch("example.com", refused.id));

  // No such batch, an id this API never gives, and a zone removed with its batches.
  EXPECT_FALSE(backend.batch("example.com", std::string(32, '0')));
  EXPECT_FALSE(backend.batch("example.com", "nope"));
  // Decided from the zone as it was before: refused, and nothing is written.
  const auto before = stamp();
  on_a.put_record_set("example.com", {"www.example.com", "A", 60, {"192.0.2.4"}});
  const auto kept = stamp();
  ZoneSettings other = example;
  other.minimum = 1;
  EXPECT_THROW(backend.put_zone("example.com", other, before), manannan::daemon::ZoneChanged);
  EXPECT_THROW(backend.submit(mail, {{}, {SetKey{"www.example.com.", "A"}}}, before), manannan::daemon::ZoneChanged);
  EXPECT_THROW(backend.remove_zone("example.com", before), manannan::daemon::ZoneChanged);
  EXPECT_EQ(stamp(), kept);
  EXPECT_EQ(backend.zone("example.com")->settings, example);
  backend.put_zone("example.com", other, kept);
  EXPECT_EQ(backend.zone("example.com")->settings, other);

  backend.remove_zone("example.com", stamp());
  EXPECT_FALSE(backend.zone("example.com"));
  EXPECT_TRUE(on_a.batch("example.com", batch.id).empty());
  EXPECT_FALSE(backend.batch("example.com", batch.id));
}

// Update keys kept in the zones' space, the sealing keys the node's, and the
// random octets a secret takes.
TEST(AdminStore, UpdateKeysInTheStore) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  manannan::daemon::DagdaStore log_store(a.api());
  AdminLog log(log_store);
  log.open();
  std::vector<NodeInfo> roster;
  std::vector<std::string> warnings;
  auto node_side = sources(roster, warnings);
  const std::vector<std::uint8_t> sealing{7};
  node_side.sealing_keys = [&sealing] { return std::map<std::string, std::vector<std::uint8_t>>{{node_a, sealing}}; };
  node_side.seal = [](std::span<const std::uint8_t> secret, std::span<const std::uint8_t> to, const std::string& context) -> std::optional<std::string> {
    return context + ":" + std::to_string(to.size()) + ":" + std::to_string(secret.size());
  };
  std::vector<std::string> staged;
  node_side.stage_roll = [&staged](const std::string& origin, const std::string& name, bool external) -> std::optional<std::vector<std::uint8_t>> {
    staged.push_back(origin + " " + name + (external ? " external" : ""));
    return std::nullopt;
  };
  int retired_asked = 0;
  node_side.retired = [&retired_asked] {
    ++retired_asked;
    return std::set<std::string>{};
  };
  const manannan::test::Sha256Ports crypto;
  manannan::test::CountingEntropy entropy;

  bool on_majority = true;
  node_side.majority = [&on_majority] { return manannan::daemon::Majority{on_majority, 1, 2, 3}; };
  // A node side with no bindings source is refused at wiring, not served with empty bindings.
  auto unbound = node_side;
  unbound.bindings = nullptr;
  EXPECT_THROW(StoreBackend(zones, log, crypto.sha256, entropy, std::move(unbound)), std::invalid_argument);
  StoreBackend backend(zones, log, crypto.sha256, entropy, std::move(node_side));

  EXPECT_EQ(backend.sealing_keys().at(node_a), sealing);
  const auto secret = backend.random_octets(32);
  EXPECT_EQ(backend.seal(secret, sealing, "update-key/k/a"), "update-key/k/a:1:32");
  EXPECT_EQ(secret.size(), 32u);
  EXPECT_NE(secret, backend.random_octets(32));
  backend.create_zone("example.com", example);
  const manannan::daemon::UpdateKey made{"k.example.com.", "example.com.", "example.com.", 600, {{node_a, "00"}}, "01"};
  backend.create_update_key(made);
  EXPECT_THROW(backend.create_update_key(made), manannan::daemon::AlreadyExists);
  ASSERT_EQ(backend.update_keys().size(), 1u);
  EXPECT_EQ(backend.update_keys().at("k.example.com.").lifetime, 600u);
  // A roll: staged by the node, which holds the sealer; reported, committed
  // and aborted over the zones, the retired asked of the node.
  EXPECT_FALSE(backend.stage_roll("example.com.", "k.example.com.", true));
  EXPECT_EQ(staged, std::vector<std::string>{"example.com. k.example.com. external"});
  EXPECT_EQ(backend.roll_report("k.example.com.", 1000).state, manannan::daemon::RollReport::State::none);
  EXPECT_EQ(retired_asked, 1);
  EXPECT_THROW(backend.commit_roll("example.com.", "k.example.com."), manannan::daemon::RollRefused);
  EXPECT_THROW(backend.abort_roll("example.com.", "k.example.com."), manannan::daemon::RollRefused);
  backend.remove_update_key("example.com.", "k.example.com.");
  EXPECT_TRUE(backend.update_keys().empty());
  // A zone removed takes its update keys with it, and leaves another zone's.
  backend.create_zone("example.org", example);
  auto again = made;
  again.id = "02";  // a key made again is another making
  backend.create_update_key(again);
  backend.create_update_key({"k.example.org.", "example.org.", "example.org.", 600, {{node_a, "00"}}, "03"});
  ASSERT_EQ(backend.update_keys().size(), 2u);
  backend.remove_zone("example.com", backend.zone("example.com")->stamp);
  const auto left = backend.update_keys();
  ASSERT_EQ(left.size(), 1u);
  EXPECT_EQ(left.begin()->first, "k.example.org.");
  // Keys are merged data (Decision 172): with no majority one is made and
  // removed all the same, and a roll is asked for as ever.
  on_majority = false;
  backend.create_update_key({"k2.example.org.", "example.org.", "example.org.", 600, {{node_a, "00"}}, "04"});
  EXPECT_EQ(backend.update_keys().size(), 2u);
  backend.remove_update_key("example.org.", "k.example.org.");
  EXPECT_EQ(backend.update_keys().size(), 1u);
  EXPECT_FALSE(backend.stage_roll("example.org.", "k2.example.org.", false));
  EXPECT_EQ(staged.size(), 2u);
  EXPECT_THROW(backend.commit_roll("example.org.", "k2.example.org."), manannan::daemon::RollRefused);
  EXPECT_THROW(backend.abort_roll("example.org.", "k2.example.org."), manannan::daemon::RollRefused);
}

TEST(AdminStore, StatusDnssecAndTheChangeLogFromTheStores) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  manannan::daemon::DagdaStore log_store(a.api());
  AdminLog log(log_store);
  log.open();
  std::vector<NodeInfo> roster{serving_node(node_a)};
  std::vector<std::string> warnings;
  auto node_side = sources(roster, warnings);
  std::optional<manannan::daemon::ThresholdKey> key;
  node_side.key = [&key] { return key; };
  std::string asked;
  node_side.signed_set = [&asked](const std::string& origin) {
    asked = origin;
    return std::optional(manannan::daemon::SignedKeySet{{}, {}, 1234});
  };
  const manannan::test::Sha256Ports crypto;
  manannan::test::CountingEntropy entropy;

  StoreBackend backend(zones, log, crypto.sha256, entropy, std::move(node_side));

  ZoneSettings signed_zone = example;
  signed_zone.dnssec = true;
  backend.create_zone("example.com", signed_zone);
  const auto status = backend.status();
  EXPECT_EQ(status.node, node_a);
  EXPECT_EQ(status.zones, 1u);
  EXPECT_EQ(status.nodes.size(), 1u);
  EXPECT_EQ(status.repairs, std::vector<std::string>{"a repair"});
  EXPECT_EQ(backend.nodes().size(), 1u);

  // Each node's published zone-signing keys; one that is not an Ed25519 DNSKEY is left out.
  const manannan::test::DnssecAdapters dnssec;
  const auto zsk = manannan::daemon::zone_signing_dnskey(manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer));
  zones.publish_keys(node_a, {zsk, {1, 2, 3}});
  auto state = backend.dnssec("Example.COM");
  ASSERT_TRUE(state);
  EXPECT_TRUE(state->signing);
  ASSERT_EQ(state->keys.size(), 1u);
  EXPECT_EQ(state->keys[0].role, "ZSK");
  EXPECT_EQ(state->keys[0].node, node_a);
  EXPECT_EQ(state->keys[0].key_tag, manannan::dns::key_tag(zsk));
  EXPECT_EQ(state->keys[0].dnskey.rfind("256 3 15 ", 0), 0u) << state->keys[0].dnskey;
  EXPECT_TRUE(state->ds.empty());
  EXPECT_EQ(state->signed_until, 1234u);
  EXPECT_EQ(asked, "example.com.");

  // With the threshold key: its DNSKEY first, the DS to give the parent, and its holders.
  key = manannan::daemon::ThresholdKey{1, std::vector<std::uint8_t>(32, 0x42), 2, {node_a, std::string(32, 'b')}, {}, 15};
  state = backend.dnssec("example.com");
  ASSERT_EQ(state->keys.size(), 2u);
  EXPECT_EQ(state->keys[0].role, "KSK");
  std::string base64;
  for (int i = 0; i < 10; ++i) base64 += "QkJC";  // 0x42 0x42 0x42
  EXPECT_EQ(state->keys[0].dnskey, "257 3 15 " + base64 + "QkI=");
  ASSERT_EQ(state->ds.size(), 1u);
  const std::string digest = state->ds[0].substr(state->ds[0].rfind(' ') + 1);
  EXPECT_EQ(state->ds[0], std::to_string(state->keys[0].key_tag) + " 15 2 " + digest);
  EXPECT_EQ(digest.size(), 64u);
  EXPECT_EQ(digest.find_first_not_of("0123456789ABCDEF"), std::string::npos);
  EXPECT_EQ(state->threshold, 2u);
  EXPECT_EQ(state->holders.size(), 2u);
  EXPECT_FALSE(backend.dnssec("example.org"));

  // The change log: newest first, in pages, an entry that cannot be read left out and told.
  for (const auto* id : {"00000000000000000001-aaaaaaaa", "00000000000000000002-bbbbbbbb", "00000000000000000003-cccccccc"})
    backend.record({id, now_ns(), "lugh:e", "zone.update", "example.com.", ""});
  log.append("00000000000000000004-dddddddd", "not json", now_ns());
  auto entries = backend.audit(std::nullopt, 2);
  ASSERT_EQ(entries.size(), 1u);  // the newest two, one of them unreadable
  EXPECT_EQ(entries[0].id, "00000000000000000003-cccccccc");
  EXPECT_EQ(entries[0].who, "lugh:e");
  ASSERT_EQ(warnings.size(), 1u);
  entries = backend.audit("00000000000000000003-cccccccc", 10);
  ASSERT_EQ(entries.size(), 2u);
  EXPECT_EQ(entries[1].id, "00000000000000000001-aaaaaaaa");
  EXPECT_TRUE(backend.audit(std::nullopt, 0).empty());

  for (const auto* bad : {R"({"at_ns":"1","who":"w","action":"a","target":"t"})", R"({"at_ns":1,"who":"w","action":"a","target":"t","x":1})"})
    EXPECT_THROW(read_audit_entry("id", bad), std::runtime_error) << bad;
  EXPECT_EQ(read_audit_entry("id", encode_audit_entry({"id", 5, "w", "a", "t", "d"})).detail, "d");

  // A log that cannot be written: the change stands, the node's log is told.
  manannan::daemon::DagdaStore unopened_store(a.api());
  AdminLog unopened(unopened_store);
  std::vector<NodeInfo> none;

  StoreBackend failing(zones, unopened, crypto.sha256, entropy, sources(none, warnings));
  failing.record({"00000000000000000005-eeeeeeee", now_ns(), "lugh:e", "zone.delete", "example.com.", ""});
  EXPECT_EQ(warnings.size(), 2u);

  // The space's other registers: the sessions and the local administrator.
  EXPECT_FALSE(log.get("session/none"));
  log.put("session/a", "held");
  log.put("session/b", "for a while", now_ns() + 3'600'000'000'000);
  EXPECT_EQ(log.get("session/a"), "held");
  EXPECT_EQ(log.get("session/b"), "for a while");
  log.remove("session/a");
  EXPECT_FALSE(log.get("session/a"));
  EXPECT_THROW(unopened.get("session/a"), std::runtime_error);
  EXPECT_THROW(unopened.put("session/a", "x"), std::runtime_error);
  EXPECT_THROW(unopened.remove("session/a"), std::runtime_error);
}

// The change log read past one page; and stores that cannot be read, which
// the status and the log say.
TEST(AdminStore, ReadsTheChangeLogAcrossPagesAndSaysWhatItCannotRead) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  manannan::daemon::DagdaStore zones_store(a.api());
  Zones zones(zones_store);
  zones.open();
  manannan::daemon::DagdaStore log_store(a.api());
  AdminLog log(log_store);
  log.open();
  std::vector<NodeInfo> roster{serving_node(node_a)};
  std::vector<std::string> warnings;
  const manannan::test::Sha256Ports crypto;
  manannan::test::CountingEntropy entropy;

  StoreBackend backend(zones, log, crypto.sha256, entropy, sources(roster, warnings));

  for (int i = 1; i <= 300; ++i) {
    std::string id = std::to_string(i);
    id = std::string(20 - id.size(), '0') + id + "-aaaaaaaa";
    log.append(id, encode_audit_entry({id, now_ns(), "lugh:e", "zone.update", "example.com.", ""}), now_ns());
  }
  const auto entries = backend.audit(std::nullopt, 300);
  ASSERT_EQ(entries.size(), 300u);
  EXPECT_EQ(entries.front().id, "00000000000000000300-aaaaaaaa");
  EXPECT_EQ(entries.back().id, "00000000000000000001-aaaaaaaa");
  EXPECT_TRUE(warnings.empty());

  manannan::daemon::DagdaStore unopened_zones_store(a.api());
  Zones unopened_zones(unopened_zones_store);
  manannan::daemon::DagdaStore unopened_log_store(a.api());
  AdminLog unopened_log(unopened_log_store);

  StoreBackend failing(unopened_zones, unopened_log, crypto.sha256, entropy, sources(roster, warnings));
  EXPECT_THROW(failing.status(), std::runtime_error);
  EXPECT_THROW(failing.audit(std::nullopt, 1), std::runtime_error);
}

// F4: the registry's records and removals as the API shows them: each record
// as one line of YAML flow, never a secret (the store holds none there), and
// the backend asks the node for them and for a removal.
TEST(AdminStore, UpstreamsAreTheStoresRegistryRecords) {
  const std::string one(64, 'a');
  const std::string old(64, 'b');
  const std::vector<manannan::daemon::ListedRecord> records{{"aws_route53", one, {node_a, YAML::Load("{name: one.example.com, type: A}")}}};
  const std::vector<manannan::daemon::Tombstone> removals{
      {"aws_route53", old, node_b, YAML::Load("{name: old.example.com}"), false, "differs", "A old. 198.51.100.7"}};
  const auto shown = upstreams_of(
      {{"aws_route53", YAML::Load("{ttl: 60, families: [ipv4], signing_region: us-east-1, on: true, none: ~}"), {}, {"credentials"}}}, records, removals);
  ASSERT_EQ(shown.registries.size(), 1u);
  EXPECT_EQ(shown.registries[0].plugin, "aws_route53");
  EXPECT_EQ(boost::json::value(shown.registries[0].settings),
            boost::json::parse(R"({"ttl":60,"families":["ipv4"],"signing_region":"us-east-1","on":true,"none":null})"));
  EXPECT_EQ(shown.registries[0].secrets, std::vector<std::string>{"credentials"});
  ASSERT_EQ(shown.records.size(), 1u);
  EXPECT_EQ(shown.records[0].plugin, "aws_route53");
  EXPECT_EQ(shown.records[0].digest, one);
  EXPECT_EQ(shown.records[0].node, node_a);
  EXPECT_EQ(shown.records[0].record, "{name: one.example.com, type: A}");
  ASSERT_EQ(shown.removed.size(), 1u);
  EXPECT_EQ(shown.removed[0].digest, old);
  EXPECT_EQ(shown.removed[0].node, node_b);
  EXPECT_EQ(shown.removed[0].record, "{name: old.example.com}");
  EXPECT_FALSE(shown.removed[0].owed);
  EXPECT_EQ(shown.removed[0].outcome, "differs");
  EXPECT_EQ(shown.removed[0].evidence, "A old. 198.51.100.7");

  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  manannan::daemon::DagdaStore store(a.api());
  Zones zones(store);
  manannan::daemon::DagdaStore log_store(a.api());
  AdminLog log(log_store);
  const manannan::test::Sha256Ports crypto;
  manannan::test::CountingEntropy entropy;
  std::vector<NodeInfo> roster;
  std::vector<std::string> warnings;
  auto from_node = sources(roster, warnings);
  std::vector<std::pair<std::string, std::string>> asked;
  from_node.upstreams = [&] { return shown; };
  from_node.remove_upstream_record = [&](const std::string& plugin, const std::string& digest) {
    asked.emplace_back(plugin, digest);
    return digest == one;
  };
  StoreBackend backend(zones, log, crypto.sha256, entropy, from_node);
  EXPECT_EQ(backend.upstreams().records.size(), 1u);
  EXPECT_TRUE(backend.remove_upstream_record("aws_route53", one));
  EXPECT_FALSE(backend.remove_upstream_record("aws_route53", old));
  EXPECT_EQ(asked.size(), 2u);

  // F5: an addition goes to the node as it is, and comes back as it answers.
  std::vector<std::string> added;
  from_node.add_upstream_record = [&](const std::string& plugin, const std::string& node, const std::string& record) {
    added.push_back(plugin + " " + node + " " + record);
    return AddedUpstream{AddedUpstream::Outcome::added, one, "", true};
  };
  from_node.put_upstream = [&](const std::string& plugin, const std::string& settings) {
    added.push_back(plugin + " " + settings);
    return manannan::admin::PutUpstream::replaced;
  };
  from_node.remove_upstream = [](const std::string&) { return manannan::admin::RemovedUpstream::has_records; };
  StoreBackend adding(zones, log, crypto.sha256, entropy, from_node);
  const auto answer = adding.add_upstream_record("aws_route53", node_b, R"({"name":"x"})");
  EXPECT_EQ(answer.outcome, AddedUpstream::Outcome::added);
  EXPECT_EQ(answer.digest, one);
  EXPECT_TRUE(answer.cleared);
  EXPECT_EQ(added, std::vector<std::string>{"aws_route53 " + node_b + R"( {"name":"x"})"});
  EXPECT_EQ(adding.put_upstream("aws_route53", R"({"ttl":60})"), manannan::admin::PutUpstream::replaced);
  EXPECT_EQ(added.back(), R"(aws_route53 {"ttl":60})");
  EXPECT_EQ(adding.remove_upstream("aws_route53"), manannan::admin::RemovedUpstream::has_records);
}

}  // namespace
