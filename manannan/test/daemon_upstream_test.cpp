//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The upstream settings in Dagda: a target's encoding and a node's addresses',
// a target founded from a node's own block without its secrets, the document
// each node's plugin reads, and the two register spaces on a two-node cluster
// on loopback.

#include <gtest/gtest.h>

#include <boost/asio/io_context.hpp>
#include <chrono>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "manannan/daemon/dagda_store.h"
#include "manannan/daemon/upstream.h"
#include "manannan/test/fixtures/crypto.h"

namespace {
using manannan::daemon::decode_addresses;
using manannan::daemon::decode_record;
using manannan::daemon::decode_target;
using manannan::daemon::document_for;
using manannan::daemon::encode_addresses;
using manannan::daemon::encode_record;
using manannan::daemon::encode_target;
using manannan::daemon::found_target;
using manannan::daemon::Target;
using manannan::daemon::Upstream;
using manannan::daemon::without_secrets;

const std::string node_a(32, 'a');
const std::string node_b(32, 'b');

YAML::Node yaml(const std::string& text) { return YAML::Load(text); }
std::string text(const YAML::Node& node) { return node.as<std::string>(); }
// The majority side, for an Upstream whose writes are not the test.
manannan::daemon::Majority whole_side() { return {true, 1, 1, 1}; }

TEST(Upstream, EncodesATargetAndBack) {
  const Target target{
      "aws_route53", yaml("{ttl: 60, endpoint: e}"), {{node_a, yaml("{name: a.example.com, hosted_zone_id: Z1}")}, {node_b, yaml("b")}}, {"credentials"}};
  const auto back = decode_target("aws_route53", encode_target(target));
  EXPECT_EQ(back.plugin, "aws_route53");
  EXPECT_EQ(text(back.settings["ttl"]), "60");
  ASSERT_EQ(back.records.size(), 2u);
  EXPECT_EQ(back.records[0].node, node_a);
  EXPECT_EQ(text(back.records[0].record["name"]), "a.example.com");
  EXPECT_EQ(back.records[1].node, node_b);
  EXPECT_EQ(text(back.records[1].record), "b");
  EXPECT_EQ(back.secrets, std::vector<std::string>{"credentials"});
  // Settings that are not a map are written as an empty one; a value naming none of the parts is an empty target.
  EXPECT_TRUE(decode_target("x", encode_target({"x", YAML::Node(), {}, {}})).settings.IsMap());
  const auto empty = decode_target("x", "{}");
  EXPECT_TRUE(empty.settings.IsMap());
  EXPECT_TRUE(empty.records.empty());
  EXPECT_TRUE(empty.secrets.empty());
}

TEST(Upstream, RefusesWhatIsNotATarget) {
  for (const char* value : {"[unclosed", "- a list", "{settings: [1]}", "{records: {}}", "{records: [x]}", "{records: [{node: [1], record: r}]}",
                            "{records: [{node: n}]}", "{secrets: x}", "{secrets: [[1]]}"})
    EXPECT_THROW(decode_target("x", value), std::runtime_error) << value;
}

TEST(Upstream, KeysARecordByItsContent) {
  const auto back = decode_record(encode_record({node_a, yaml("{name: a, zone: Z}")}));
  EXPECT_EQ(back.node, node_a);
  EXPECT_EQ(text(back.record["zone"]), "Z");
  for (const char* value : {"[unclosed", "- a list", "{node: n}", "{node: [1], record: r}"}) EXPECT_THROW(decode_record(value), std::runtime_error) << value;
  // The same content in another style or order is the same key; other content or another plugin is not.
  const manannan::test::Sha256Ports ports;
  const auto key = manannan::daemon::record_key(ports.sha256, "aws_route53", yaml("{name: a, zone: Z}"));
  EXPECT_EQ(key.rfind("record/aws_route53/", 0), 0u);
  EXPECT_EQ(key.size(), std::string("record/aws_route53/").size() + 64);
  EXPECT_EQ(manannan::daemon::record_key(ports.sha256, "aws_route53", yaml("zone: Z\nname: a\n")), key);
  EXPECT_NE(manannan::daemon::record_key(ports.sha256, "aws_route53", yaml("{name: b, zone: Z}")), key);
  EXPECT_NE(manannan::daemon::record_key(ports.sha256, "other", yaml("{name: a, zone: Z}")), key);
}

TEST(Upstream, EncodesANodesAddressesAndBack) {
  const auto back = decode_addresses(encode_addresses({"192.0.2.1", "2001:db8::1", 1234}));
  EXPECT_EQ(back.ipv4, "192.0.2.1");
  EXPECT_EQ(back.ipv6, "2001:db8::1");
  EXPECT_EQ(back.observed_ns, 1234);
  // What is missing reads as nothing.
  EXPECT_EQ(decode_addresses("{ipv4: 192.0.2.1}").ipv6, "");
  for (const char* value : {"[unclosed", "- a list"}) EXPECT_THROW(decode_addresses(value), std::runtime_error) << value;
}

TEST(Upstream, FoundsATargetWithoutItsSecrets) {
  const auto block = yaml(
      "{ttl: 60, credentials: {access_key_id: K, secret_access_key: S}, nested: {token: T, keep: 1}, records: [{name: a, credentials: {access_key_id: R}}, "
      "plain]}");
  const auto target = found_target("aws_route53", block, {"credentials", "nested.token", "absent.key", "ttl.deeper"}, node_a);
  EXPECT_FALSE(target.settings["credentials"].IsDefined());
  EXPECT_FALSE(target.settings["records"].IsDefined());
  EXPECT_FALSE(target.settings["nested"]["token"].IsDefined());
  EXPECT_EQ(text(target.settings["nested"]["keep"]), "1");
  EXPECT_EQ(text(target.settings["ttl"]), "60");
  ASSERT_EQ(target.records.size(), 2u);
  EXPECT_EQ(target.records[0].node, node_a);
  EXPECT_EQ(text(target.records[0].record["name"]), "a");
  EXPECT_FALSE(target.records[0].record["credentials"].IsDefined());
  EXPECT_EQ(text(target.records[1].record), "plain");
  EXPECT_EQ(target.secrets.size(), 4u);
  // The node's own block is left as it was.
  EXPECT_TRUE(block["credentials"].IsDefined());
  EXPECT_TRUE(block["records"][0]["credentials"].IsDefined());
  // A block that is not a map founds an empty target, and a value that is not a map has nothing to strip.
  EXPECT_TRUE(found_target("x", yaml("[1]"), {}, node_a).records.empty());
  EXPECT_EQ(text(without_secrets(yaml("text"), {"text"})), "text");
}

TEST(Upstream, GivesEachNodeItsOwnRecords) {
  const Target target{
      "aws_route53", yaml("{ttl: 60, endpoint: shared}"), {{node_a, yaml("{zone: Z, name: a}")}, {node_b, yaml("{name: b, zone: Z}")}}, {"credentials"}};
  const auto local = yaml(
      "manannan: {cadence: 5m}\n"
      "registry:\n"
      "  aws_route53:\n"
      "    endpoint: own\n"
      "    credentials: {access_key_id: K}\n"
      "    records:\n"
      "      - name: a\n"
      "        zone: Z\n"
      "        credentials: {access_key_id: R}\n"
      "      - {name: c, zone: Z}\n");
  const auto document = document_for(target, node_a, local);
  const auto block = document["registry"]["aws_route53"];
  // The shared settings, the node's own merged over them, and its own record, which lends its credentials.
  EXPECT_EQ(text(block["ttl"]), "60");
  EXPECT_EQ(text(block["endpoint"]), "own");
  EXPECT_EQ(text(block["credentials"]["access_key_id"]), "K");
  ASSERT_EQ(block["records"].size(), 1u);
  EXPECT_EQ(text(block["records"][0]["name"]), "a");
  EXPECT_EQ(text(block["records"][0]["credentials"]["access_key_id"]), "R");
  EXPECT_EQ(text(document["manannan"]["cadence"]), "5m");

  // b's record is the store's alone: the node's files list no such record.
  const auto other = document_for(target, node_b, local)["registry"]["aws_route53"];
  ASSERT_EQ(other["records"].size(), 1u);
  EXPECT_EQ(text(other["records"][0]["name"]), "b");
  EXPECT_FALSE(other["records"][0]["credentials"].IsDefined());

  // A node with no files of its own reads the shared settings; one with no record bound reads none.
  const auto bare = document_for(target, std::string(32, 'c'), YAML::Node())["registry"]["aws_route53"];
  EXPECT_EQ(text(bare["endpoint"]), "shared");
  EXPECT_EQ(bare["records"].size(), 0u);
  const auto no_registry = document_for(target, node_b, yaml("{registry: text}"))["registry"]["aws_route53"];
  EXPECT_EQ(text(no_registry["endpoint"]), "shared");

  // Records are matched by content, whatever their style or key order, lists and empty values included.
  const Target rich{"aws_route53", yaml("{}"), {{node_a, yaml("{families: [ipv4, ipv6], name: d, note: ~}")}}, {"credentials"}};
  const auto lent =
      document_for(rich, node_a,
                   yaml("registry:\n  aws_route53:\n    records:\n      - name: d\n        note:\n        families:\n          - ipv4\n          - ipv6\n"
                        "        credentials: {access_key_id: D}\n"))["registry"]["aws_route53"]["records"];
  ASSERT_EQ(lent.size(), 1u);
  EXPECT_EQ(text(lent[0]["credentials"]["access_key_id"]), "D");
  // A list in a different order is a different record.
  const auto unlent = document_for(
      rich, node_a,
      yaml("registry:\n  aws_route53:\n    records:\n      - {name: d, note: ~, families: [ipv6, ipv4], credentials: {access_key_id: D}}\n"))["registry"]
                                                                                                                                             ["aws_route53"]
                                                                                                                                             ["records"];
  ASSERT_EQ(unlent.size(), 1u);
  EXPECT_FALSE(unlent[0]["credentials"].IsDefined());
}

TEST(Upstream, KeepsTargetsAndAddressesOnEveryNode) {
  // Where the watch posts: made before the cluster, so it outlives the nodes.
  boost::asio::io_context io;
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  auto& b = cluster.add("b");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());

  const manannan::test::Sha256Ports ports;
  manannan::daemon::DagdaStore on_a_store(a.api());
  Upstream on_a(on_a_store, ports.sha256, whole_side);
  manannan::daemon::DagdaStore on_b_store(b.api());
  Upstream on_b(on_b_store, ports.sha256, whole_side);
  on_a.open();
  on_b.open();
  EXPECT_TRUE(on_a.targets().empty());
  int moves = 0;
  on_a.watch(io.get_executor(), [&] { ++moves; });

  on_a.put(Target{"aws_route53", yaml("{ttl: 60}"), {{node_a, yaml("a")}}, {"credentials"}});
  EXPECT_TRUE(dagda::test::wait_until([&] {
    const auto targets = on_b.targets();
    return targets.size() == 1 && targets[0].plugin == "aws_route53" && targets[0].records.size() == 1;
  })) << "b never held a's target";

  on_b.record(node_b, {"192.0.2.2", "", 7});
  EXPECT_TRUE(dagda::test::wait_until([&] {
    const auto addresses = on_a.addresses(node_b);
    return addresses && addresses->ipv4 == "192.0.2.2" && addresses->observed_ns == 7;
  })) << "a never held b's addresses";
  EXPECT_FALSE(on_a.addresses(node_a));

  // Writing the target again replaces its records; more than a page of them is read whole.
  Target many{"aws_route53", yaml("{ttl: 60}"), {}, {"credentials"}};
  for (int index = 0; index < 300; ++index) many.records.push_back({node_a, yaml("{name: r" + std::to_string(index) + "}")});
  on_a.put(many);
  ASSERT_EQ(on_a.targets().size(), 1u);
  EXPECT_EQ(on_a.targets()[0].records.size(), 300u);
  many.records.resize(1);
  on_a.put(many);
  EXPECT_EQ(on_a.targets()[0].records.size(), 1u);

  on_a.remove("aws_route53");
  EXPECT_TRUE(on_a.targets().empty());
  io.run();
  EXPECT_GE(moves, 2);
  // A second watch replaces the first; unwatching twice is harmless.
  on_a.watch(io.get_executor(), [] {});
  on_a.unwatch();
  on_a.unwatch();
}

// F5: each start adds the records a node's files gained since, so a record
// added after the first start reaches the store.
TEST(Upstream, ImportsEachNodesNewRecordsAtEachStart) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  auto& b = cluster.add("b");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const manannan::test::Sha256Ports ports;
  manannan::daemon::DagdaStore on_a_store(a.api());
  Upstream on_a(on_a_store, ports.sha256, whole_side);
  manannan::daemon::DagdaStore on_b_store(b.api());
  Upstream on_b(on_b_store, ports.sha256, whole_side);
  on_a.open();
  on_b.open();

  // a founds the target with its settings and two records.
  EXPECT_FALSE(on_a.imported(node_a));
  const Target from_a{"aws_route53", yaml("{ttl: 60}"), {{node_a, yaml("{name: one}")}, {node_a, yaml("{name: two}")}}, {"credentials"}};
  const auto founded = on_a.import(node_a, {from_a});
  ASSERT_EQ(founded.size(), 1u);
  EXPECT_EQ(founded[0].plugin, "aws_route53");
  EXPECT_EQ(founded[0].added, 2u);
  EXPECT_TRUE(founded[0].clashes.empty());
  EXPECT_TRUE(on_a.imported(node_a));
  // A restart with the same files adds nothing; one whose files gained "four" adds it.
  const auto again = on_a.import(node_a, {from_a});
  ASSERT_EQ(again.size(), 1u);
  EXPECT_EQ(again[0].added, 0u);
  EXPECT_TRUE(again[0].clashes.empty());
  const Target grown{
      "aws_route53", yaml("{ttl: 60}"), {{node_a, yaml("{name: one}")}, {node_a, yaml("{name: two}")}, {node_a, yaml("{name: four}")}}, {"credentials"}};
  const auto later = on_a.import(node_a, {grown});
  ASSERT_EQ(later.size(), 1u);
  EXPECT_EQ(later[0].added, 1u);
  EXPECT_TRUE(on_a.imported(node_a));

  // b joins: its record "two" is a's already, "three" is new; the cluster's settings stand; the secrets add up.
  ASSERT_TRUE(dagda::test::wait_until([&] {
    const auto seen = on_b.targets();
    return seen.size() == 1 && seen[0].records.size() == 3;
  })) << "b never held a's records";
  const Target from_b{"aws_route53", yaml("{ttl: 300}"), {{node_b, yaml("{name: two}")}, {node_b, yaml("{name: three}")}}, {"token"}};
  const auto joined = on_b.import(node_b, {from_b});
  ASSERT_EQ(joined.size(), 1u);
  EXPECT_EQ(joined[0].added, 1u);
  ASSERT_EQ(joined[0].clashes.size(), 1u);
  EXPECT_EQ(joined[0].clashes[0].first, "{name: two}");
  EXPECT_EQ(joined[0].clashes[0].second, node_a);

  const auto targets = on_b.targets();
  ASSERT_EQ(targets.size(), 1u);
  EXPECT_EQ(text(targets[0].settings["ttl"]), "60");
  EXPECT_EQ(targets[0].secrets, (std::vector<std::string>{"credentials", "token"}));
  ASSERT_EQ(targets[0].records.size(), 4u);
  std::map<std::string, std::string> bound;
  for (const auto& record : targets[0].records) bound[text(record.record["name"])] = record.node;
  EXPECT_EQ(bound, (std::map<std::string, std::string>{{"one", node_a}, {"two", node_a}, {"three", node_b}, {"four", node_a}}));
}

TEST(Upstream, SaysWhatItCannotDo) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  // Nothing is open yet: every call is refused with the store's reason.
  const manannan::test::Sha256Ports ports;
  manannan::daemon::DagdaStore upstream_store(a.api());
  Upstream upstream(upstream_store, ports.sha256, whole_side);
  boost::asio::io_context io;
  EXPECT_THROW(upstream.targets(), std::runtime_error);
  EXPECT_THROW(upstream.put(Target{"x", yaml("{}"), {}, {}}), std::runtime_error);
  EXPECT_THROW(upstream.remove("x"), std::runtime_error);
  EXPECT_THROW(upstream.record(node_a, {}), std::runtime_error);
  EXPECT_THROW(upstream.addresses(node_a), std::runtime_error);
  EXPECT_THROW(upstream.imported(node_a), std::runtime_error);
  EXPECT_THROW(upstream.import(node_a, {}), std::runtime_error);
  EXPECT_THROW(upstream.watch(io.get_executor(), [] {}), std::runtime_error);
  EXPECT_THROW(upstream.records(), std::runtime_error);
  EXPECT_THROW(upstream.removals(), std::runtime_error);
  EXPECT_THROW(upstream.remove_record("x", std::string(64, '0')), std::runtime_error);
  EXPECT_THROW(upstream.settle(node_a, {}, [](const Target&, const manannan::daemon::NodeAddresses&) { return manannan::Removal{}; }), std::runtime_error);
}

// More nodes than fit a page, and one whose addresses cannot be read, which
// gives none.
TEST(Upstream, ReadsEveryNodesAddressesPastOneThatCannotBeRead) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const manannan::test::Sha256Ports ports;
  manannan::daemon::DagdaStore upstream_store(a.api());
  Upstream upstream(upstream_store, ports.sha256, whole_side);
  upstream.open();

  // Upstream holds the space open on this node: the writes go to it by its id.
  const auto space = a.api().heads().id_of(Upstream::nodes_space);
  const auto commit = [&](const std::map<std::string, std::string>& values) {
    std::vector<dagda::heads::RegisterOp> ops;
    for (const auto& [key, value] : values) ops.push_back(dagda::heads::RegisterOp::put(key, dagda::store::Bytes(value.begin(), value.end())));
    const auto written = a.api().registers().commit(space, std::move(ops), std::chrono::seconds(10));
    ASSERT_TRUE(written.mutation.finished) << written.mutation.why;
  };
  for (int batch = 0; batch < 3; ++batch) {
    std::map<std::string, std::string> nodes;
    for (int i = 0; i < 100; ++i) nodes["n" + std::to_string(1000 + batch * 100 + i)] = encode_addresses({"192.0.2.1", "", 1});
    commit(nodes);
  }
  commit({{"bad", "[unclosed"}});

  const auto all = upstream.all_addresses();
  EXPECT_EQ(all.size(), 300u);
  EXPECT_EQ(all.count("bad"), 0u);
  EXPECT_EQ(all.at("n1299").ipv4, "192.0.2.1");
}

// A record's digest: its key's last part.
std::string digest_of(const std::string& plugin, const YAML::Node& record) {
  const manannan::test::Sha256Ports ports;
  const auto key = manannan::daemon::record_key(ports.sha256, plugin, record);
  return key.substr(key.rfind('/') + 1);
}

// Two nodes on loopback, started before anything reaches their API.
struct StartedPair {
  StartedPair() { cluster.start_all(); }
  dagda::test::Cluster cluster;
  dagda::test::ClusterNode& a = cluster.add("a");
  dagda::test::ClusterNode& b = cluster.add("b");
};

// The two nodes, each with its Upstream open.
class UpstreamPair : public ::testing::Test, protected StartedPair {
 protected:
  void SetUp() override {
    ASSERT_TRUE(cluster.converged());
    on_a.open();
    on_b.open();
  }
  // Whether the pair is on the majority side (Decision 139).
  bool on_majority = true;
  manannan::test::Sha256Ports ports;
  manannan::daemon::DagdaStore a_store{a.api()};
  manannan::daemon::DagdaStore b_store{b.api()};
  Upstream on_a{a_store, ports.sha256, [this] { return manannan::daemon::Majority{on_majority, 1, 2, 2}; }};
  Upstream on_b{b_store, ports.sha256, [this] { return manannan::daemon::Majority{on_majority, 1, 2, 2}; }};
};

// F4: a record removed through the store is gone on every node and stays
// gone: a restart's import and a fresh node's import do not bring it back.
TEST_F(UpstreamPair, RemovesARecordForGood) {
  const Target from_a{"aws_route53", yaml("{ttl: 60}"), {{node_a, yaml("{name: one}")}, {node_a, yaml("{name: two}")}}, {"credentials"}};
  ASSERT_EQ(on_a.import(node_a, {from_a}).at(0).added, 2u);
  const auto one = digest_of("aws_route53", yaml("{name: one}"));
  const auto listed = on_a.records();
  ASSERT_EQ(listed.size(), 2u);
  std::set<std::string> digests;
  for (const auto& record : listed) {
    EXPECT_EQ(record.plugin, "aws_route53");
    EXPECT_EQ(record.bound.node, node_a);
    digests.insert(record.digest);
  }
  EXPECT_TRUE(digests.contains(one));

  // Names that are not a plugin's or a digest are refused; one not there is nothing.
  EXPECT_THROW(on_a.remove_record("aws_route53", "nothex"), std::invalid_argument);
  EXPECT_THROW(on_a.remove_record("aws_route53", std::string(64, 'A')), std::invalid_argument);
  EXPECT_THROW(on_a.remove_record("../x", one), std::invalid_argument);
  EXPECT_FALSE(on_a.remove_record("aws_route53", std::string(64, '0')));
  EXPECT_TRUE(on_a.remove_record("aws_route53", one));
  EXPECT_FALSE(on_a.remove_record("aws_route53", one));

  // Gone on b too, and owed at the registry.
  ASSERT_TRUE(dagda::test::wait_until([&] {
    const auto targets = on_b.targets();
    return targets.size() == 1 && targets[0].records.size() == 1;
  })) << "b never lost the record";
  EXPECT_EQ(text(on_b.targets()[0].records[0].record["name"]), "two");
  const auto removed = on_b.removals();
  ASSERT_EQ(removed.size(), 1u);
  EXPECT_EQ(removed[0].plugin, "aws_route53");
  EXPECT_EQ(removed[0].digest, one);
  EXPECT_EQ(removed[0].node, node_a);
  EXPECT_EQ(text(removed[0].record["name"]), "one");
  EXPECT_TRUE(removed[0].owed);
  EXPECT_EQ(removed[0].outcome, "");

  // A restart whose files still list it does not bring it back, and says so.
  const auto again = on_a.import(node_a, {from_a});
  ASSERT_EQ(again.size(), 1u);
  EXPECT_EQ(again[0].added, 0u);
  EXPECT_EQ(again[0].removed, std::vector<std::string>{"{name: one}"});
  EXPECT_EQ(on_a.targets()[0].records.size(), 1u);

  // A fresh node whose files list the removed record does not bring it back, and says so.
  const Target from_b{"aws_route53", yaml("{ttl: 60}"), {{node_b, yaml("{name: one}")}, {node_b, yaml("{name: three}")}}, {"credentials"}};
  const auto joined = on_b.import(node_b, {from_b});
  ASSERT_EQ(joined.size(), 1u);
  EXPECT_EQ(joined[0].added, 1u);
  EXPECT_EQ(joined[0].removed, std::vector<std::string>{"{name: one}"});
  std::set<std::string> names;
  const auto after = on_b.targets();
  ASSERT_EQ(after.size(), 1u);
  for (const auto& record : after[0].records) names.insert(text(record.record["name"]));
  EXPECT_EQ(names, (std::set<std::string>{"two", "three"}));
}

// F4: the deletion at the registry is owed until the registry answers; a
// failure is kept as evidence and tried again; the bound node does it while
// it is active, and no other node does.
TEST_F(UpstreamPair, OwesTheDeletionUntilTheRegistryAnswers) {
  using manannan::daemon::NodeAddresses;
  ASSERT_EQ(on_a.import(node_a, {Target{"aws_route53", yaml("{ttl: 60}"), {{node_a, yaml("{name: one}")}}, {"credentials"}}}).at(0).added, 1u);
  on_a.record(node_a, {"192.0.2.1", "2001:db8::1", 5});
  ASSERT_TRUE(on_a.remove_record("aws_route53", digest_of("aws_route53", yaml("{name: one}"))));

  int calls = 0;
  std::vector<manannan::Removal> answers;
  Target given;
  NodeAddresses kept;
  const auto remover = [&](const Target& one, const NodeAddresses& maintained) {
    ++calls;
    given = one;
    kept = maintained;
    if (answers.empty()) throw std::runtime_error("Route 53 returned HTTP 400: Throttling");
    return answers.front();
  };

  // A failure: still owed, with the failure as evidence.
  EXPECT_EQ(on_a.settle(node_a, {node_a, node_b}, remover), 0u);
  EXPECT_EQ(calls, 1);
  EXPECT_EQ(given.plugin, "aws_route53");
  EXPECT_EQ(text(given.settings["ttl"]), "60");
  ASSERT_EQ(given.records.size(), 1u);
  EXPECT_EQ(given.records[0].node, node_a);
  EXPECT_EQ(text(given.records[0].record["name"]), "one");
  EXPECT_EQ(kept.ipv4, "192.0.2.1");
  EXPECT_EQ(kept.ipv6, "2001:db8::1");
  auto removed = on_a.removals();
  ASSERT_EQ(removed.size(), 1u);
  EXPECT_TRUE(removed[0].owed);
  EXPECT_EQ(removed[0].outcome, "failed");
  EXPECT_EQ(removed[0].evidence, "Route 53 returned HTTP 400: Throttling");

  // The bound node is active: no other node acts for it.
  ASSERT_TRUE(dagda::test::wait_until([&] { return on_b.removals().size() == 1 && on_b.removals()[0].outcome == "failed"; }));
  EXPECT_EQ(on_b.settle(node_b, {node_a, node_b}, remover), 0u);
  EXPECT_EQ(calls, 1);

  // Tried again, it settles, with the registry's answer.
  answers.push_back({manannan::Removal::Outcome::removed, "deleted A one. 192.0.2.1"});
  EXPECT_EQ(on_a.settle(node_a, {node_a, node_b}, remover), 1u);
  EXPECT_EQ(calls, 2);
  removed = on_a.removals();
  ASSERT_EQ(removed.size(), 1u);
  EXPECT_FALSE(removed[0].owed);
  EXPECT_EQ(removed[0].outcome, "removed");
  EXPECT_EQ(removed[0].evidence, "deleted A one. 192.0.2.1");
  // Settled is settled.
  EXPECT_EQ(on_a.settle(node_a, {node_a, node_b}, remover), 0u);
  EXPECT_EQ(calls, 2);
}

// F4: a node gone from the roster cannot settle its own; another node does,
// as its own record. A set not at the registry settles, and so does one
// that differs, which is left there and told.
TEST_F(UpstreamPair, AnotherNodeSettlesForALostOne) {
  using manannan::daemon::NodeAddresses;
  using Outcome = manannan::Removal::Outcome;
  const Target from_a{
      "aws_route53", yaml("{ttl: 60}"), {{node_a, yaml("{name: one}")}, {node_a, yaml("{name: two}")}, {node_a, yaml("{name: three}")}}, {"credentials"}};
  ASSERT_EQ(on_a.import(node_a, {from_a}).at(0).added, 3u);
  for (const char* name : {"one", "two", "three"})
    ASSERT_TRUE(on_a.remove_record("aws_route53", digest_of("aws_route53", yaml(std::string("{name: ") + name + "}"))));
  ASSERT_TRUE(dagda::test::wait_until([&] { return on_b.removals().size() == 3; }));

  const std::map<std::string, manannan::Removal> registry{
      {"one", {Outcome::absent, "NoSuchHostedZone"}}, {"two", {Outcome::differs, "A two. 198.51.100.7"}}, {"three", {Outcome::removed, "deleted A three."}}};
  std::set<std::string> bound_to;
  const auto remover = [&](const Target& one, const NodeAddresses&) {
    bound_to.insert(one.records.at(0).node);
    return registry.at(text(one.records.at(0).record["name"]));
  };
  EXPECT_EQ(on_b.settle(node_b, {node_b}, remover), 3u);
  EXPECT_EQ(bound_to, std::set<std::string>{node_b});
  std::map<std::string, std::pair<std::string, std::string>> settled;
  for (const auto& removed : on_b.removals()) {
    EXPECT_FALSE(removed.owed);
    settled[text(removed.record["name"])] = {removed.outcome, removed.evidence};
  }
  EXPECT_EQ(settled, (std::map<std::string, std::pair<std::string, std::string>>{
                         {"one", {"absent", "NoSuchHostedZone"}}, {"two", {"differs", "A two. 198.51.100.7"}}, {"three", {"removed", "deleted A three."}}}));
}

// F5: a record added through the store, bound to a node; one removed is
// added again by clearing its tombstone; one bound elsewhere, a registry not
// in the store, a bad name or a record carrying a secret is refused.
TEST_F(UpstreamPair, AddsARecordAndClearsItsTombstone) {
  using manannan::daemon::NoRegistry;
  using manannan::daemon::RecordBound;
  ASSERT_EQ(on_a.import(node_a, {Target{"aws_route53", yaml("{ttl: 60}"), {{node_a, yaml("{name: one}")}}, {"credentials"}}}).at(0).added, 1u);
  const auto one = digest_of("aws_route53", yaml("{name: one}"));

  // New, bound to b.
  const auto added = on_a.add_record("aws_route53", node_b, yaml("{name: two}"));
  EXPECT_EQ(added.digest, digest_of("aws_route53", yaml("{name: two}")));
  EXPECT_TRUE(added.added);
  EXPECT_FALSE(added.cleared);
  // Again, to the same node: kept, nothing written.
  const auto kept = on_a.add_record("aws_route53", node_b, yaml("{name: two}"));
  EXPECT_EQ(kept.digest, added.digest);
  EXPECT_FALSE(kept.added);
  // Bound to another node: refused, naming it.
  try {
    (void)on_a.add_record("aws_route53", node_b, yaml("{name: one}"));
    ADD_FAILURE() << "a record bound to a was rebound";
  } catch (const RecordBound& bound) {
    EXPECT_EQ(bound.holder, node_a);
  }
  EXPECT_THROW(on_a.add_record("cloudflare_dns", node_b, yaml("{name: one}")), NoRegistry);
  EXPECT_THROW(on_a.add_record("Bad/Name", node_b, yaml("{name: x}")), std::invalid_argument);
  EXPECT_THROW(on_a.add_record("aws_route53", "not-a-node", yaml("{name: x}")), std::invalid_argument);
  EXPECT_THROW(on_a.add_record("aws_route53", node_b, yaml("[x]")), std::invalid_argument);
  EXPECT_THROW(on_a.add_record("aws_route53", node_b, yaml("{name: x, credentials: {access_key_id: k}}")), std::invalid_argument);

  // Removed, then added again: the tombstone goes, owed or not, and b holds it.
  ASSERT_TRUE(on_a.remove_record("aws_route53", one));
  ASSERT_EQ(on_a.removals().size(), 1u);
  const auto back = on_a.add_record("aws_route53", node_b, yaml("{name: one}"));
  EXPECT_EQ(back.digest, one);
  EXPECT_TRUE(back.added);
  EXPECT_TRUE(back.cleared);
  EXPECT_TRUE(on_a.removals().empty());
  ASSERT_TRUE(dagda::test::wait_until([&] {
    const auto seen = on_b.targets();
    return seen.size() == 1 && seen[0].records.size() == 2 && on_b.removals().empty();
  })) << "b never held the records added";
  const auto seen = on_b.targets();
  std::map<std::string, std::string> bound;
  for (const auto& record : seen[0].records) bound[text(record.record["name"])] = record.node;
  EXPECT_EQ(bound, (std::map<std::string, std::string>{{"one", node_b}, {"two", node_b}}));
}

// The store port with its commits refused, not conflicted, once `refuse` is set.
class RefusedCommits final : public manannan::daemon::Store {
 public:
  explicit RefusedCommits(Store& store) : _store(store) {}

  dagda::SpaceOpened open(const std::string& name, std::chrono::milliseconds wait) override { return _store.open(name, wait); }
  dagda::RegisterEvidence commit(const dagda::heads::SpaceId& space, std::vector<dagda::heads::RegisterOp> ops, std::chrono::milliseconds wait) override {
    if (!refuse) return _store.commit(space, std::move(ops), wait);
    dagda::RegisterEvidence refused;
    refused.mutation.why = "the store is closing";
    return refused;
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

  bool refuse = false;

 private:
  Store& _store;
};

// A record's removal, its addition and the settling of a removal, each
// refused by the store (not a conflict): said with the store's reason.
TEST(Upstream, SaysTheStoresReasonWhenARecordsWriteIsRefused) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const manannan::test::Sha256Ports ports;
  manannan::daemon::DagdaStore real(a.api());
  RefusedCommits store(real);
  Upstream upstream(store, ports.sha256, whole_side);
  upstream.open();
  const Target target{"aws_route53", yaml("{ttl: 60}"), {{node_a, yaml("{name: one}")}, {node_a, yaml("{name: two}")}}, {"credentials"}};
  ASSERT_EQ(upstream.import(node_a, {target}).at(0).added, 2u);
  ASSERT_TRUE(upstream.remove_record("aws_route53", digest_of("aws_route53", yaml("{name: one}"))));
  store.refuse = true;
  const auto says = [](const std::function<void()>& call, const std::string& what) {
    try {
      call();
      ADD_FAILURE() << "not refused: " << what;
    } catch (const std::runtime_error& error) {
      EXPECT_EQ(std::string(error.what()), what);
    }
  };
  says([&] { (void)upstream.remove_record("aws_route53", digest_of("aws_route53", yaml("{name: two}"))); },
       "cannot remove the upstream record: the store is closing");
  says([&] { (void)upstream.add_record("aws_route53", node_a, yaml("{name: three}")); }, "cannot add the upstream record: the store is closing");
  says(
      [&] {
        (void)upstream.settle(node_a, {node_a}, [](const Target&, const manannan::daemon::NodeAddresses&) {
          return manannan::Removal{manannan::Removal::Outcome::removed, "deleted"};
        });
      },
      "cannot record the removal of aws_route53/" + digest_of("aws_route53", yaml("{name: one}")) + ": the store is closing");
}

TEST(Upstream, EncodesATombstoneAndBack) {
  using manannan::daemon::Tombstone;
  const Tombstone tomb{"aws_route53", std::string(64, 'c'), node_a, yaml("{name: one}"), false, "differs", "A one. 198.51.100.7"};
  const auto back = manannan::daemon::decode_tombstone("aws_route53", std::string(64, 'c'), manannan::daemon::encode_tombstone(tomb));
  EXPECT_EQ(back.plugin, "aws_route53");
  EXPECT_EQ(back.digest, std::string(64, 'c'));
  EXPECT_EQ(back.node, node_a);
  EXPECT_EQ(text(back.record["name"]), "one");
  EXPECT_FALSE(back.owed);
  EXPECT_EQ(back.outcome, "differs");
  EXPECT_EQ(back.evidence, "A one. 198.51.100.7");
  for (const char* value : {"[unclosed", "- a list", "{record: r}", "{node: [1], record: r}", "{node: n}", "{node: n, record: r, owed: maybe}"})
    EXPECT_THROW(manannan::daemon::decode_tombstone("x", "d", value), std::runtime_error) << value;
}

// Decision 139: off the majority side no target, record or removal is
// written and no registry is asked to delete; the node's own addresses go on.
TEST_F(UpstreamPair, WritesNothingOffTheMajoritySide) {
  using manannan::daemon::NoMajority;
  ASSERT_EQ(on_a.import(node_a, {Target{"aws_route53", yaml("{ttl: 60}"), {{node_a, yaml("{name: one}")}, {node_a, yaml("{name: two}")}}, {"credentials"}}})
                .at(0)
                .added,
            2u);
  ASSERT_TRUE(on_a.remove_record("aws_route53", digest_of("aws_route53", yaml("{name: two}"))));
  on_majority = false;
  int asked = 0;
  const auto remover = [&asked](const Target&, const manannan::daemon::NodeAddresses&) {
    ++asked;
    return manannan::Removal{};
  };
  EXPECT_THROW(on_a.put(Target{"cloudflare_dns", yaml("{}"), {}, {}}), NoMajority);
  EXPECT_THROW(on_a.remove("aws_route53"), NoMajority);
  EXPECT_THROW(on_a.import(node_b, {Target{"aws_route53", yaml("{ttl: 60}"), {{node_b, yaml("{name: three}")}}, {"credentials"}}}), NoMajority);
  EXPECT_THROW(on_a.remove_record("aws_route53", digest_of("aws_route53", yaml("{name: one}"))), NoMajority);
  EXPECT_THROW(on_a.add_record("aws_route53", node_b, yaml("{name: four}")), NoMajority);
  EXPECT_THROW(on_a.settle(node_a, {node_a}, remover), NoMajority);
  EXPECT_EQ(asked, 0);
  EXPECT_NO_THROW(on_a.record(node_a, {"192.0.2.1", "", 5}));
  EXPECT_EQ(on_a.targets().size(), 1u);
  EXPECT_EQ(on_a.records().size(), 1u);
  EXPECT_FALSE(on_a.imported(node_b));
  const auto removals = on_a.removals();
  ASSERT_EQ(removals.size(), 1u);
  EXPECT_TRUE(removals[0].owed);
}

}  // namespace
