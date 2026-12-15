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
  Upstream on_a(on_a_store, ports.sha256);
  manannan::daemon::DagdaStore on_b_store(b.api());
  Upstream on_b(on_b_store, ports.sha256);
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

TEST(Upstream, ImportsEachNodesRecordsOnce) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  auto& b = cluster.add("b");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const manannan::test::Sha256Ports ports;
  manannan::daemon::DagdaStore on_a_store(a.api());
  Upstream on_a(on_a_store, ports.sha256);
  manannan::daemon::DagdaStore on_b_store(b.api());
  Upstream on_b(on_b_store, ports.sha256);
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
  // Once only: a second import is nothing.
  EXPECT_TRUE(on_a.import(node_a, {from_a}).empty());

  // b joins: its record "two" is a's already, "three" is new; the cluster's settings stand; the secrets add up.
  ASSERT_TRUE(dagda::test::wait_until([&] { return on_b.imported(node_a); })) << "b never held a's import";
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
  ASSERT_EQ(targets[0].records.size(), 3u);
  std::map<std::string, std::string> bound;
  for (const auto& record : targets[0].records) bound[text(record.record["name"])] = record.node;
  EXPECT_EQ(bound, (std::map<std::string, std::string>{{"one", node_a}, {"two", node_a}, {"three", node_b}}));
}

TEST(Upstream, SaysWhatItCannotDo) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  // Nothing is open yet: every call is refused with the store's reason.
  const manannan::test::Sha256Ports ports;
  manannan::daemon::DagdaStore upstream_store(a.api());
  Upstream upstream(upstream_store, ports.sha256);
  boost::asio::io_context io;
  EXPECT_THROW(upstream.targets(), std::runtime_error);
  EXPECT_THROW(upstream.put(Target{"x", yaml("{}"), {}, {}}), std::runtime_error);
  EXPECT_THROW(upstream.remove("x"), std::runtime_error);
  EXPECT_THROW(upstream.record(node_a, {}), std::runtime_error);
  EXPECT_THROW(upstream.addresses(node_a), std::runtime_error);
  EXPECT_THROW(upstream.imported(node_a), std::runtime_error);
  EXPECT_THROW(upstream.import(node_a, {}), std::runtime_error);
  EXPECT_THROW(upstream.watch(io.get_executor(), [] {}), std::runtime_error);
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
  Upstream upstream(upstream_store, ports.sha256);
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

}  // namespace
