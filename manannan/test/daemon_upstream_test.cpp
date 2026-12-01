//
// Manannan - plugin-based dynamic DNS updater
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
#include <stdexcept>
#include <string>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "manannan/daemon/upstream.h"

namespace {
using manannan::daemon::decode_addresses;
using manannan::daemon::decode_target;
using manannan::daemon::document_for;
using manannan::daemon::encode_addresses;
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

  Upstream on_a(a.api());
  Upstream on_b(b.api());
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

  on_a.remove("aws_route53");
  EXPECT_TRUE(on_a.targets().empty());
  io.run();
  EXPECT_GE(moves, 2);
  // A second watch replaces the first; unwatching twice is harmless.
  on_a.watch(io.get_executor(), [] {});
  on_a.unwatch();
  on_a.unwatch();
}

TEST(Upstream, SaysWhatItCannotDo) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  // Nothing is open yet: every call is refused with the store's reason.
  Upstream upstream(a.api());
  boost::asio::io_context io;
  EXPECT_THROW(upstream.targets(), std::runtime_error);
  EXPECT_THROW(upstream.put(Target{"x", yaml("{}"), {}, {}}), std::runtime_error);
  EXPECT_THROW(upstream.remove("x"), std::runtime_error);
  EXPECT_THROW(upstream.record(node_a, {}), std::runtime_error);
  EXPECT_THROW(upstream.addresses(node_a), std::runtime_error);
  EXPECT_THROW(upstream.watch(io.get_executor(), [] {}), std::runtime_error);
}

}  // namespace
