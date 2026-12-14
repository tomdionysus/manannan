//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The zone serials' adapter over a real Agreement (design (f) D): Dannan's
// agreed registers on the nodes of a cluster that founds its agreement, each
// node serving the space from memory as the whole-daemon tests do.

#include <dannan/agree/memory_store.h>
#include <dannan/agree/registers.h>
#include <gtest/gtest.h>

#include <chrono>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "manannan/daemon/agreed_registers.h"

namespace {
using namespace std::chrono_literals;
using manannan::daemon::Agreed;
using manannan::daemon::AgreedRegisters;
using manannan::daemon::DannanAgreedRegisters;

const std::string space = "manannan.serials";

// Serves the space on `node` from memory and says so.
void serve(dagda::test::Cluster& cluster, dagda::test::ClusterNode& node) {
  node.context().agreement().serve(space, space, std::make_shared<dannan::agree::MemoryStore>(cluster.io().context.get_executor(), true));
  node.context().nodes().advertise(space, {});
}

// The space founded by `by`, as the node's founded() does.
dannan::agree::Outcome found(dagda::test::Cluster& cluster, dagda::test::ClusterNode& by) {
  auto done = std::make_shared<std::promise<dannan::agree::Outcome>>();
  auto answer = done->get_future();
  by.context().agreement().found(space, 5000ms, cluster.io().context.get_executor(), [done](dannan::agree::Outcome outcome) { done->set_value(outcome); });
  return answer.get();
}

// One node's registers and the adapter over them, as the root builds them.
struct Adapter {
  Adapter(dagda::test::Cluster& cluster, dagda::test::ClusterNode& node)
      : registers(node.context().agreement(), space, &node.context().time().source()), agreed(registers, cluster.io().context.get_executor()) {}
  dannan::agree::Registers registers;
  DannanAgreedRegisters agreed;
};

// Puts `next` where the name holds `expected` (none: absent), as a journal's change does.
AgreedRegisters::Fn compare_and_set(std::optional<std::string> expected, std::string next) {
  return [expected, next](const std::optional<std::string>& current) -> std::optional<std::string> {
    if (current == expected || current == next) return next;
    return std::nullopt;
  };
}

// Three nodes, every one genesis, the space served on each and founded.
struct Founded {
  Founded() {
    for (const char* name : {"a", "b", "c"}) nodes.push_back(&cluster.add(name));
    cluster.found_agreement();
    cluster.start_all();
    for (auto* node : nodes) serve(cluster, *node);
  }
  dagda::test::Cluster cluster;
  std::vector<dagda::test::ClusterNode*> nodes;
};

// A change commits through the adapter on one node; a strict read on each of
// the others answers it; a change on a stale value declines with the value
// that stands, and nothing changes.
TEST(AgreedRegisters, ChangesAndReadsOnARealAgreement) {
  Founded f;
  ASSERT_TRUE(f.cluster.converged());
  const auto founded = found(f.cluster, *f.nodes[0]);
  ASSERT_TRUE(founded.committed) << founded.why;
  Adapter a(f.cluster, *f.nodes[0]);
  Adapter b(f.cluster, *f.nodes[1]);
  Adapter c(f.cluster, *f.nodes[2]);

  const Agreed first = a.agreed.change("example.com.", compare_and_set(std::nullopt, "1 aa"), 5000ms);
  EXPECT_TRUE(first.committed) << first.why;
  EXPECT_EQ(first.value, std::optional<std::string>("1 aa"));
  for (auto* other : {&b, &c}) {
    const Agreed read = other->agreed.read("example.com.", 5000ms);
    EXPECT_TRUE(read.committed) << read.why;
    EXPECT_EQ(read.value, std::optional<std::string>("1 aa"));
  }
  const Agreed absent = b.agreed.read("example.org.", 5000ms);
  EXPECT_TRUE(absent.committed) << absent.why;
  EXPECT_FALSE(absent.value.has_value());

  const Agreed stale = b.agreed.change("example.com.", compare_and_set(std::nullopt, "1 bb"), 5000ms);
  EXPECT_FALSE(stale.committed);
  EXPECT_TRUE(stale.declined);
  EXPECT_FALSE(stale.unknown);
  EXPECT_EQ(stale.value, std::optional<std::string>("1 aa"));
  const Agreed next = b.agreed.change("example.com.", compare_and_set("1 aa", "2 bb"), 5000ms);
  EXPECT_TRUE(next.committed) << next.why;
  EXPECT_EQ(c.agreed.read("example.com.", 5000ms).value, std::optional<std::string>("2 bb"));
}

// A node may drop out at any time: with one of three gone a change still
// commits; with two gone none is agreed, and the adapter says why, neither
// committed nor declined.
TEST(AgreedRegisters, AgreesWithAMajorityAndNotWithout) {
  Founded f;
  ASSERT_TRUE(f.cluster.converged());
  const auto founded = found(f.cluster, *f.nodes[1]);
  ASSERT_TRUE(founded.committed) << founded.why;
  Adapter a(f.cluster, *f.nodes[0]);

  f.nodes[2]->stop();
  const Agreed two = a.agreed.change("example.com.", compare_and_set(std::nullopt, "1 aa"), 5000ms);
  EXPECT_TRUE(two.committed) << two.why;
  EXPECT_EQ(a.agreed.read("example.com.", 5000ms).value, std::optional<std::string>("1 aa"));

  f.nodes[1]->stop();
  const Agreed alone = a.agreed.change("example.com.", compare_and_set("1 aa", "2 aa"), 1500ms);
  EXPECT_FALSE(alone.committed);
  EXPECT_FALSE(alone.declined);
  EXPECT_FALSE(alone.why.empty());
  const Agreed read = a.agreed.read("example.com.", 1500ms);
  EXPECT_FALSE(read.committed);
  EXPECT_FALSE(read.why.empty());
}

// Finding (the coordinator, 2026-12-14): under the Tir laws a node may join
// at any time and is no less a member, yet a node that joins after the
// agreement was founded is no acceptor of any slot, so its change is refused.
// The mend is Dannan 0.16.0's register forwarding (a change forwarded to a
// member), and a Dagda built on Dannan 0.16, the cut after Dagda 0.9.0. Until
// Manannan pins both, this test fails and is left disabled.
TEST(AgreedRegisters, DISABLED_ANodeThatJoinsAfterTheFoundingChangesAZone) {
  Founded f;
  ASSERT_TRUE(f.cluster.converged());
  const auto founded = found(f.cluster, *f.nodes[0]);
  ASSERT_TRUE(founded.committed) << founded.why;
  // The same genesis as the rest (the slot table every handshake checks), not of it.
  dagda::test::ClusterNodeOptions options;
  for (auto* node : f.nodes) options.agreement_genesis.push_back(node->id());
  auto& later = f.cluster.add("d", options);
  later.start();
  serve(f.cluster, later);
  ASSERT_TRUE(f.cluster.converged());
  Adapter d(f.cluster, later);
  const Agreed change = d.agreed.change("example.com.", compare_and_set(std::nullopt, "1 dd"), 5000ms);
  EXPECT_TRUE(change.committed) << change.why;
  Adapter a(f.cluster, *f.nodes[0]);
  EXPECT_EQ(a.agreed.read("example.com.", 5000ms).value, std::optional<std::string>("1 dd"));
}

}  // namespace
