//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The zone serials' adapter over a real Agreement (design (f) D): Dannan's
// agreed registers on the nodes of a cluster that founds its agreement, each
// node serving the space from memory as the whole-daemon tests do, or, where a
// node stops and starts again, from its disk as the daemon does.

#include <dagda/agree/durable_store.h>
#include <dagda/domain/domain_id.h>
#include <dannan/agree/memory_store.h>
#include <dannan/agree/registers.h>
#include <gtest/gtest.h>

#include <boost/asio/thread_pool.hpp>
#include <chrono>
#include <filesystem>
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

// Three nodes, every one genesis, each keeping the space on its own disk: a
// node here stops, starts again and may lose its disk between.
class OnDisk {
 public:
  OnDisk() {
    for (const char* name : {"a", "b", "c"}) _held.push_back({&_cluster.add(name), nullptr, nullptr});
    _cluster.found_agreement();
    for (size_t i = 0; i < _held.size(); ++i) start(i, true);
  }
  ~OnDisk() {
    for (size_t i = 0; i < _held.size(); ++i) stop(i);
  }
  OnDisk(const OnDisk&) = delete;
  OnDisk& operator=(const OnDisk&) = delete;

  // `fresh`: the node has never voted, as its custody's making says.
  void start(size_t i, bool fresh = false) {
    auto& held = _held[i];
    held.node->start();
    held.disk = std::make_unique<boost::asio::thread_pool>(1);
    dagda::agree::DurableStoreOptions options;
    options.fresh = fresh;
    held.store = std::make_shared<dagda::agree::DurableStore>(
        dagda::agree::DurableStore::Parts{_cluster.ports().files(), directory(i),
                                          std::make_shared<const dagda::domain::StorageKey>(held.node->node_local_key()), dagda::domain::domain_v1, space,
                                          held.disk->get_executor(), _cluster.io().context.get_executor(),
                                          dannan::status::ScopedLogger(std::make_shared<dagda::test::RecordingSink>(), "serials"), _cluster.crypto().dannan()},
        dagda::agree::DurableStore::Codec{}, options);
    held.node->context().agreement().serve(space, space, held.store);
    held.node->context().nodes().advertise(space, {});
  }
  // As a daemon stops: the node, then its store, then the disk work queued.
  void stop(size_t i) {
    auto& held = _held[i];
    if (!held.node->running()) return;
    held.node->stop();
    held.store.reset();
    held.disk->join();
    held.disk.reset();
  }
  void lose_disk(size_t i) { std::filesystem::remove_all(directory(i)); }

  bool votes(size_t i) const { return _held[i].store->ready(); }
  dannan::agree::Outcome recover(size_t i, std::chrono::milliseconds deadline) {
    auto done = std::make_shared<std::promise<dannan::agree::Outcome>>();
    auto answer = done->get_future();
    node(i).context().agreement().recover(space, deadline, _cluster.io().context.get_executor(), {},
                                          [done](dannan::agree::Outcome outcome) { done->set_value(outcome); });
    return answer.get();
  }
  Agreed change(size_t i, std::optional<std::string> expected, std::string next) {
    return Adapter(_cluster, node(i)).agreed.change("example.com.", compare_and_set(std::move(expected), std::move(next)), 5000ms);
  }
  Agreed read(size_t i, std::chrono::milliseconds deadline = 5000ms) { return Adapter(_cluster, node(i)).agreed.read("example.com.", deadline); }

  dagda::test::Cluster& cluster() { return _cluster; }
  dagda::test::ClusterNode& node(size_t i) { return *_held[i].node; }

 private:
  struct Held {
    dagda::test::ClusterNode* node;
    std::unique_ptr<boost::asio::thread_pool> disk;
    std::shared_ptr<dagda::agree::DurableStore> store;
  };
  std::filesystem::path directory(size_t i) const { return _cluster.dir() / (std::string("serials-") + std::to_string(i)); }

  dagda::test::Cluster _cluster;
  std::vector<Held> _held;
};

// A serial never goes back over a restart. The second serial is agreed by b and
// c while a is away; c restarts, and b goes. Only c then knows the second: were
// its votes forgotten, a and c, a majority, would answer the first again.
TEST(AgreedRegisters, ANodeThatRestartsKeepsTheSerialItAgreed) {
  OnDisk f;
  ASSERT_TRUE(f.cluster().converged());
  const auto founded = found(f.cluster(), f.node(0));
  ASSERT_TRUE(founded.committed) << founded.why;
  const Agreed first = f.change(0, std::nullopt, "1 aa");
  ASSERT_TRUE(first.committed) << first.why;

  f.stop(0);
  const Agreed second = f.change(1, "1 aa", "2 bb");
  ASSERT_TRUE(second.committed) << second.why;
  f.stop(2);
  f.start(2);
  EXPECT_TRUE(f.votes(2)) << "a store whole on its disk waits for nobody";
  f.stop(1);
  f.start(0);
  ASSERT_TRUE(f.cluster().converged());

  const Agreed read = f.read(0);
  EXPECT_TRUE(read.committed) << read.why;
  EXPECT_EQ(read.value, std::optional<std::string>("2 bb"));
  const Agreed back = f.change(0, "1 aa", "2 aa");
  EXPECT_FALSE(back.committed) << "a second change took serial 2";
  EXPECT_TRUE(back.declined) << back.why;
  const Agreed third = f.change(0, "2 bb", "3 aa");
  EXPECT_TRUE(third.committed) << third.why;

  // Every node down at once, as after a power cut: the serial stands.
  f.stop(0);
  f.stop(2);
  for (size_t i = 0; i < 3; ++i) f.start(i);
  ASSERT_TRUE(f.cluster().converged());
  for (size_t i = 0; i < 3; ++i) {
    const Agreed after = f.read(i);
    EXPECT_TRUE(after.committed) << after.why;
    EXPECT_EQ(after.value, std::optional<std::string>("3 aa"));
  }
}

// A node whose disk was lost has forgotten what it agreed, so it does not vote
// until the others have told it: with only a node that missed the second serial
// beside it nothing is answered, rather than the first again.
TEST(AgreedRegisters, ANodeThatLostItsDiskDoesNotVoteUntilItHasRecovered) {
  OnDisk f;
  ASSERT_TRUE(f.cluster().converged());
  const auto founded = found(f.cluster(), f.node(0));
  ASSERT_TRUE(founded.committed) << founded.why;
  const Agreed first = f.change(0, std::nullopt, "1 aa");
  ASSERT_TRUE(first.committed) << first.why;
  f.stop(0);
  const Agreed second = f.change(1, "1 aa", "2 bb");
  ASSERT_TRUE(second.committed) << second.why;

  f.stop(2);
  f.lose_disk(2);
  f.start(2);
  f.stop(1);
  f.start(0);
  ASSERT_TRUE(f.cluster().converged());
  EXPECT_FALSE(f.votes(2));
  const Agreed early = f.read(0, 1500ms);
  EXPECT_FALSE(early.committed) << "answered " << early.value.value_or("nothing");

  f.start(1);
  ASSERT_TRUE(f.cluster().converged());
  const auto recovered = f.recover(2, 30000ms);
  EXPECT_TRUE(recovered.committed) << recovered.why;
  EXPECT_TRUE(f.votes(2));
  // What it recovered stands without the node it came from.
  f.stop(1);
  const Agreed read = f.read(2);
  EXPECT_TRUE(read.committed) << read.why;
  EXPECT_EQ(read.value, std::optional<std::string>("2 bb"));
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
