//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The writes a starting node makes, against a store that refuses them (its
// hybrid clock out of bounds, so it stamps nothing): the node's zone-signing
// and sealing keys, its registries' import and the local administrator's
// password. Each is refused with the reason and no more, what the store holds
// is still read, and each is taken once the clock stamps again.

#include <gtest/gtest.h>
#include <yaml-cpp/yaml.h>

#include <chrono>
#include <stdexcept>
#include <string>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "manannan/admin/local_administrator.h"
#include "manannan/daemon/admin_log.h"
#include "manannan/daemon/dagda_store.h"
#include "manannan/daemon/owed_writes.h"
#include "manannan/daemon/threshold.h"
#include "manannan/daemon/upstream.h"
#include "manannan/daemon/zones.h"
#include "manannan/frost/frost_ed25519.h"
#include "manannan/test/fixtures/crypto.h"

namespace {
using manannan::daemon::OwedWrites;

TEST(OwedWrites, KeepsWhatIsRefusedAndTriesItAgainInOrder) {
  std::vector<std::string> warnings;
  std::vector<std::string> written;
  bool refuse = true;
  OwedWrites owed([&](const std::string& line) { warnings.push_back(line); });
  const auto write = [&](const std::string& name) {
    return [&, name] {
      if (refuse) throw std::runtime_error("no stamp");
      written.push_back(name);
    };
  };
  owed.make("a cannot be written", write("a"));
  owed.make("b cannot be written", write("b"));
  EXPECT_FALSE(owed.empty());
  EXPECT_EQ(warnings,
            (std::vector<std::string>{"a cannot be written, and will be tried again: no stamp", "b cannot be written, and will be tried again: no stamp"}));
  owed.retry();
  EXPECT_EQ(warnings.size(), 4u);
  refuse = false;
  owed.retry();
  EXPECT_TRUE(owed.empty());
  EXPECT_EQ(written, (std::vector<std::string>{"a", "b"}));
  // Once each; and what is taken at once is never owed.
  owed.retry();
  owed.make("c cannot be written", write("c"));
  EXPECT_TRUE(owed.empty());
  EXPECT_EQ(written, (std::vector<std::string>{"a", "b", "c"}));
  EXPECT_EQ(warnings.size(), 4u);
}

TEST(OwedWrites, HoldsEachUntriedWhileTheNodeWaitsToBeFounded) {
  std::vector<std::string> warnings;
  int written = 0;
  bool founded = false;
  OwedWrites owed([&](const std::string& line) { warnings.push_back(line); }, [&] { return founded; });
  owed.make("a cannot be written", [&] { ++written; });
  owed.retry();
  EXPECT_EQ(written, 0);
  EXPECT_FALSE(owed.empty());
  EXPECT_TRUE(warnings.empty());
  founded = true;
  owed.retry();
  EXPECT_EQ(written, 1);
  EXPECT_TRUE(owed.empty());
}

TEST(OwedWrites, TakesEachOfTheStartsWritesOnceTheStoreStampsAgain) {
  // The node judges its clock at each heartbeat, and alone finds it good: once
  // at the start, and then not for an hour, so the refusal below stands.
  dagda::test::ClusterNodeOptions options;
  options.heartbeat = std::chrono::hours(1);
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a", options);
  a.open();
  a.context().hlc().set_out_of_bounds(true);
  a.start();
  ASSERT_TRUE(dagda::test::wait_until([&] { return a.context().hlc().issuing(); }));
  ASSERT_TRUE(cluster.converged());
  const std::string node(32, 'a');
  const manannan::test::Sha256Ports hashes;
  manannan::test::CountingEntropy entropy;
  const manannan::frost::FrostEd25519 frost(entropy);
  const manannan::test::SealingAdapters adapters;
  const manannan::daemon::HybridSealer sealer = adapters.hybrid(1);

  // The spaces open though nothing can be stamped, as a node starting again does.
  manannan::daemon::DagdaStore zones_store(a.api());
  manannan::daemon::Zones zones(zones_store);
  manannan::daemon::DagdaStore threshold_store(a.api());
  manannan::daemon::Threshold threshold(threshold_store, node, sealer, frost, entropy, hashes.sha256, nullptr);
  manannan::daemon::DagdaStore upstream_store(a.api());
  manannan::daemon::Upstream upstream(upstream_store, hashes.sha256);
  manannan::daemon::DagdaStore log_store(a.api());
  manannan::daemon::AdminLog log(log_store);
  manannan::daemon::DagdaStore administrators_store(a.api());
  manannan::daemon::RegisterSpace administrators_space(administrators_store, manannan::daemon::spaces::administrators);
  a.context().hlc().set_out_of_bounds(true);
  zones.open();
  threshold.open();
  upstream.open();
  log.open();
  administrators_space.open();
  const auto store = manannan::admin::key_value(administrators_space);

  std::vector<std::string> warnings;
  OwedWrites owed([&](const std::string& line) { warnings.push_back(line); });
  const std::vector<std::uint8_t> dnskey{1, 1, 3, 15, 7};
  const manannan::daemon::Target target{"aws_route53", YAML::Load("{ttl: 60}"), {{node, YAML::Load("{name: one}")}}, {"credentials"}};
  owed.make("the zone-signing key", [&] { zones.publish_keys(node, {dnskey}); });
  owed.make("the sealing key", [&] { threshold.publish_sealing_key(); });
  owed.make("the registries", [&] { upstream.import(node, {target}); });
  owed.make("the administrator", [&] { manannan::admin::set_local_administrator(store, "admin", "$argon2id$x", 7, entropy); });

  ASSERT_EQ(warnings.size(), 4u);
  for (const auto& line : warnings) EXPECT_NE(line.find(", and will be tried again: cannot "), std::string::npos) << line;
  // Nothing half written, and the store still read.
  EXPECT_TRUE(threshold.sealing_keys().empty());
  EXPECT_TRUE(upstream.targets().empty());
  EXPECT_TRUE(store.list(manannan::admin::local_administrators_prefix, true).empty());

  ASSERT_FALSE(a.context().hlc().issuing());
  a.context().hlc().set_out_of_bounds(false);
  owed.retry();
  EXPECT_TRUE(owed.empty());
  EXPECT_EQ(warnings.size(), 4u);
  EXPECT_EQ(threshold.sealing_keys().count(node), 1u);
  EXPECT_EQ(upstream.targets().size(), 1u);
  // Through the store itself: under an identity of its own, listed by its prefix and found by its key.
  const auto administrators = store.list(manannan::admin::local_administrators_prefix, false);
  ASSERT_EQ(administrators.size(), 1u);
  EXPECT_TRUE(administrators[0].first.starts_with(manannan::admin::local_administrators_prefix)) << administrators[0].first;
  EXPECT_EQ(administrators[0].second, manannan::admin::encode_local_administrator("admin", "$argon2id$x", 7));
  EXPECT_EQ(store.get(administrators[0].first), administrators[0].second);
}

}  // namespace
