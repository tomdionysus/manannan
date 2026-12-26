//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The store's spaces are opened as the one table (spaces.h) names them: a node
// records a space's kind and rule for good at its first open, and nodes whose
// records differ cannot be founded together.

#include <gtest/gtest.h>

#include <algorithm>
#include <set>
#include <string>

#include "dagda/test/fixtures/cluster.h"
#include "dannan/test/fixtures/stepped_time.h"
#include "manannan/daemon/admin_log.h"
#include "manannan/daemon/dagda_store.h"
#include "manannan/daemon/spaces.h"
#include "manannan/daemon/threshold.h"
#include "manannan/daemon/upstream.h"
#include "manannan/daemon/zones.h"
#include "manannan/frost/frost_ed25519.h"
#include "manannan/test/fixtures/crypto.h"
#include "manannan/test/fixtures/recording_store.h"

namespace {
using manannan::daemon::Space;

TEST(Spaces, EachIsOpenedOnceWithTheTablesKindAndRule) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const dannan::test::SteppedTime time;
  manannan::daemon::DagdaStore real(a.api());
  manannan::test::RecordingStore store(real, time);
  const manannan::test::Sha256Ports hashes;
  manannan::test::CountingEntropy entropy;
  const manannan::frost::FrostEd25519 frost(entropy);
  const manannan::test::SealingAdapters adapters;
  const manannan::daemon::HybridSealer sealer = adapters.hybrid(1);

  // Everything of the daemon that opens a space.
  manannan::daemon::Zones zones(store);
  manannan::daemon::Threshold threshold(store, std::string(32, 'a'), sealer, frost, entropy, hashes.sha256, nullptr);
  manannan::daemon::Upstream upstream(store, hashes.sha256);
  manannan::daemon::AdminLog log(store);
  manannan::daemon::RegisterSpace administrators(store, manannan::daemon::spaces::administrators);
  zones.open();
  threshold.open();
  upstream.open();
  log.open();
  administrators.open();

  const auto opened = store.opened();
  EXPECT_EQ(opened.size(), manannan::daemon::spaces::all.size());
  std::set<std::string> names;
  for (const Space& named : manannan::daemon::spaces::all) {
    EXPECT_TRUE(names.insert(named.name).second) << named.name << " is in the table twice";
    const auto found = std::find_if(opened.begin(), opened.end(), [&](const Space& space) { return std::string(space.name) == named.name; });
    ASSERT_NE(found, opened.end()) << named.name << " is not opened";
    EXPECT_EQ(found->rule, named.rule) << named.name;
    EXPECT_EQ(found->takes_decided, named.takes_decided) << named.name;
    EXPECT_EQ(found->removal_final, named.removal_final) << named.name;
  }
}

}  // namespace
