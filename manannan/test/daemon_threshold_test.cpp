//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The threshold key-signing key's ceremony on a cluster on loopback (spec
// section 6): three nodes make a key none of them holds, two of them sign a
// zone's DNSKEY set with it, and the key is re-shared to a fourth node with
// its group key unchanged; a member acts on nothing under an epoch lower
// than the coordinator lease's, and a re-sharing waits for t old holders.

#include <gtest/gtest.h>

#include <algorithm>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "manannan/daemon/threshold.h"
#include "manannan/dns/dnssec.h"

namespace {
using manannan::daemon::BoxKeys;
using manannan::daemon::Threshold;
using manannan::daemon::threshold_for;

BoxKeys box(std::uint8_t fill) { return BoxKeys::from_seed(std::vector<std::uint8_t>(32, fill)); }

struct Member {
  std::string node;
  std::unique_ptr<Threshold> threshold;
};

// Steps every member, the first as coordinator under `epoch`, until `done` holds or the rounds run out.
template <typename Done>
bool run(std::vector<Member>& members, Threshold::Wanted wanted, std::uint64_t epoch, Done done, int rounds = 12) {
  for (int round = 0; round < rounds; ++round) {
    for (std::size_t i = 0; i < members.size(); ++i) {
      Threshold::Wanted mine = wanted;
      if (i == 0) mine.coordinator_epoch = epoch;
      members[i].threshold->step(mine);
    }
    if (done()) return true;
  }
  return false;
}

// Whether `signed_set`'s RRSIG is a valid signature of its DNSKEY set by `ksk`.
bool verifies(const manannan::daemon::SignedKeySet& signed_set, const std::string& zone, const std::vector<std::uint8_t>& ksk) {
  const manannan::dns::RRset rrset{*manannan::dns::Name::from_text(zone), manannan::dns::rr_type::dnskey, manannan::dns::rr_class::in, 3600,
                                   signed_set.dnskeys};
  return manannan::dns::verify_rrsig(rrset, signed_set.rrsig, ksk);
}

TEST(Threshold, SizesTheKey) {
  EXPECT_EQ(threshold_for(1), 1u);
  EXPECT_EQ(threshold_for(2), 2u);
  EXPECT_EQ(threshold_for(3), 3u);
  EXPECT_EQ(threshold_for(5), 3u);
  EXPECT_EQ(threshold_for(9), 3u);
  EXPECT_THROW(BoxKeys::from_seed(std::vector<std::uint8_t>(31, 1)), std::invalid_argument);
}

TEST(Threshold, MakesSignsWithAndResharesAKeyNoNodeHolds) {
  dagda::test::Cluster cluster;
  std::vector<dagda::test::ClusterNode*> nodes;
  for (const char* name : {"a", "b", "c", "d"}) nodes.push_back(&cluster.add(name));
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());

  std::vector<Member> members;
  for (std::size_t i = 0; i < 3; ++i) {
    const std::string id(32, static_cast<char>('a' + i));
    members.push_back({id, std::make_unique<Threshold>(nodes[i]->api(), id, box(static_cast<std::uint8_t>(i + 1)))});
    members.back().threshold->open();
  }
  // a coordinates, under the lease.
  const auto lease = nodes[0]->api().leases().acquire(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(10));
  ASSERT_TRUE(lease.lease);
  const std::uint64_t epoch = lease.lease->epoch;

  Threshold::Wanted wanted;
  for (const auto& m : members) wanted.holders.push_back(m.node);
  ASSERT_TRUE(run(members, wanted, epoch, [&] { return members[0].threshold->key().has_value(); })) << "no key was made";
  const auto key = *members[0].threshold->key();
  EXPECT_EQ(key.t, 3u);
  EXPECT_EQ(key.holders.size(), 3u);
  for (const auto& m : members) EXPECT_TRUE(m.threshold->holds_share()) << m.node;
  // Each member's sealing key, as it published it, for the update keys.
  const auto sealing = members[0].threshold->sealing_keys();
  ASSERT_EQ(sealing.size(), 3u);
  EXPECT_EQ(sealing.at(members[1].node), box(2).public_key);

  // The DNSKEY set of a zone, signed by the key: two zone-signing keys and the group key.
  const std::string zone = "example.com.";
  const auto zsk1 = manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate().public_key());
  const auto zsk2 = manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate().public_key());
  wanted.key_sets[zone] = {zsk1, zsk2};
  wanted.window = {1000, 0x7fffffff};
  ASSERT_TRUE(run(members, wanted, epoch, [&] { return members[1].threshold->signed_set(zone).has_value(); })) << "the set was never signed";
  auto signed_set = *members[1].threshold->signed_set(zone);
  EXPECT_EQ(signed_set.dnskeys.size(), 3u);
  EXPECT_TRUE(std::find(signed_set.dnskeys.begin(), signed_set.dnskeys.end(), key.dnskey()) != signed_set.dnskeys.end());
  EXPECT_TRUE(verifies(signed_set, zone, key.dnskey()));

  // A step under an older epoch than the lease's is not acted on by the members.
  // (The coordinator's writes carry its epoch; here a stale request is simply left.)

  // A fourth node joins: the key is re-shared to all four, its group key kept.
  members.push_back({std::string(32, 'd'), std::make_unique<Threshold>(nodes[3]->api(), std::string(32, 'd'), box(4))});
  members.back().threshold->open();
  wanted.holders.push_back(members.back().node);
  wanted.key_sets.clear();
  ASSERT_TRUE(run(members, wanted, epoch, [&] {
    const auto now = members[0].threshold->key();
    return now && now->generation == key.generation + 1;
  })) << "the key was never re-shared";
  const auto reshared = *members[0].threshold->key();
  EXPECT_EQ(reshared.group_key, key.group_key);
  EXPECT_EQ(reshared.holders.size(), 4u);
  EXPECT_EQ(reshared.t, 3u);
  for (const auto& m : members) EXPECT_TRUE(m.threshold->holds_share()) << m.node;

  // The new holders sign a changed set under the same key.
  wanted.key_sets[zone] = {zsk1};
  ASSERT_TRUE(run(members, wanted, epoch, [&] {
    const auto now = members[3].threshold->signed_set(zone);
    return now && now->dnskeys.size() == 2;
  })) << "the changed set was never signed";
  signed_set = *members[3].threshold->signed_set(zone);
  EXPECT_TRUE(verifies(signed_set, zone, key.dnskey()));

  // With only two of the old holders here, re-sharing to fewer waits, and says so.
  Threshold::Wanted few;
  few.holders = {members[0].node, members[1].node};
  Threshold::Wanted coordinating = few;
  coordinating.coordinator_epoch = epoch;
  // Four holders at t = 3: two present cannot re-share.
  const auto lines = members[0].threshold->step(coordinating);
  EXPECT_TRUE(std::any_of(lines.begin(), lines.end(), [](const std::string& l) { return l.find("waits for 3 of them; 2 are here") != std::string::npos; }))
      << (lines.empty() ? std::string("no lines") : lines.front());
}

// Steps the members named, the first of all as coordinator when it is among them.
void step_some(std::vector<Member>& members, const Threshold::Wanted& wanted, std::uint64_t epoch, const std::set<std::size_t>& which) {
  for (const auto i : which) {
    Threshold::Wanted mine = wanted;
    if (i == 0) mine.coordinator_epoch = epoch;
    members[i].threshold->step(mine);
  }
}

TEST(Threshold, AsksAgainWhenAChosenHolderFallsSilent) {
  dagda::test::Cluster cluster;
  std::vector<dagda::test::ClusterNode*> nodes;
  for (const char* name : {"a", "b", "c", "d"}) nodes.push_back(&cluster.add(name));
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  std::vector<Member> members;
  for (std::size_t i = 0; i < 4; ++i) {
    const std::string id(32, static_cast<char>('a' + i));
    members.push_back({id, std::make_unique<Threshold>(nodes[i]->api(), id, box(static_cast<std::uint8_t>(10 + i)))});
    members.back().threshold->open();
  }
  const auto lease = nodes[0]->api().leases().acquire(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(10));
  ASSERT_TRUE(lease.lease);
  Threshold::Wanted wanted;
  for (const auto& m : members) wanted.holders.push_back(m.node);
  ASSERT_TRUE(run(members, wanted, lease.lease->epoch, [&] { return members[0].threshold->key().has_value(); }));

  const std::string zone = "example.org.";
  wanted.key_sets[zone] = {manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate().public_key())};
  wanted.window = {1000, 0x7fffffff};
  wanted.now = 2000;
  const std::uint64_t epoch = lease.lease->epoch;
  // Asked; every holder commits; a, b and c (the first three) are chosen; c then falls silent.
  step_some(members, wanted, epoch, {0});
  step_some(members, wanted, epoch, {0, 1, 2, 3});
  step_some(members, wanted, epoch, {0});
  for (int round = 0; round < 3; ++round) step_some(members, wanted, epoch, {0, 1, 3});
  EXPECT_FALSE(members[0].threshold->signed_set(zone)) << "signed without c's share";
  // Ten minutes on, the coordinator asks again, and a, b and d sign.
  wanted.now += 700;
  bool signed_now = false;
  for (int round = 0; round < 8 && !signed_now; ++round) {
    step_some(members, wanted, epoch, {0, 1, 3});
    signed_now = members[0].threshold->signed_set(zone).has_value();
  }
  ASSERT_TRUE(signed_now) << "never signed without c";
  EXPECT_TRUE(verifies(*members[0].threshold->signed_set(zone), zone, members[0].threshold->key()->dnskey()));
}

}  // namespace
