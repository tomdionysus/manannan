//
// Manannan - distributed DNS backend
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
#include <array>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include "dagda/lease/lease.h"
#include "dagda/test/fixtures/cluster.h"
#include "dannan/identity/node_id.h"
#include "manannan/daemon/dagda_store.h"
#include "manannan/daemon/keycheck.h"
#include "manannan/daemon/sealing.h"
#include "manannan/daemon/threshold.h"
#include "manannan/daemon/updates.h"
#include "manannan/daemon/zones.h"
#include "manannan/dns/dnssec.h"
#include "manannan/frost/frost.h"
#include "manannan/frost/frost_ed25519.h"
#include "manannan/test/fixtures/agreed_registers.h"
#include "manannan/test/fixtures/crypto.h"
#include "manannan/test/fixtures/refused_commits.h"

namespace {
using manannan::daemon::HybridSealer;
using manannan::daemon::Sealer;
using manannan::daemon::SignedKeySet;
using manannan::daemon::Threshold;
using manannan::daemon::threshold_for;

std::string hex_of(std::span<const std::uint8_t> octets) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out;
  for (const auto o : octets) out += std::string{digits[o >> 4], digits[o & 0x0f]};
  return out;
}

// Writes registers into the keys' space as another writer would, past what Threshold checks.
void put_raw(dagda::test::ClusterNode& node, const std::map<std::string, std::string>& values) {
  // The Threshold under test holds the space open on this node: the writes go to it by its id.
  const auto space = node.api().heads().id_of(Threshold::space);
  std::vector<dagda::heads::RegisterOp> ops;
  for (const auto& [key, value] : values) ops.push_back(dagda::heads::RegisterOp::put(key, dagda::store::Bytes(value.begin(), value.end())));
  const auto written = node.api().registers().commit(space, std::move(ops), std::chrono::seconds(10));
  ASSERT_TRUE(written.mutation.finished) << written.mutation.why;
}

bool says(const std::vector<std::string>& lines, const std::string& text) {
  return std::any_of(lines.begin(), lines.end(), [&](const std::string& l) { return l.find(text) != std::string::npos; });
}

// A member and the sealer its Threshold holds, which outlives it.
struct Member {
  std::string node;
  std::unique_ptr<Sealer> sealer;
  std::unique_ptr<manannan::daemon::DagdaStore> store;  // outlives the threshold
  std::unique_ptr<Threshold> threshold;
};

// Node `id` on `on`, its sealer's custody filled with `fill`, its space open.
Member member(const manannan::test::SealingAdapters& adapters, dagda::test::ClusterNode& on, const std::string& id, std::uint8_t fill,
              const manannan::daemon::ThresholdScheme& frost, dannan::crypto::Entropy& entropy, manannan::daemon::AgreedRegisters* agreed = nullptr) {
  Member m{id, std::make_unique<HybridSealer>(adapters.hybrid(fill)), std::make_unique<manannan::daemon::DagdaStore>(on.api()), nullptr};
  m.threshold = std::make_unique<Threshold>(*m.store, id, *m.sealer, frost, entropy, adapters.sha256, agreed);
  m.threshold->open();
  m.threshold->publish_sealing_key();
  return m;
}

// Steps every member, the first as coordinator under `epoch`, until `done` holds or the rounds run out.
template <typename Done>
bool run(std::vector<Member>& members, Threshold::Wanted wanted, std::uint64_t epoch, Done done, int rounds = 12) {
  for (int round = 0; round < rounds; ++round) {
    for (std::size_t i = 0; i < members.size(); ++i) {
      Threshold::Wanted mine = wanted;
      if (i == 0) {
        mine.coordinator_epoch = epoch;
        mine.majority = true;
      }
      members[i].threshold->step(mine);
    }
    if (done()) return true;
  }
  return false;
}

// Whether `signed_set`'s RRSIG is a valid signature of its DNSKEY set by `ksk`.
bool verifies(const manannan::daemon::SignedKeySet& signed_set, const std::string& zone, const std::vector<std::uint8_t>& ksk,
              const dannan::crypto::Verifier& ed25519) {
  const manannan::dns::RRset rrset{*manannan::dns::Name::from_text(zone), manannan::dns::rr_type::dnskey, manannan::dns::rr_class::in, 3600,
                                   signed_set.dnskeys};
  return manannan::dns::verify_rrsig(rrset, signed_set.rrsig, ksk, ed25519);
}

// One or two nodes: one holder signs, so a holder lost for good never strands
// the key; from three, a majority (Decision 67).
TEST(Threshold, SizesTheKey) {
  EXPECT_EQ(threshold_for(1), 1u);
  EXPECT_EQ(threshold_for(2), 1u);
  EXPECT_EQ(threshold_for(3), 2u);
  EXPECT_EQ(threshold_for(4), 3u);
  EXPECT_EQ(threshold_for(5), 3u);
  EXPECT_EQ(threshold_for(9), 5u);
  for (std::size_t n = 2; n < 12; ++n) EXPECT_LT(threshold_for(n), n) << n;
}

TEST(Threshold, MakesSignsWithAndResharesAKeyNoNodeHolds) {
  dagda::test::Cluster cluster;
  manannan::test::CountingEntropy entropy;
  const manannan::frost::FrostEd25519 frost(entropy);
  std::vector<dagda::test::ClusterNode*> nodes;
  for (const char* name : {"a", "b", "c", "d"}) nodes.push_back(&cluster.add(name));
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const manannan::test::SealingAdapters adapters;

  std::vector<Member> members;
  for (std::size_t i = 0; i < 3; ++i)
    members.push_back(member(adapters, *nodes[i], std::string(32, static_cast<char>('a' + i)), static_cast<std::uint8_t>(i + 1), frost, entropy));
  // a coordinates, under the lease.
  const auto lease = nodes[0]->api().leases().acquire(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(10));
  ASSERT_TRUE(lease.lease);
  const std::uint64_t epoch = lease.lease->epoch;

  Threshold::Wanted wanted;
  for (const auto& m : members) wanted.holders.push_back(m.node);
  ASSERT_TRUE(run(members, wanted, epoch, [&] { return members[0].threshold->key().has_value(); })) << "no key was made";
  const auto key = *members[0].threshold->key();
  EXPECT_EQ(key.t, 2u);
  EXPECT_EQ(key.holders.size(), 3u);
  for (const auto& m : members) EXPECT_TRUE(m.threshold->holds_share()) << m.node;
  // Each member's sealing key, as it published it, for the update keys.
  const auto sealing = members[0].threshold->sealing_keys();
  ASSERT_EQ(sealing.size(), 3u);
  EXPECT_EQ(sealing.at(members[1].node), members[1].sealer->public_key());

  // The DNSKEY set of a zone, signed by the key: two zone-signing keys and the group key.
  const std::string zone = "example.com.";
  const manannan::test::DnssecAdapters dnssec;
  const auto zsk1 = manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer).public_key());
  const auto zsk2 = manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer).public_key());
  wanted.key_sets[zone] = {zsk1, zsk2};
  wanted.window = {1000, 0x7fffffff};
  ASSERT_TRUE(run(members, wanted, epoch, [&] { return members[1].threshold->signed_set(zone).has_value(); })) << "the set was never signed";
  auto signed_set = *members[1].threshold->signed_set(zone);
  EXPECT_EQ(signed_set.dnskeys.size(), 3u);
  EXPECT_TRUE(std::find(signed_set.dnskeys.begin(), signed_set.dnskeys.end(), key.dnskey()) != signed_set.dnskeys.end());
  EXPECT_TRUE(verifies(signed_set, zone, key.dnskey(), dnssec.ed25519));

  // A step under an older epoch than the lease's is not acted on by the members.
  // (The coordinator's writes carry its epoch; here a stale request is simply left.)

  // A fourth node joins: the key is re-shared to all four, its group key kept.
  members.push_back(member(adapters, *nodes[3], std::string(32, 'd'), 4, frost, entropy));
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
  EXPECT_TRUE(verifies(signed_set, zone, key.dnskey(), dnssec.ed25519));

  // With only two of the old holders here, re-sharing to fewer waits, and says so.
  Threshold::Wanted few;
  few.holders = {members[0].node, members[1].node};
  Threshold::Wanted coordinating = few;
  coordinating.coordinator_epoch = epoch;
  coordinating.majority = true;
  // Four holders at t = 3: two present cannot re-share.
  const auto lines = members[0].threshold->step(coordinating);
  EXPECT_TRUE(std::any_of(lines.begin(), lines.end(), [](const std::string& l) { return l.find("waits for 3 of them; 2 are here") != std::string::npos; }))
      << (lines.empty() ? std::string("no lines") : lines.front());
}

// Steps the members named, the first of all as coordinator when it is among them.
void step_some(std::vector<Member>& members, const Threshold::Wanted& wanted, std::uint64_t epoch, const std::set<std::size_t>& which) {
  for (const auto i : which) {
    Threshold::Wanted mine = wanted;
    if (i == 0) {
      mine.coordinator_epoch = epoch;
      mine.majority = true;
    }
    members[i].threshold->step(mine);
  }
}

TEST(Threshold, AsksAgainWhenAChosenHolderFallsSilent) {
  dagda::test::Cluster cluster;
  manannan::test::CountingEntropy entropy;
  const manannan::frost::FrostEd25519 frost(entropy);
  std::vector<dagda::test::ClusterNode*> nodes;
  for (const char* name : {"a", "b", "c", "d"}) nodes.push_back(&cluster.add(name));
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const manannan::test::SealingAdapters adapters;
  std::vector<Member> members;
  for (std::size_t i = 0; i < 4; ++i)
    members.push_back(member(adapters, *nodes[i], std::string(32, static_cast<char>('a' + i)), static_cast<std::uint8_t>(10 + i), frost, entropy));
  const auto lease = nodes[0]->api().leases().acquire(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(10));
  ASSERT_TRUE(lease.lease);
  Threshold::Wanted wanted;
  for (const auto& m : members) wanted.holders.push_back(m.node);
  ASSERT_TRUE(run(members, wanted, lease.lease->epoch, [&] { return members[0].threshold->key().has_value(); }));

  const std::string zone = "example.org.";
  const manannan::test::DnssecAdapters dnssec;
  wanted.key_sets[zone] = {manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer).public_key())};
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
  EXPECT_TRUE(verifies(*members[0].threshold->signed_set(zone), zone, members[0].threshold->key()->dnskey(), dnssec.ed25519));
}

// What the space holds that this node cannot use: a share that is not one,
// a signature that cannot be read, a sealing key that is not hex; and the
// space read past one page.
TEST(Threshold, PassesOverWhatItCannotUse) {
  dagda::test::Cluster cluster;
  manannan::test::CountingEntropy entropy;
  const manannan::frost::FrostEd25519 frost(entropy);
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const std::string node(32, 'a');
  // This node's sealing: the hybrid, and 0.5's box opened when admitted.
  const manannan::test::SealingAdapters adapters;
  const auto hybrid = adapters.hybrid(1);
  const auto previous = adapters.hybrid(9);
  const auto box = manannan::test::SealingAdapters::box(1);
  std::vector<std::string> admitted;
  bool admit = true;
  // Only the box is asked of `admit`: the previous key's relaxation is admitted, and counted in `custody_asked`.
  int custody_asked = 0;
  const manannan::daemon::Sealing sealing(hybrid, previous, box, [&](manannan::daemon::Sealing::Form fallback, std::string_view context) {
    if (fallback == manannan::daemon::Sealing::Form::custody_v1) return ++custody_asked > 0;
    admitted.emplace_back(context);
    return admit;
  });

  // Never opened: nothing can be read.
  manannan::daemon::DagdaStore unopened_store(a.api());
  Threshold unopened(unopened_store, node, sealing, frost, entropy, adapters.sha256, nullptr);
  EXPECT_THROW(unopened.sealers(), std::runtime_error);
  EXPECT_THROW(unopened.sealing_keys(), std::runtime_error);
  EXPECT_THROW(unopened.signed_sets(), std::runtime_error);

  manannan::daemon::DagdaStore threshold_store(a.api());
  Threshold threshold(threshold_store, node, sealing, frost, entropy, adapters.sha256, nullptr);
  threshold.open();
  threshold.publish_sealing_key();
  const manannan::frost::Scalar one{1};
  put_raw(a, {{"ksk", "{generation: 1, group_key: " + hex_of(manannan::frost::base_times(one)) + ", t: 1, holders: [" + node + "], public: {" + node + ": " +
                          hex_of(manannan::frost::base_times(one)) + "}}"}});
  EXPECT_FALSE(threshold.holds_share());
  // Not a map; not hex; sealed to it, but not a scalar.
  put_raw(a, {{"held/" + node, "plain"}});
  EXPECT_FALSE(threshold.holds_share());
  put_raw(a, {{"held/" + node, "{generation: 1, sealed: 00zz}"}});
  EXPECT_FALSE(threshold.holds_share());
  // Sealed as 0.5 sealed it, in a box.
  const auto boxed = [&](const manannan::frost::Scalar& plain) { return hex_of(*box.seal(box.public_key(), plain, "")); };
  manannan::frost::Scalar too_large{};
  too_large.fill(0xff);
  put_raw(a, {{"held/" + node, "{generation: 1, sealed: " + boxed(too_large) + "}"}});
  EXPECT_FALSE(threshold.holds_share());
  // Sealed to it in the current form, but to another place.
  put_raw(a, {{"held/" + node, "{generation: 1, sealed: " + hex_of(*hybrid.seal(hybrid.public_key(), one, "held/" + std::string(32, 'b'))) + "}"}});
  EXPECT_FALSE(threshold.holds_share());
  // A share 0.5 sealed: refused, it is not read, and not sealed again.
  put_raw(a, {{"held/" + node, "{generation: 1, sealed: " + boxed(one) + "}"}});
  admit = false;
  EXPECT_FALSE(threshold.holds_share());
  EXPECT_FALSE(says(threshold.step({}), "sealed again"));
  // Admitted, it is read under the relaxation, and the first step seals it again in the current form.
  admit = true;
  admitted.clear();
  EXPECT_TRUE(threshold.holds_share());
  EXPECT_EQ(admitted, std::vector<std::string>{"held/" + node});
  EXPECT_TRUE(says(threshold.step({}), "sealed again in the current one"));
  EXPECT_FALSE(says(threshold.step({}), "sealed again"));
  // Now the hybrid alone opens it: refused, the relaxation is not even asked.
  admit = false;
  admitted.clear();
  EXPECT_TRUE(threshold.holds_share());
  EXPECT_TRUE(admitted.empty());
  // Sealed to the node's previous hybrid key (0.5's derivation): read
  // without the relaxation, and sealed again to the current key.
  put_raw(a, {{"held/" + node, "{generation: 1, sealed: " + hex_of(*hybrid.seal(previous.public_key(), one, "held/" + node)) + "}"}});
  manannan::daemon::OlderForms counts;
  threshold.count_forms(sealing, counts);
  EXPECT_EQ(counts, (manannan::daemon::OlderForms{.custody_v1 = 1, .box = 0}));
  EXPECT_TRUE(threshold.holds_share());
  EXPECT_GT(custody_asked, 0);
  EXPECT_TRUE(says(threshold.step({}), "sealed again in the current one"));
  EXPECT_FALSE(says(threshold.step({}), "sealed again"));
  EXPECT_TRUE(admitted.empty());
  counts = {};
  threshold.count_forms(sealing, counts);
  EXPECT_EQ(counts, manannan::daemon::OlderForms{});

  // Two kept, the one in use beside a later ceremony's: both are sealed again, and the one in use is read.
  const auto old_form = [&] { return hex_of(*hybrid.seal(previous.public_key(), one, "held/" + node)); };
  put_raw(a, {{"held/" + node, "{generation: 2, sealed: " + old_form() + ", previous: {generation: 1, sealed: " + old_form() + "}}"}});
  EXPECT_TRUE(threshold.holds_share());
  EXPECT_TRUE(says(threshold.step({}), "sealed again in the current one"));
  EXPECT_FALSE(says(threshold.step({}), "sealed again"));
  EXPECT_TRUE(threshold.holds_share());

  // A signature that cannot be read is no signature.
  put_raw(a, {{"rrsig/good.", "{dnskeys: [00ff], rrsig: abcd, expiration: 5}"}, {"rrsig/bad.", "plain"}});
  const auto sets = threshold.signed_sets();
  ASSERT_EQ(sets.size(), 1u);
  EXPECT_EQ(sets.at("good.").expiration, 5u);
  EXPECT_EQ(sets.at("good.").rrsig, (std::vector<std::uint8_t>{0xab, 0xcd}));

  // Three hundred more sealers than fit a page; none of their keys is one.
  for (int batch = 0; batch < 3; ++batch) {
    std::map<std::string, std::string> fill;
    for (int i = 0; i < 100; ++i) fill["kem/n" + std::to_string(1000 + batch * 100 + i)] = i % 2 == 0 ? "not hex" : "abc";
    put_raw(a, fill);
  }
  EXPECT_EQ(threshold.sealers().size(), 301u);
  const auto keys = threshold.sealing_keys();
  ASSERT_EQ(keys.size(), 1u);
  EXPECT_EQ(keys.at(node), hybrid.public_key());
}

// What a member says of a ceremony it cannot take part in, and a
// coordinator of one that waits or has lost a member.
TEST(Threshold, SaysWhyACeremonyCannotGoOn) {
  dagda::test::Cluster cluster;
  manannan::test::CountingEntropy entropy;
  const manannan::frost::FrostEd25519 frost(entropy);
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const std::string node(32, 'a');
  const std::string other(32, 'b');
  const std::string dealer(32, 'd');
  const manannan::test::SealingAdapters adapters;
  const auto sealer = adapters.hybrid(1);
  manannan::daemon::DagdaStore threshold_store(a.api());
  Threshold threshold(threshold_store, node, sealer, frost, entropy, adapters.sha256, nullptr);
  threshold.open();
  threshold.publish_sealing_key();
  Threshold::Wanted wanted;
  wanted.holders = {node};

  // A new key's dealing that gives this node no share does not hold.
  put_raw(a, {{"ceremony", "{id: 8, epoch: 0, t: 1, members: [" + dealer + ", " + node + "], dealers: [" + dealer + ", " + node + "], from: 0}"},
              {"deal/8/" + dealer, "{published: 00, shares: {}}"}});
  auto lines = threshold.step(wanted);
  EXPECT_TRUE(says(lines, "ceremony 8: the dealing of " + dealer + " does not hold")) << (lines.empty() ? "no lines" : lines.front());

  // A member whose published key is hex but no key: nothing is dealt to anyone.
  put_raw(a, {{"ceremony", "{id: 9, epoch: 0, t: 1, members: [" + node + ", " + other + "], dealers: [" + node + ", " + other + "], from: 0}"},
              {"kem/" + other, "abcd"}});
  lines = threshold.step(wanted);
  EXPECT_TRUE(says(lines, "ceremony 9: this node cannot seal to the key " + other + " published, and dealt nothing"))
      << (lines.empty() ? "no lines" : lines.front());
  EXPECT_FALSE(says(lines, "ceremony 9: this node dealt"));

  // A re-sharing of the key's generation, which this node holds no share of.
  const manannan::frost::Scalar one{1};
  const std::string point = hex_of(manannan::frost::base_times(one));
  put_raw(a, {{"ksk", "{generation: 5, group_key: " + point + ", t: 1, holders: [" + node + "], public: {" + node + ": " + point + "}}"},
              {"ceremony", "{id: 7, epoch: 0, t: 1, members: [" + node + "], dealers: [" + node + "], from: 5}"}});
  lines = threshold.step(wanted);
  EXPECT_TRUE(says(lines, "ceremony 7: this node cannot deal, holding no share of generation 5")) << (lines.empty() ? "no lines" : lines.front());

  // The coordinator waits for the dealing.
  Threshold::Wanted coordinating = wanted;
  coordinating.coordinator_epoch = 1;
  coordinating.majority = true;
  lines = threshold.step(coordinating);
  EXPECT_TRUE(says(lines, "ceremony 7 waits for a dealing from " + node)) << (lines.empty() ? "no lines" : lines.front());

  // A member no longer here: the ceremony is abandoned.
  coordinating.holders = {other};
  lines = threshold.step(coordinating);
  EXPECT_TRUE(says(lines, "ceremony 7 abandoned: a member is no longer here")) << (lines.empty() ? "no lines" : lines.front());
}

// A register removed long ago can come back from an old store: a ceremony
// already closed is taken up by no member and removed by the coordinator,
// the key and the share as they were; so is a request for a signature that
// nothing needs.
TEST(Threshold, TakesUpNothingAlreadyClosed) {
  dagda::test::Cluster cluster;
  manannan::test::CountingEntropy entropy;
  const manannan::frost::FrostEd25519 frost(entropy);
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const std::string node(32, 'a');
  const manannan::test::SealingAdapters adapters;
  std::vector<Member> members;
  members.push_back(member(adapters, a, node, 1, frost, entropy));
  auto& threshold = *members.front().threshold;
  const auto lease = a.api().leases().acquire(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(10));
  ASSERT_TRUE(lease.lease);
  const std::uint64_t epoch = lease.lease->epoch;
  Threshold::Wanted wanted;
  wanted.holders = {node};
  ASSERT_TRUE(run(members, wanted, epoch, [&] { return threshold.key().has_value(); }));
  const auto key = *threshold.key();
  ASSERT_EQ(key.generation, 1u);
  const auto held = [&](const std::string& register_key) {
    const auto got = a.api().registers().get(a.api().heads().id_of(Threshold::space), register_key, std::chrono::seconds(10));
    EXPECT_TRUE(got.finished) << got.why;
    return got.value.has_value();
  };

  // The founding ceremony, back without its dealing.
  put_raw(a, {{"ceremony", "{id: 1, epoch: " + std::to_string(epoch) + ", t: 1, members: [" + node + "], dealers: [" + node + "], from: 0}"}});
  auto lines = threshold.step(wanted);
  EXPECT_FALSE(says(lines, "this node dealt"));
  EXPECT_FALSE(held("deal/1/" + node));
  Threshold::Wanted coordinating = wanted;
  coordinating.coordinator_epoch = epoch;
  coordinating.majority = true;
  put_raw(a, {{"deal/1/" + node, "{published: 00, shares: {}}"}});
  lines = threshold.step(coordinating);
  EXPECT_TRUE(says(lines, "ceremony 1 removed: the key is past it, at generation 1")) << (lines.empty() ? "no lines" : lines.front());
  EXPECT_FALSE(held("ceremony"));
  EXPECT_FALSE(held("deal/1/" + node));
  for (int round = 0; round < 4; ++round) threshold.step(coordinating);
  EXPECT_EQ(threshold.key()->group_key, key.group_key);
  EXPECT_EQ(threshold.key()->generation, 1u);
  EXPECT_TRUE(threshold.holds_share());

  // A zone's set signed, then an older request for the same set back.
  const std::string zone = "example.com.";
  const manannan::test::DnssecAdapters dnssec;
  const auto zsk = manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer).public_key());
  wanted.key_sets[zone] = {zsk};
  wanted.window = {1000, 0x7fffffff};
  ASSERT_TRUE(run(members, wanted, epoch, [&] { return threshold.signed_set(zone).has_value(); }));
  const auto good = *threshold.signed_set(zone);
  std::string dnskeys;
  for (const auto& k : good.dnskeys) dnskeys += (dnskeys.empty() ? "" : ", ") + hex_of(k);
  put_raw(a, {{"sign/" + zone, "{id: old, epoch: " + std::to_string(epoch) + ", generation: 1, dnskeys: [" + dnskeys +
                                   "], inception: 10, expiration: 20, ttl: 3600, set: [], asked: 0}"}});
  coordinating = wanted;
  coordinating.coordinator_epoch = epoch;
  coordinating.majority = true;
  for (int round = 0; round < 6; ++round) {
    threshold.step(coordinating);
    ASSERT_EQ(threshold.signed_set(zone)->expiration, good.expiration);
  }
  EXPECT_FALSE(held("sign/" + zone));
}

// A node that joins and leaves before the re-sharing closes: the share each
// holder already took of the new generation must not cost it the old one,
// and the next ceremony takes nothing of the abandoned one for its own.
TEST(Threshold, KeepsTheKeyWhenAResharingIsAbandoned) {
  dagda::test::Cluster cluster;
  manannan::test::CountingEntropy entropy;
  const manannan::frost::FrostEd25519 frost(entropy);
  auto& a = cluster.add("a");
  auto& b = cluster.add("b");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const manannan::test::SealingAdapters adapters;
  std::vector<Member> members;
  members.push_back(member(adapters, a, std::string(32, 'a'), 1, frost, entropy));
  const auto lease = a.api().leases().acquire(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(10));
  ASSERT_TRUE(lease.lease);
  const std::uint64_t epoch = lease.lease->epoch;
  auto& threshold = *members.front().threshold;
  Threshold::Wanted alone;
  alone.holders = {members.front().node};
  alone.agreed_members = 2;
  ASSERT_TRUE(run(members, alone, epoch, [&] { return threshold.key().has_value(); }));
  const auto key = *threshold.key();

  // The second node joins; the first deals and takes its new share, the second does nothing yet.
  members.push_back(member(adapters, b, std::string(32, 'b'), 2, frost, entropy));
  Threshold::Wanted both = alone;
  both.holders.push_back(members.back().node);
  Threshold::Wanted coordinating = both;
  coordinating.coordinator_epoch = epoch;
  coordinating.majority = true;
  bool took = false;
  for (int round = 0; round < 6 && !took; ++round) took = says(threshold.step(coordinating), "this node holds its share");
  ASSERT_TRUE(took);
  EXPECT_TRUE(threshold.holds_share()) << "the share of the key in use went with the new one";

  // It leaves: abandoned, and the key still signs.
  coordinating = alone;
  coordinating.coordinator_epoch = epoch;
  coordinating.majority = true;
  EXPECT_TRUE(says(threshold.step(coordinating), "abandoned: a member is no longer here"));
  EXPECT_TRUE(threshold.holds_share());
  const std::string zone = "example.com.";
  const manannan::test::DnssecAdapters dnssec;
  std::vector<Member> first;
  first.push_back(std::move(members.front()));
  alone.key_sets[zone] = {manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer).public_key())};
  alone.window = {1000, 0x7fffffff};
  ASSERT_TRUE(run(first, alone, epoch, [&] { return threshold.signed_set(zone).has_value(); })) << "the key was lost";
  EXPECT_TRUE(verifies(*threshold.signed_set(zone), zone, key.dnskey(), dnssec.ed25519));
  members.front() = std::move(first.front());

  // It comes back: the key is re-shared to both, and the shares before are gone.
  ASSERT_TRUE(run(members, both, epoch, [&] { return threshold.key()->holders.size() == 2; })) << "never re-shared";
  EXPECT_EQ(threshold.key()->group_key, key.group_key);
  ASSERT_TRUE(run(members, both, epoch, [&] {
    const auto held = a.api().registers().get(a.api().heads().id_of(Threshold::space), "held/" + members.front().node, std::chrono::seconds(10));
    return held.value && std::string(held.value->value.begin(), held.value->value.end()).find("previous") == std::string::npos;
  }));
  for (const auto& m : members) EXPECT_TRUE(m.threshold->holds_share()) << m.node;
}

// The Tir laws (Decision 67): no special nodes, no special roles; nodes may
// drop in and out at any time and may never come back.

// The wanted holders come from the agreed roster, not from who is heard now.
TEST(Threshold, HoldersFollowTheRosterNotLiveness) {
  using std::chrono::hours;
  manannan::daemon::RosterView view;
  view.members = {"a", "b", "c", "x"};
  view.active = {"a", "b"};
  view.sealers = {"a", "b", "c", "s"};
  view.absent_for = {{"c", hours(2)}, {"x", hours(30)}};
  view.retire_after = hours(24);
  const auto wanted = manannan::daemon::wanted_from(view);
  // c is silent, and a holder still; x never published a sealing key; s is not on the roster.
  EXPECT_EQ(wanted.holders, (std::vector<std::string>{"a", "b", "c"}));
  EXPECT_EQ(wanted.absent, (std::set<std::string>{"c"}));
  // Gone only past the window: c is not.
  EXPECT_TRUE(wanted.gone.empty());
  view.absent_for["c"] = hours(25);
  EXPECT_EQ(manannan::daemon::wanted_from(view).gone, (std::set<std::string>{"c"}));
}

// The holders (Decision 73): the serving nodes with a sealing key, topped up
// to three by the others in node-id order, by membership, not presence.
manannan::daemon::RosterView roster_of(std::vector<std::string> members, std::vector<std::string> serving) {
  manannan::daemon::RosterView view;
  view.members = members;
  view.active = members;
  view.sealers = members;
  view.serving = std::move(serving);
  return view;
}

TEST(Holders, ThreeServingNodesHoldAlone) {
  const auto wanted = manannan::daemon::wanted_from(roster_of({"a", "b", "c", "d"}, {"b", "c", "d"}));
  EXPECT_EQ(wanted.holders, (std::vector<std::string>{"b", "c", "d"}));
}

TEST(Holders, TwoServingNodesAreToppedUpByTheLowestNonServingId) {
  const auto wanted = manannan::daemon::wanted_from(roster_of({"d", "c", "b", "a"}, {"b", "d"}));
  EXPECT_EQ(wanted.holders, (std::vector<std::string>{"a", "b", "d"}));
}

TEST(Holders, AnAbsentHolderStaysAHolder) {
  auto view = roster_of({"a", "b", "c", "d"}, {"a", "b"});
  view.active = {"a", "b", "d"};
  view.absent_for = {{"c", std::chrono::hours(2)}};
  const auto wanted = manannan::daemon::wanted_from(view);
  EXPECT_EQ(wanted.holders, (std::vector<std::string>{"a", "b", "c"}));
  EXPECT_EQ(wanted.absent, (std::set<std::string>{"c"}));
}

TEST(Holders, ANonServingHolderStepsDownWhenAThirdNodeServes) {
  EXPECT_EQ(manannan::daemon::wanted_from(roster_of({"a", "b", "c", "d"}, {"a", "b"})).holders, (std::vector<std::string>{"a", "b", "c"}));
  EXPECT_EQ(manannan::daemon::wanted_from(roster_of({"a", "b", "c", "d"}, {"a", "b", "d"})).holders, (std::vector<std::string>{"a", "b", "d"}));
}

TEST(Holders, ANodeWithoutASealingKeyNeverHolds) {
  auto view = roster_of({"a", "b", "c", "d"}, {"a", "b", "c"});
  view.sealers = {"a", "b", "d"};
  EXPECT_EQ(manannan::daemon::wanted_from(view).holders, (std::vector<std::string>{"a", "b", "d"}));
  view.sealers = {"a", "b"};
  EXPECT_EQ(manannan::daemon::wanted_from(view).holders, (std::vector<std::string>{"a", "b"}));
}

// A node refusing "dnssec.sign" takes no part, serving or not, sealing key or not.
TEST(Holders, ANodeRefusingDnssecSignNeverHolds) {
  auto view = roster_of({"a", "b", "c", "d", "e"}, {"a", "b", "c"});
  view.refusing = {"c", "d"};
  EXPECT_EQ(manannan::daemon::wanted_from(view).holders, (std::vector<std::string>{"a", "b", "e"}));
}

// Gone, a holder stays one and is reported; retired, the next node in order takes its place.
TEST(Holders, AGoneOrRetiredHolderIsReplacedAtTheNextReshare) {
  auto view = roster_of({"a", "b", "c", "d"}, {"a", "b"});
  view.active = {"a", "b", "d"};
  view.absent_for = {{"c", std::chrono::hours(30)}};
  const auto gone = manannan::daemon::wanted_from(view);
  EXPECT_EQ(gone.holders, (std::vector<std::string>{"a", "b", "c"}));
  EXPECT_EQ(gone.gone, (std::set<std::string>{"c"}));
  view.retired = {"c"};
  const auto retired = manannan::daemon::wanted_from(view);
  EXPECT_EQ(retired.holders, (std::vector<std::string>{"a", "b", "d"}));
  EXPECT_TRUE(retired.gone.empty());
}

// Adverts are peer input: only "1" counts; anything else counts as absent and
// is named by its size, never its text; an advert of another name is not ours.
TEST(Adverts, AnAdvertCountsOnlyWhenItSaysOne) {
  const std::string big(4096, 'x');
  const auto said = manannan::daemon::said_of({
      {"a", {{"manannan/serves", "1"}, {"manannan/refuses-signing", "1"}}},
      {"b", {{"manannan/serves", ""}}},
      {"c", {{"manannan/serves", "yes"}, {"manannan/refuses-signing", "0"}}},
      {"d", {{"manannan/serves", big}, {"other/advert", "1"}}},
  });
  EXPECT_EQ(said.serving, (std::set<std::string>{"a"}));
  EXPECT_EQ(said.refusing, (std::set<std::string>{"a"}));
  ASSERT_EQ(said.lines.size(), 4u);
  EXPECT_EQ(said.lines[3], "node d's advert manannan/serves holds 4096 octets, not \"1\": counted as absent");
  for (const auto& line : said.lines) {
    EXPECT_EQ(line.find("yes"), std::string::npos);
    EXPECT_EQ(line.find("xxxx"), std::string::npos);
  }
}

// The follow-up load settles: a load whose key sets match the last asks nothing.
TEST(KeySetFollowUp, ALoadMatchingTheLastAsksNothing) {
  manannan::daemon::KeySetFollowUp follow_up;
  const manannan::daemon::KeySetFollowUp::KeySets sets{{"example.", {{1, 2, 3}}}};
  EXPECT_FALSE(follow_up.after({}));
  EXPECT_TRUE(follow_up.after(sets));
  EXPECT_FALSE(follow_up.after(sets));
  EXPECT_FALSE(follow_up.after(sets));
}

// Sets that change at every load ask at most most_follow_ups loads in a row;
// a load matching the last ends the run, and the next change asks again.
TEST(KeySetFollowUp, ARunOfChangingLoadsStopsAtTheBound) {
  using manannan::daemon::KeySetFollowUp;
  KeySetFollowUp follow_up;
  const auto sets = [](std::uint8_t n) { return KeySetFollowUp::KeySets{{"example.", {{n}}}}; };
  for (int i = 0; i < KeySetFollowUp::most_follow_ups; ++i) {
    EXPECT_TRUE(follow_up.after(sets(static_cast<std::uint8_t>(i + 1))));
    EXPECT_TRUE(follow_up.unsettled().empty());
  }
  // At the bound, still changing: refused, and the zones named once.
  EXPECT_FALSE(follow_up.after(sets(100)));
  EXPECT_EQ(follow_up.unsettled(), (std::vector<std::string>{"example."}));
  EXPECT_TRUE(follow_up.unsettled().empty());
  EXPECT_FALSE(follow_up.after(sets(101)));
  EXPECT_TRUE(follow_up.unsettled().empty());
  EXPECT_FALSE(follow_up.after(sets(101)));
  EXPECT_TRUE(follow_up.after(sets(102)));
  EXPECT_TRUE(follow_up.unsettled().empty());
}

// A cluster of members on loopback, the first coordinating under the lease.
class Laws : public ::testing::Test {
 protected:
  // `count` members, and `bare` more nodes on the roster that never open the keys space.
  void start(std::size_t count, std::size_t bare = 0) {
    for (std::size_t i = 0; i < count + bare; ++i) nodes.push_back(&cluster.add(std::string(1, static_cast<char>('a' + i))));
    cluster.start_all();
    ASSERT_TRUE(cluster.converged());
    for (std::size_t i = 0; i < count; ++i)
      members.push_back(member(adapters, *nodes[i], dannan::identity::to_string(nodes[i]->id()), static_cast<std::uint8_t>(40 + i),
                               other && i == other_at ? *other : static_cast<const manannan::daemon::ThresholdScheme&>(frost), entropy, &agreed));
    const auto acquired = nodes[0]->api().leases().acquire(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(10));
    ASSERT_TRUE(acquired.lease);
    lease = *acquired.lease;
  }
  // The operator asks on member `on` for member `target` to be retired, the ask standing for good.
  void ask(std::size_t on, std::size_t target) { members[on].threshold->ask_retire(members[target].node, 0xffffffffu); }
  // Every member a holder, present, none gone, on the majority side.
  Threshold::Wanted whole() const {
    Threshold::Wanted wanted;
    for (const auto& m : members) wanted.holders.push_back(m.node);
    wanted.majority = true;
    wanted.agreed_members = members.size();
    return wanted;
  }
  // Steps the members named, each with its own view; the first, when named, coordinates under the lease.
  template <typename View, typename Done>
  bool run_views(const std::set<std::size_t>& which, View view_of, Done done, int rounds = 14) {
    for (int round = 0; round < rounds; ++round) {
      for (const auto i : which) {
        Threshold::Wanted mine = view_of(i);
        if (mine.agreed_members == 0) mine.agreed_members = members.size();
        if (i == 0) {
          mine.coordinator_epoch = lease.epoch;
          mine.majority = true;
          mine.lease = lease;
        }
        members[i].threshold->step(mine);
      }
      if (done()) return true;
    }
    return false;
  }
  // A key made by every member.
  void make_key() {
    std::set<std::size_t> all;
    for (std::size_t i = 0; i < members.size(); ++i) all.insert(i);
    ASSERT_TRUE(run_views(all, [&](std::size_t) { return whole(); }, [&] { return members[0].threshold->key().has_value(); }));
  }
  // Whether member b's held register, read on b's own node, still keeps the share before.
  bool has_previous(const std::string& node) {
    const auto h = held(1, node);
    return h && h->find("previous") != std::string::npos;
  }
  // a and b make the key; it is re-shared to every member, b stepping only
  // until it holds its new share beside the one before; the re-share closes
  // and b sees the new key. The roster has `agreed_members`, every member when 0.
  void reshare_leaving_previous(std::size_t agreed_members = 0) {
    if (agreed_members == 0) agreed_members = members.size();
    Threshold::Wanted two;
    two.holders = {members[0].node, members[1].node};
    two.majority = true;
    two.agreed_members = agreed_members;
    ASSERT_TRUE(run_views({0, 1}, [&](std::size_t) { return two; }, [&] { return members[0].threshold->key().has_value(); }));
    const auto first = members[0].threshold->key()->generation;
    Threshold::Wanted all = whole();
    all.agreed_members = agreed_members;
    bool took = false;
    for (int round = 0; round < 20 && !(took && members[0].threshold->key()->generation > first); ++round) {
      for (std::size_t i = 0; i < members.size(); ++i) {
        if (i == 1 && took) continue;
        Threshold::Wanted mine = all;
        if (i == 0) {
          mine.coordinator_epoch = lease.epoch;
          mine.majority = true;
          mine.lease = lease;
        }
        members[i].threshold->step(mine);
        if (i == 1) took = has_previous(members[1].node);
      }
    }
    ASSERT_TRUE(took) << "b never took its new share beside the one before";
    const auto second = members[0].threshold->key()->generation;
    ASSERT_GT(second, first) << "the re-share never closed";
    bool seen = false;
    for (int wait = 0; wait < 100 && !seen; ++wait) {
      const auto k = members[1].threshold->key();
      seen = k && k->generation == second;
      if (!seen) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ASSERT_TRUE(seen) << "b never saw the new key";
  }
  // Steps member `i` with `wanted`, as the coordinator under the lease when `coordinating`.
  std::vector<std::string> step_as(std::size_t i, Threshold::Wanted wanted, bool coordinating) {
    if (coordinating) {
      wanted.coordinator_epoch = lease.epoch;
      wanted.majority = true;
      wanted.lease = lease;
    }
    return members[i].threshold->step(wanted);
  }
  // A member ends before its node stops, as a daemon's would.
  void stop_member(std::size_t i) {
    members[i].threshold.reset();
    members[i].store.reset();
    nodes[i]->stop();
  }
  // Its node starts again, and the member opens the keys space, as a daemon does at start.
  void start_member(std::size_t i) {
    nodes[i]->start();
    members[i] = member(adapters, *nodes[i], members[i].node, static_cast<std::uint8_t>(40 + i), frost, entropy, &agreed);
  }
  std::optional<std::string> held(std::size_t on, const std::string& node) { return reg(on, "held/" + node); }
  std::optional<std::string> reg(std::size_t on, const std::string& name) {
    const auto got = nodes[on]->api().registers().get(nodes[on]->api().heads().id_of(Threshold::space), name, std::chrono::seconds(10));
    EXPECT_TRUE(got.finished) << got.why;
    if (!got.value) return std::nullopt;
    return std::string(got.value->value.begin(), got.value->value.end());
  }

  dagda::test::Cluster cluster;
  manannan::test::CountingEntropy entropy;
  const manannan::frost::FrostEd25519 frost{entropy};
  const manannan::test::SealingAdapters adapters;
  // The scheme member `other_at` runs on, when not FROST as given: set before start.
  std::unique_ptr<manannan::daemon::ThresholdScheme> other;
  std::size_t other_at = 0;
  std::vector<dagda::test::ClusterNode*> nodes;
  // Puts `value` where the retirements are agreed on, as another coordinator would.
  void agree(const std::string& value) {
    agreed.change(Threshold::retired_name, [&](const std::optional<std::string>&) { return std::optional(value); }, std::chrono::seconds(1));
  }
  manannan::test::FakeAgreedRegisters agreed;  // outlives the members
  std::vector<Member> members;
  dagda::lease::Lease lease;
};

// A holder that joins the roster but is not here: no ceremony opens until it is.
TEST_F(Laws, ACeremonyWaitsForAnAbsentMember) {
  start(3);
  std::vector<Member> first;
  // a and b make the key; c is on the roster, sealing key published, but silent.
  ASSERT_TRUE(run_views(
      {0, 1},
      [&](std::size_t) {
        Threshold::Wanted w;
        w.holders = {members[0].node, members[1].node};
        w.majority = true;
        return w;
      },
      [&] { return members[0].threshold->key().has_value(); }));
  const auto key = *members[0].threshold->key();
  Threshold::Wanted wanted = whole();
  wanted.absent = {members[2].node};
  wanted.coordinator_epoch = lease.epoch;
  wanted.majority = true;
  const auto lines = members[0].threshold->step(wanted);
  EXPECT_TRUE(says(lines, "waits for " + members[2].node + " to be here")) << (lines.empty() ? "no lines" : lines.front());
  EXPECT_FALSE(nodes[0]->api().registers().get(nodes[0]->api().heads().id_of(Threshold::space), "ceremony", std::chrono::seconds(10)).value);
  // It comes: the key is re-shared to all three, 2 of 3, its group key kept.
  ASSERT_TRUE(run_views({0, 1, 2}, [&](std::size_t) { return whole(); }, [&] { return members[0].threshold->key()->holders.size() == 3; }));
  EXPECT_EQ(members[0].threshold->key()->t, 2u);
  EXPECT_EQ(members[0].threshold->key()->group_key, key.group_key);
}

// c is gone for good: the operator asks, a and b, more than half of the
// holders, both answer yes; it is retired, the key re-shared to them without
// it, and it still signs.
TEST_F(Laws, AGoneHolderIsRetiredAndTheKeyStillSigns) {
  start(3);
  make_key();
  const auto key = *members[0].threshold->key();
  ASSERT_EQ(key.t, 2u);
  ask(1, 2);
  const auto gone_c = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = w.gone = {members[2].node};
    return w;
  };
  ASSERT_TRUE(run_views({0, 1}, gone_c, [&] { return members[0].threshold->key()->holders.size() == 2; })) << "c was never retired";
  EXPECT_EQ(members[0].threshold->retired(), (std::set<std::string>{members[2].node}));
  const auto now = *members[0].threshold->key();
  EXPECT_EQ(now.group_key, key.group_key);
  EXPECT_EQ(now.t, 1u);
  // a alone signs.
  const std::string zone = "example.net.";
  const manannan::test::DnssecAdapters dnssec;
  auto signing = gone_c(0);
  signing.key_sets[zone] = {manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer).public_key())};
  signing.window = {1000, 0x7fffffff};
  ASSERT_TRUE(run_views({0}, [&](std::size_t) { return signing; }, [&] { return members[0].threshold->signed_set(zone).has_value(); }));
  EXPECT_TRUE(verifies(*members[0].threshold->signed_set(zone), zone, key.dnskey(), dnssec.ed25519));
}

// After the re-sharing that retired c, no holder keeps the past generation's
// share beside its new one; c's own stays while c is away (Decision 133),
// and once c is heard, a holder no more, it removes it: no register holds a
// past generation's share.
TEST_F(Laws, NoNodeHoldsAPastGenerationsShare) {
  start(3);
  make_key();
  ask(0, 2);
  const auto gone_c = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = w.gone = {members[2].node};
    return w;
  };
  ASSERT_TRUE(run_views({0, 1}, gone_c, [&] {
    const auto k = members[0].threshold->key();
    return k->holders.size() == 2 && held(0, members[0].node)->find("previous") == std::string::npos &&
           held(0, members[1].node)->find("previous") == std::string::npos;
  })) << "a past generation's share was left";
  EXPECT_TRUE(held(0, members[2].node)) << "c's share was erased while it was away";
  Threshold::Wanted outside;
  outside.holders = {members[0].node, members[1].node};
  members[2].threshold->step(outside);
  EXPECT_FALSE(held(2, members[2].node));
  const auto generation = members[0].threshold->key()->generation;
  for (std::size_t i = 0; i < 2; ++i) EXPECT_NE(held(0, members[i].node)->find("generation: " + std::to_string(generation)), std::string::npos);
}

// A share brought back late is kept only while it is a holder's, of the key in use: enough old ones rebuild it.
TEST_F(Laws, ALateShareIsKeptOnlyOfTheKeyInUse) {
  using manannan::daemon::LateVerdict;
  start(3);
  make_key();
  const std::string a = "held/" + members[0].node;
  const std::string c = "held/" + members[2].node;
  const auto old_a = *held(0, members[0].node);
  const auto old_c = *held(0, members[2].node);
  EXPECT_EQ(members[0].threshold->late_share(a, old_a), LateVerdict::keep);
  EXPECT_EQ(members[0].threshold->late_share("held/nobody", old_a), LateVerdict::drop);
  EXPECT_EQ(members[0].threshold->late_share(a, "{generation: 1000}"), LateVerdict::ask);
  EXPECT_EQ(members[0].threshold->late_share(a, "unreadable"), LateVerdict::ask);
  ask(0, 2);
  const auto gone_c = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = w.gone = {members[2].node};
    return w;
  };
  ASSERT_TRUE(run_views({0, 1}, gone_c, [&] { return members[0].threshold->key()->holders.size() == 2; }));
  EXPECT_EQ(members[0].threshold->late_share(a, old_a), LateVerdict::drop);
  EXPECT_EQ(members[0].threshold->late_share(c, old_c), LateVerdict::drop);
}

// c comes back after its retirement: its old share is gone, and it is a holder
// again by a re-sharing, as a new one.
TEST_F(Laws, ARetiredNodeRejoinsAsNewHoldingNoOldShare) {
  start(3);
  make_key();
  const auto key = *members[0].threshold->key();
  ask(0, 2);
  const auto gone_c = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = w.gone = {members[2].node};
    return w;
  };
  ASSERT_TRUE(run_views({0, 1}, gone_c, [&] { return members[0].threshold->key()->holders.size() == 2; }));
  const auto retired_at = members[0].threshold->key()->generation;
  // c steps again before the roster has it back: it holds nothing.
  Threshold::Wanted outside;
  outside.holders = {members[0].node, members[1].node};
  members[2].threshold->step(outside);
  EXPECT_FALSE(members[2].threshold->holds_share());
  EXPECT_FALSE(held(2, members[2].node));
  // The roster has it again: no longer retired, and re-shared to it.
  ASSERT_TRUE(run_views(
      {0, 1, 2}, [&](std::size_t) { return whole(); },
      [&] {
        const auto k = members[0].threshold->key();
        return k->holders.size() == 3 && k->generation > retired_at;
      }))
      << "c never came back";
  EXPECT_TRUE(members[0].threshold->retired().empty());
  EXPECT_EQ(members[0].threshold->key()->group_key, key.group_key);
  EXPECT_TRUE(members[2].threshold->holds_share());
}

// c, cut off, wrote its old share again and the write merged after the
// re-sharing that retired it: c itself removes it when it steps, a holder no more.
TEST_F(Laws, ARetiredNodeRemovesItsOwnOldShare) {
  start(3);
  make_key();
  const auto old_share = held(2, members[2].node);
  ASSERT_TRUE(old_share);
  ask(0, 2);
  const auto gone_c = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = w.gone = {members[2].node};
    return w;
  };
  ASSERT_TRUE(run_views({0, 1}, gone_c, [&] { return members[0].threshold->key()->holders.size() == 2; }));
  put_raw(*nodes[2], {{"held/" + members[2].node, *old_share}});
  ASSERT_TRUE(held(2, members[2].node));
  Threshold::Wanted outside;
  outside.holders = {members[0].node, members[1].node};
  const auto lines = members[2].threshold->step(outside);
  EXPECT_TRUE(says(lines, "its past share is removed")) << (lines.empty() ? "no lines" : lines.front());
  EXPECT_FALSE(held(2, members[2].node));
  EXPECT_FALSE(members[2].threshold->holds_share());
}

// a, the coordinator, is cut off but keeps its lease (holding needs nobody),
// and Dannan's gossip still lists b active: a reads itself on the majority's
// side with b present and c gone, and b's report naming c, written before
// the cut, is still in a's replica. No node retires a holder by itself
// (Decision 132): c is not retired, and the key is not re-shared.
TEST_F(Laws, ACutOffNodeNeverRetires) {
  start(3);
  make_key();
  const auto key = *members[0].threshold->key();
  put_raw(*nodes[0], {{"gone/" + members[1].node, "{gone: [" + members[2].node + "]}"}});
  const auto cut_off = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = w.gone = {members[2].node};
    return w;
  };
  run_views({0}, cut_off, [] { return false; }, 6);
  EXPECT_TRUE(members[0].threshold->retired().empty());
  EXPECT_EQ(members[0].threshold->key()->generation, key.generation);
  EXPECT_EQ(members[0].threshold->key()->holders.size(), 3u);
}

// A split of four, two and two: the side that asks for the other two to be
// retired answers yes to both, two answers of the three each needs, so
// nobody is retired, whatever the views say of the majority.
TEST_F(Laws, EvenSplitRetiresNobody) {
  start(4);
  make_key();
  const auto key = *members[0].threshold->key();
  ask(0, 2);
  ask(0, 3);
  const auto side = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = w.gone = {members[2].node, members[3].node};
    return w;
  };
  run_views({0, 1}, side, [] { return false; }, 6);
  EXPECT_TRUE(members[0].threshold->retired().empty());
  EXPECT_EQ(members[0].threshold->key()->generation, key.generation);
  for (const auto& standing : members[0].threshold->retire_asks()) {
    EXPECT_EQ(standing.answered.size(), 2u) << standing.node;
    EXPECT_EQ(standing.needed, 3u) << standing.node;
  }
}

// Answers to an earlier ask count for nothing: a and b said yes to an ask
// for c that is gone, and a new ask for c, which nobody has answered, does
// not retire it; the old answers are cleared.
TEST_F(Laws, AnEarlierAsksAnswersDoNotCount) {
  start(3);
  make_key();
  for (std::size_t i = 0; i < 2; ++i) put_raw(*nodes[i], {{"retire-answer/0123456789abcdef/" + members[i].node, "yes"}});
  ask(0, 2);
  // a no longer counts c gone (heard within the window), so it answers nothing new.
  const auto view = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = {members[2].node};
    return w;
  };
  run_views({0}, view, [] { return false; }, 4);
  EXPECT_TRUE(members[0].threshold->retired().empty());
  const auto asks = members[0].threshold->retire_asks();
  ASSERT_EQ(asks.size(), 1u);
  EXPECT_TRUE(asks.front().answered.empty());
  for (std::size_t i = 0; i < 2; ++i)
    EXPECT_FALSE(nodes[0]
                     ->api()
                     .registers()
                     .get(nodes[0]->api().heads().id_of(Threshold::space), "retire-answer/0123456789abcdef/" + members[i].node, std::chrono::seconds(10))
                     .value);
}

// An ask is never left standing silently: lifted once its holder is heard,
// and past its time.
TEST_F(Laws, AnAskIsLiftedWhenHeardOrPastItsTime) {
  start(3);
  make_key();
  ask(0, 2);
  run_views({0}, [&](std::size_t) { return whole(); }, [] { return false; }, 1);
  EXPECT_TRUE(members[0].threshold->retire_asks().empty());
  members[0].threshold->ask_retire(members[2].node, 1000);
  const auto late = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = {members[2].node};
    w.now = 1001;
    return w;
  };
  const auto lines = members[0].threshold->step([&] {
    auto w = late(0);
    w.coordinator_epoch = lease.epoch;
    w.majority = true;
    w.lease = lease;
    return w;
  }());
  EXPECT_TRUE(says(lines, "is lifted: it expired")) << (lines.empty() ? "no lines" : lines.front());
  EXPECT_TRUE(members[0].threshold->retire_asks().empty());
  EXPECT_TRUE(members[0].threshold->retired().empty());
}

// An ask counts against the holders and generation it recorded: b answers
// yes for c against {a, b, c}; the key then moves to {a, b, d} without c,
// and a's later yes never joins b's in a count. The ask lapses and nobody is
// retired.
TEST_F(Laws, AnAskLapsesWhenTheKeyMoves) {
  start(4);
  const auto of = [&](std::initializer_list<std::size_t> which) {
    std::vector<std::string> out;
    for (const auto i : which) out.push_back(members[i].node);
    return out;
  };
  const auto first = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.holders = of({0, 1, 2});
    return w;
  };
  ASSERT_TRUE(run_views({0, 1, 2}, first, [&] { return members[0].threshold->key().has_value(); }));
  const auto key = *members[0].threshold->key();
  ask(0, 2);
  // b alone counts c gone, and answers.
  run_views(
      {1},
      [&](std::size_t) {
        Threshold::Wanted w = first(1);
        w.absent = w.gone = {members[2].node};
        return w;
      },
      [] { return false; }, 1);
  ASSERT_EQ(members[0].threshold->retire_asks().front().answered.size(), 1u);
  // The roster moves to {a, b, d}; c is away, not yet gone for a.
  const auto moved = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.holders = of({0, 1, 3});
    w.absent = {members[2].node};
    return w;
  };
  ASSERT_TRUE(run_views({0, 1, 3}, moved, [&] { return members[0].threshold->key()->generation != key.generation; }));
  // Now every one of them counts c gone.
  run_views(
      {0, 1, 3},
      [&](std::size_t i) {
        Threshold::Wanted w = moved(i);
        w.gone = {members[2].node};
        return w;
      },
      [] { return false; }, 4);
  EXPECT_TRUE(members[0].threshold->retired().empty());
  EXPECT_TRUE(members[0].threshold->retire_asks().empty());
}

// c is away when the key moves to {a, b, d} (the serving order put d in its
// place): the close keeps c's share (Decision 133). Heard again, no holder,
// c removes it itself; it rejoins by a re-sharing to all four as a new
// holder, and the key still signs.
TEST_F(Laws, AnAbsentNodesShareIsKeptAtClose) {
  start(4);
  const auto of = [&](std::initializer_list<std::size_t> which) {
    std::vector<std::string> out;
    for (const auto i : which) out.push_back(members[i].node);
    return out;
  };
  ASSERT_TRUE(run_views(
      {0, 1, 2},
      [&](std::size_t) {
        Threshold::Wanted w = whole();
        w.holders = of({0, 1, 2});
        return w;
      },
      [&] { return members[0].threshold->key().has_value(); }));
  const auto key = *members[0].threshold->key();
  const auto old_share = held(0, members[2].node);
  ASSERT_TRUE(old_share);
  const auto moved = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.holders = of({0, 1, 3});
    w.absent = {members[2].node};
    return w;
  };
  ASSERT_TRUE(run_views({0, 1, 3}, moved, [&] { return members[0].threshold->key()->generation != key.generation; }));
  EXPECT_EQ(held(0, members[2].node), old_share);
  // Heard, and no holder: c removes its own.
  const auto lines = members[2].threshold->step([&] {
    Threshold::Wanted w = whole();
    w.holders = of({0, 1, 3});
    return w;
  }());
  EXPECT_TRUE(says(lines, "its past share is removed")) << (lines.empty() ? "no lines" : lines.front());
  EXPECT_FALSE(held(2, members[2].node));
  const auto moved_key = *members[0].threshold->key();
  ASSERT_TRUE(run_views({0, 1, 2, 3}, [&](std::size_t) { return whole(); }, [&] { return members[0].threshold->key()->holders.size() == 4; }));
  EXPECT_EQ(members[0].threshold->key()->group_key, key.group_key);
  EXPECT_NE(held(0, members[2].node), old_share);
  EXPECT_GT(members[0].threshold->key()->generation, moved_key.generation);
  // d away: a, b and c are the three that sign, c with its new share.
  const std::string zone = "example.net.";
  const manannan::test::DnssecAdapters dnssec;
  Threshold::Wanted signing = whole();
  signing.absent = {members[3].node};
  signing.key_sets[zone] = {manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer).public_key())};
  signing.window = {1000, 0x7fffffff};
  ASSERT_TRUE(run_views({0, 1, 2}, [&](std::size_t) { return signing; }, [&] { return members[0].threshold->signed_set(zone).has_value(); }));
  EXPECT_TRUE(verifies(*members[0].threshold->signed_set(zone), zone, key.dnskey(), dnssec.ed25519));
}

// A split: each side's coordinator opened ceremony 1, and once joined each
// register holds one side's version: a's dealing from one side, the other
// dealings and every share from the other. The close is refused and writes
// no key; the next ceremony, a new id, makes it (Decision 133).
TEST_F(Laws, TwoSidesCeremoniesOfOneIdMakeNoKey) {
  start(3);
  const auto space = nodes[0]->api().heads().id_of(Threshold::space);
  const auto read = [&](const std::string& name) -> std::optional<std::string> {
    const auto got = nodes[0]->api().registers().get(space, name, std::chrono::seconds(10));
    if (!got.value) return std::nullopt;
    return std::string(got.value->value.begin(), got.value->value.end());
  };
  const std::string all = members[0].node + ", " + members[1].node + ", " + members[2].node;
  // One side: every member deals and takes its share, and no coordinator closes.
  const auto side = [&] {
    put_raw(*nodes[0], {{"ceremony", "{id: 1, epoch: " + std::to_string(lease.epoch) + ", t: 2, members: [" + all + "], dealers: [" + all + "], from: 0}"}});
    for (int round = 0; round < 6; ++round)
      for (auto& m : members) m.threshold->step(whole());
    for (const auto& m : members) ASSERT_TRUE(held(0, m.node)) << m.node << " took no share";
  };
  side();
  const auto first_a = read("deal/1/" + members[0].node);
  ASSERT_TRUE(first_a);
  std::vector<dagda::heads::RegisterOp> other_side;
  for (const auto& m : members) {
    other_side.push_back(dagda::heads::RegisterOp::remove("deal/1/" + m.node));
    other_side.push_back(dagda::heads::RegisterOp::remove("held/" + m.node));
  }
  ASSERT_TRUE(nodes[0]->api().registers().commit(space, std::move(other_side), std::chrono::seconds(10)).mutation.finished);
  side();
  put_raw(*nodes[0], {{"deal/1/" + members[0].node, *first_a}});
  Threshold::Wanted coordinating = whole();
  coordinating.coordinator_epoch = lease.epoch;
  coordinating.majority = true;
  coordinating.lease = lease;
  const auto lines = members[0].threshold->step(coordinating);
  EXPECT_TRUE(says(lines, "ceremony 1 refused: its shares do not make one key")) << (lines.empty() ? "no lines" : lines.front());
  EXPECT_FALSE(read("ksk"));
  EXPECT_FALSE(members[0].threshold->key());
  ASSERT_TRUE(run_views({0, 1, 2}, [&](std::size_t) { return whole(); }, [&] { return members[0].threshold->key().has_value(); }));
  const auto key = *members[0].threshold->key();
  EXPECT_EQ(key.generation, 2u);
  const std::string zone = "example.net.";
  const manannan::test::DnssecAdapters dnssec;
  Threshold::Wanted signing = whole();
  signing.key_sets[zone] = {manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer).public_key())};
  signing.window = {1000, 0x7fffffff};
  ASSERT_TRUE(run_views({0, 1, 2}, [&](std::size_t) { return signing; }, [&] { return members[0].threshold->signed_set(zone).has_value(); }));
  EXPECT_TRUE(verifies(*members[0].threshold->signed_set(zone), zone, key.dnskey(), dnssec.ed25519));
}

// Decision 139: a member drops the share before a re-share only once a read a
// majority of the agreed members answered shows the new key naming it. Cut
// off from the majority it keeps both; after the heal, and that read, it drops.
TEST_F(Laws, AMemberCutOffFromTheMajorityKeepsItsPreviousShareUntilAMajorityRead) {
  start(4);
  ASSERT_NO_FATAL_FAILURE(reshare_leaving_previous());
  const auto b = members[1].node;
  const auto all = whole();

  // c and d gone: a and b are half the agreed members, not more.
  stop_member(2);
  stop_member(3);
  EXPECT_TRUE(says(members[1].threshold->step(all), "this node keeps its share of the generation before"));
  EXPECT_TRUE(has_previous(b)) << "a member cut off from the majority dropped the share before";

  // Healed: c and d start again and open the keys space, the read is a
  // majority's, and the share before goes.
  start_member(2);
  start_member(3);
  ASSERT_TRUE(cluster.converged());
  for (int round = 0; round < 20 && has_previous(b); ++round) {
    members[1].threshold->step(all);
    if (has_previous(b)) std::this_thread::sleep_for(std::chrono::milliseconds(200));
  }
  EXPECT_FALSE(has_previous(b)) << "the share before was kept after a majority read";
  EXPECT_TRUE(members[1].threshold->holds_share());
}

// Every majority is of the agreed members. Dagda counts only the members where
// the keys space is open: three of six here, so its read is caught up, but it
// is no majority of the roster, and the share before is kept.
TEST_F(Laws, AReadCaughtUpAmongTheOpenMembersAloneKeepsThePreviousShare) {
  start(3, 3);
  ASSERT_NO_FATAL_FAILURE(reshare_leaving_previous(6));
  const auto b = members[1].node;
  Threshold::Wanted all = whole();
  all.agreed_members = 6;
  const auto up = members[1].store->caught_up(nodes[1]->api().heads().id_of(Threshold::space), std::chrono::seconds(10));
  ASSERT_TRUE(up.finished && up.caught_up) << "Dagda's read must be caught up for this to test the roster's count: " << up.why;
  for (int round = 0; round < 3; ++round) EXPECT_TRUE(says(members[1].threshold->step(all), "this node keeps its share of the generation before")) << round;
  EXPECT_TRUE(has_previous(b)) << "a read three of six members answered dropped the share before";
}

// A guard on the four rules that keep a re-share from stranding the key: a
// ceremony opens only with every holder here, t old holders deal, it closes
// only with every member's share, and a member no longer a holder abandons
// it. Stranding cannot be built while they hold, so this is no stranding red:
// it splits a re-share at every point (0 before it opens, 1 opened with no
// share taken, k + 1 after k of the four shares) and checks each rule holds
// on the side left, and that after the heal the key is whole and signs.
class Splits : public Laws, public ::testing::WithParamInterface<int> {};

TEST_P(Splits, AReshareSplitAtAnyPointKeepsTheKey) {
  const int at = GetParam();
  start(4);
  Threshold::Wanted two;
  two.holders = {members[0].node, members[1].node};
  two.majority = true;
  two.agreed_members = 4;
  ASSERT_TRUE(run_views({0, 1}, [&](std::size_t) { return two; }, [&] { return members[0].threshold->key().has_value(); }));
  const auto first = *members[0].threshold->key();
  const auto all = whole();
  if (at >= 1) {
    // c, no old holder, opens it, and cannot deal.
    EXPECT_TRUE(says(step_as(2, all, true), "opened")) << "c did not open the ceremony";
    ASSERT_TRUE(reg(2, "ceremony"));
  }
  // The shares are taken one by one, the dealer first: the first of the key's holders, in its own order.
  const std::size_t dealer = first.holders.front() == members[0].node ? 0 : 1;
  const std::array<std::size_t, 4> order{dealer, 1 - dealer, 2, 3};
  for (int k = 0; k + 1 < at; ++k) {
    const auto i = order[static_cast<std::size_t>(k)];
    bool took = false;
    for (int round = 0; round < 40 && !took; ++round) {
      took = says(step_as(i, all, false), "this node holds its share");
      if (!took) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    ASSERT_TRUE(took) << members[i].node << " never took its share";
  }

  // Split: c and d away; a coordinates the side left.
  stop_member(2);
  stop_member(3);
  Threshold::Wanted cut = all;
  cut.absent = {members[2].node, members[3].node};
  for (int round = 0; round < 6; ++round) {
    step_as(0, cut, true);
    step_as(1, cut, false);
    EXPECT_TRUE(members[0].threshold->holds_share()) << "a lost its share in round " << round;
    EXPECT_TRUE(members[1].threshold->holds_share()) << "b lost its share in round " << round;
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  if (at == 0) {
    EXPECT_FALSE(reg(0, "ceremony")) << "a ceremony opened with holders away";
  }
  if (members[0].threshold->key()->generation > first.generation) {
    EXPECT_EQ(at, 5) << "the ceremony closed without every member's share";
  }

  // Healed: the re-share completes, the group key kept, and the key signs.
  start_member(2);
  start_member(3);
  ASSERT_TRUE(cluster.converged());
  ASSERT_TRUE(run_views(
      {0, 1, 2, 3}, [&](std::size_t) { return all; },
      [&] {
        const auto k = members[0].threshold->key();
        return k && k->holders.size() == 4;
      },
      40))
      << "the re-share never completed after the heal";
  EXPECT_EQ(members[0].threshold->key()->group_key, first.group_key);
  for (const auto& m : members) EXPECT_TRUE(m.threshold->holds_share()) << m.node;
  const std::string zone = "example.org.";
  const manannan::test::DnssecAdapters dnssec;
  auto signing = all;
  signing.key_sets[zone] = {manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer).public_key())};
  signing.window = {1000, 0x7fffffff};
  ASSERT_TRUE(run_views({0, 1, 2}, [&](std::size_t) { return signing; }, [&] { return members[0].threshold->signed_set(zone).has_value(); }));
  EXPECT_TRUE(verifies(*members[0].threshold->signed_set(zone), zone, first.dnskey(), dnssec.ed25519));
}

INSTANTIATE_TEST_SUITE_P(Laws, Splits, ::testing::Range(0, 6));

// Decision 138: a member is forgotten, unfenced, only when it has been unheard
// for longer than retire_after and no ask to retire it can pass; while more
// than half the holders besides it are heard, the fenced ask is the way.
TEST_F(Laws, AMemberIsForgottenOnlyWhenNoAskCanPassAndItIsLongUnheard) {
  start(3);
  make_key();
  const std::string a = members[0].node, b = members[1].node, c = members[2].node;
  manannan::daemon::RosterView view;
  view.members = {a, b, c};
  view.active = {a, b};
  view.retire_after = std::chrono::hours(1);
  const auto refusal = [&](const std::string& node) -> std::string {
    try {
      members[0].threshold->forgettable(node, view);
      return "";
    } catch (const Threshold::RetireRefused& refused) {
      return refused.code;
    }
  };
  EXPECT_EQ(refusal(a), "this_node");
  EXPECT_EQ(refusal("not-a-member"), "not_a_member");
  EXPECT_EQ(refusal(c), "heard");
  view.absent_for[c] = std::chrono::minutes(60);
  EXPECT_EQ(refusal(c), "heard");
  view.absent_for[c] = std::chrono::minutes(61);
  // a and b can answer an ask: two of three holders is more than half.
  EXPECT_EQ(refusal(c), "can_pass");
  // With b gone too, a alone cannot pass one.
  view.active = {a};
  view.absent_for[b] = std::chrono::minutes(61);
  EXPECT_EQ(refusal(c), "");
}

// c's register holds its share of a past generation, kept while it was away
// (Decision 133), though c is a holder of the key now: that share neither
// commits in a signing round nor deals in a re-sharing.
TEST_F(Laws, AKeptPastShareNeitherSignsNorDeals) {
  start(3);
  make_key();
  const auto first = *members[0].threshold->key();
  const auto past = held(2, members[2].node);
  ASSERT_TRUE(past);
  const std::string all = members[0].node + ", " + members[1].node + ", " + members[2].node;
  const auto reshare = [&](std::uint64_t from, const std::string& dealers) {
    put_raw(*nodes[0], {{"ceremony", "{id: " + std::to_string(from + 1) + ", epoch: " + std::to_string(lease.epoch) + ", t: 2, members: [" + all +
                                         "], dealers: [" + dealers + "], from: " + std::to_string(from) + "}"}});
  };
  reshare(first.generation, members[0].node + ", " + members[1].node);
  ASSERT_TRUE(run_views({0, 1, 2}, [&](std::size_t) { return whole(); }, [&] { return members[0].threshold->key()->generation == first.generation + 1; }));
  const auto now = *members[0].threshold->key();
  put_raw(*nodes[2], {{"held/" + members[2].node, *past}});
  const auto space = nodes[2]->api().heads().id_of(Threshold::space);
  const std::string zone = "example.net.";
  const manannan::test::DnssecAdapters dnssec;
  Threshold::Wanted signing = whole();
  signing.key_sets[zone] = {manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer).public_key())};
  signing.window = {1000, 0x7fffffff};
  // The coordinator asks for a signature; c, stepped alone, commits nothing.
  Threshold::Wanted coordinating = signing;
  coordinating.coordinator_epoch = lease.epoch;
  coordinating.majority = true;
  coordinating.lease = lease;
  const auto asked = members[0].threshold->step(coordinating);
  std::string said;
  for (const auto& l : asked) said += l + "; ";
  ASSERT_TRUE(says(asked, "asked the key's holders to sign the DNSKEY set of " + zone)) << said;
  // Asked through a: c is stepped only once its node holds the request, so
  // committing nothing is c's choice, not the request still on its way.
  // A register is read as Threshold reads it, after the head is read converged.
  ASSERT_TRUE(dagda::test::wait_until([&] {
    (void)nodes[2]->api().heads().read(space, dagda::HeadRead::converged, std::chrono::seconds(1));
    return nodes[2]->api().registers().get(space, "sign/" + zone, std::chrono::seconds(10)).value.has_value();
  }));
  for (int round = 0; round < 3; ++round) members[2].threshold->step(signing);
  EXPECT_FALSE(nodes[2]->api().registers().get(space, "round1/" + zone + "/" + members[2].node, std::chrono::seconds(10)).value);
  reshare(now.generation, members[2].node + ", " + members[0].node);
  // Written through a, the ceremony reaches c's node in its own time: c is
  // stepped until it reads it.
  std::vector<std::string> lines;
  EXPECT_TRUE(dagda::test::wait_until([&] {
    lines = members[2].threshold->step(whole());
    return says(lines, "this node cannot deal, holding no share of generation " + std::to_string(now.generation));
  })) << (lines.empty() ? "no lines" : lines.front());
  EXPECT_FALSE(nodes[2]->api().registers().get(space, "deal/" + std::to_string(now.generation + 1) + "/" + members[2].node, std::chrono::seconds(10)).value);
}

// The operator's ask is refused with its reason: for this node, for a node
// that holds no share, and while one for the holder stands.
TEST_F(Laws, AnAskIsRefusedWithItsReason) {
  start(3);
  const auto refused = [&](const std::string& node) -> std::string {
    try {
      members[0].threshold->ask_retire(node, 0xffffffffu);
    } catch (const Threshold::RetireRefused& e) {
      return e.code;
    }
    return "asked";
  };
  EXPECT_EQ(refused(members[2].node), "no_key");
  make_key();
  EXPECT_EQ(refused(members[0].node), "this_node");
  EXPECT_EQ(refused(std::string(32, 'z')), "not_a_holder");
  ask(0, 2);
  EXPECT_EQ(refused(members[2].node), "asked");
}

// A split of three, two and one, an ask on each side: the two answer yes
// for the one and retire it; the one's yes for a counts one of the two it
// needs, and the ask for a is lifted, a being heard.
TEST_F(Laws, MajoritySideRetiresOnlyTheOther) {
  start(3);
  make_key();
  ask(0, 2);
  ask(2, 0);
  const auto view = [&](std::size_t i) {
    Threshold::Wanted w = whole();
    if (i == 2) {
      w.absent = w.gone = {members[0].node, members[1].node};
      w.majority = false;
    } else {
      w.absent = w.gone = {members[2].node};
    }
    return w;
  };
  ASSERT_TRUE(run_views({0, 1, 2}, view, [&] { return members[0].threshold->key()->holders.size() == 2; }));
  EXPECT_EQ(members[0].threshold->retired(), (std::set<std::string>{members[2].node}));
  // In the dealt key's order, by node id: the ids are random.
  EXPECT_EQ(members[0].threshold->key()->holders,
            (std::vector<std::string>{std::min(members[0].node, members[1].node), std::max(members[0].node, members[1].node)}));
}

// Reports enough to retire c on the majority's side, but no ask: nobody is
// retired until the operator asks (Decision 132).
TEST_F(Laws, WithoutAnAskNobodyIsRetired) {
  start(3);
  make_key();
  const auto key = *members[0].threshold->key();
  const auto view = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = w.gone = {members[2].node};
    return w;
  };
  run_views({0, 1}, view, [] { return false; }, 6);
  EXPECT_TRUE(members[0].threshold->retired().empty());
  EXPECT_EQ(members[0].threshold->key()->generation, key.generation);
  ask(1, 2);
  ASSERT_TRUE(run_views({0, 1}, view, [&] { return members[0].threshold->key()->holders.size() == 2; }));
  EXPECT_EQ(members[0].threshold->retired(), (std::set<std::string>{members[2].node}));
}

// Only the coordinator cannot hear c; b and c hear each other. The
// coordinator sees c absent and gone, on the majority's side, but its one
// report of three holders (the roster's sealers) is not more than half: c is
// not retired. The views disagree, unlike an even split.
TEST_F(Laws, OneNodesViewRetiresNobody) {
  start(3);
  make_key();
  const auto key = *members[0].threshold->key();
  ask(0, 2);
  const auto view = [&](std::size_t i) {
    Threshold::Wanted w = whole();
    if (i == 0) w.absent = w.gone = {members[2].node};
    return w;
  };
  run_views({0, 1, 2}, view, [] { return false; }, 6);
  EXPECT_TRUE(members[0].threshold->retired().empty());
  EXPECT_EQ(members[0].threshold->key()->generation, key.generation);
}

// The coordinator loses its lease between deciding and writing: nothing is
// written. And a retirement written under an epoch the lease is past is not read.
TEST_F(Laws, ALostLeaseRetiresNobody) {
  start(2);
  // The second node takes over only once it holds the first's lease, so its claim is past it.
  ASSERT_TRUE(dagda::test::wait_until(
      [&] {
        const auto seen = nodes[1]->api().leases().read(Threshold::lease_scope, Threshold::lease_name);
        return seen.has_value() && seen->epoch == lease.epoch;
      },
      std::chrono::seconds(30)));
  const auto taken = nodes[1]->api().leases().take_over(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(5));
  ASSERT_TRUE(taken.lease) << taken.why;
  ASSERT_EQ(taken.outcome, dagda::lease::Acquisition::Outcome::taken) << taken.why;
  ASSERT_GT(taken.lease->epoch, lease.epoch) << taken.why;
  ASSERT_TRUE(dagda::test::wait_until(
      [&] {
        const auto seen = nodes[0]->api().leases().read(Threshold::lease_scope, Threshold::lease_name);
        return seen.has_value() && seen->epoch == taken.lease->epoch;
      },
      std::chrono::seconds(30)));
  EXPECT_FALSE(members[0].threshold->retire(lease, {members[1].node}));
  EXPECT_TRUE(members[0].threshold->retired().empty());
  // Under the new lease it is written, and read.
  EXPECT_TRUE(members[1].threshold->retire(*taken.lease, {members[0].node}));
  EXPECT_EQ(members[1].threshold->retired(), (std::set<std::string>{members[0].node}));
  // One that says an older epoch is not.
  const auto epoch = std::to_string(taken.lease->epoch), older = std::to_string(lease.epoch);
  agree("{epoch: " + epoch + ", nodes: {" + members[0].node + ": " + epoch + ", " + std::string(32, 'z') + ": " + older + "}}");
  EXPECT_EQ(members[1].threshold->retired(), (std::set<std::string>{members[0].node}));
}

// A holder is retired only where a majority agrees; a node that reaches none
// goes on with the retirements it last read, and nothing it does fails.
TEST_F(Laws, OnlyAMajorityRetiresAndACutOffNodeKeepsWhatItRead) {
  start(3);
  make_key();
  agreed.cut_off = true;
  EXPECT_FALSE(members[0].threshold->retire(lease, {members[2].node}));
  EXPECT_TRUE(members[0].threshold->retired().empty());
  agreed.cut_off = false;
  EXPECT_TRUE(members[0].threshold->retired().empty()) << "the refused retirement took effect";
  EXPECT_TRUE(members[0].threshold->retire(lease, {members[2].node}));
  EXPECT_EQ(members[1].threshold->retired(), std::set<std::string>{members[2].node});
  agreed.cut_off = true;
  EXPECT_EQ(members[1].threshold->retired(), std::set<std::string>{members[2].node});
}

// A coordinator whose lease still reads as standing here, when a later one has
// already changed the retirements, retires nobody.
TEST_F(Laws, ALaterCoordinatorsRetirementsAreNotWrittenOver) {
  start(3);
  make_key();
  const auto later = "{epoch: " + std::to_string(lease.epoch + 1) + ", nodes: {}}";
  agree(later);
  EXPECT_FALSE(members[0].threshold->retire(lease, {members[2].node}));
  EXPECT_EQ(agreed.value(Threshold::retired_name), later);
}

// The live key made before Decision 67, 2 of 2, is re-shared to 1 of 2, its
// group key kept: the upgrade step.
TEST_F(Laws, ATwoOfTwoKeyIsResharedToOneOfTwo) {
  start(2);
  put_raw(*nodes[0], {{"ceremony", "{id: 1, epoch: " + std::to_string(lease.epoch) + ", t: 2, members: [" + members[0].node + ", " + members[1].node +
                                       "], dealers: [" + members[0].node + ", " + members[1].node + "], from: 0}"}});
  ASSERT_TRUE(run_views({0, 1}, [&](std::size_t) { return whole(); }, [&] { return members[0].threshold->key().has_value(); }));
  const auto before = *members[0].threshold->key();
  ASSERT_EQ(before.t, 2u);
  ASSERT_TRUE(run_views({0, 1}, [&](std::size_t) { return whole(); }, [&] { return members[0].threshold->key()->t == 1; })) << "never re-shared";
  EXPECT_EQ(members[0].threshold->key()->group_key, before.group_key);
  EXPECT_EQ(members[0].threshold->key()->holders.size(), 2u);
}

// FROST as given, but each dealing is made at one above the threshold asked.
class RaisingScheme final : public manannan::daemon::ThresholdScheme {
 public:
  explicit RaisingScheme(const ThresholdScheme& real) : _real(real) {}
  std::uint8_t dnskey_algorithm() const override { return _real.dnskey_algorithm(); }
  Dealing deal(std::uint32_t dealer, std::uint32_t t, std::span<const std::uint32_t> recipients, std::string_view context) const override {
    return _real.deal(dealer, t + 1, recipients, context);
  }
  Dealing reshare(std::uint32_t dealer, std::span<const std::uint32_t> dealers, const Secret& share, std::uint32_t t, std::span<const std::uint32_t> recipients,
                  std::string_view context) const override {
    return _real.reshare(dealer, dealers, share, t + 1, recipients, context);
  }
  bool check_dealing(std::uint32_t recipient, const Secret& secret, std::span<const std::uint8_t> published, std::uint32_t t, std::uint32_t n,
                     std::string_view context) const override {
    return _real.check_dealing(recipient, secret, published, t, n, context);
  }
  std::optional<Secret> combine(std::span<const Secret> secrets) const override { return _real.combine(secrets); }
  std::optional<Octets> public_share(const Secret& share) const override { return _real.public_share(share); }
  std::optional<Closed> close(std::span<const Octets> published, std::uint32_t t, std::span<const std::uint32_t> members) const override {
    return _real.close(published, t, members);
  }
  RoundOne commit(std::uint32_t id, const Secret& share) const override { return _real.commit(id, share); }
  std::optional<Octets> sign(std::uint32_t id, const Secret& share, const Secret& nonces, std::span<const std::uint8_t> message,
                             const std::map<std::uint32_t, Octets>& commitments, std::span<const std::uint8_t> group_key) const override {
    return _real.sign(id, share, nonces, message, commitments, group_key);
  }
  bool check_part(std::uint32_t id, std::span<const std::uint8_t> public_share, std::span<const std::uint8_t> part, std::span<const std::uint8_t> message,
                  const std::map<std::uint32_t, Octets>& commitments, std::span<const std::uint8_t> group_key) const override {
    return _real.check_part(id, public_share, part, message, commitments, group_key);
  }
  std::optional<Octets> aggregate(std::span<const std::uint8_t> message, const std::map<std::uint32_t, Octets>& commitments,
                                  const std::map<std::uint32_t, Octets>& parts, std::span<const std::uint8_t> group_key) const override {
    return _real.aggregate(message, commitments, parts, group_key);
  }
  bool verify(std::span<const std::uint8_t> group_key, std::span<const std::uint8_t> message, std::span<const std::uint8_t> signature) const override {
    return _real.verify(group_key, message, signature);
  }

 private:
  const ThresholdScheme& _real;
};

// c deals at 3 where the ceremony asks 2 of 3: its dealing is refused, and no
// key is made that two holders could not sign with.
TEST_F(Laws, ADealerRaisingTheThresholdIsRefused) {
  other = std::make_unique<RaisingScheme>(frost);
  other_at = 2;
  start(3);
  std::vector<std::string> lines;
  for (int round = 0; round < 10; ++round)
    for (std::size_t i = 0; i < 3; ++i) {
      Threshold::Wanted w = whole();
      if (i == 0) {
        w.coordinator_epoch = lease.epoch;
        w.majority = true;
        w.lease = lease;
      }
      const auto said = members[i].threshold->step(w);
      if (i != 2) lines.insert(lines.end(), said.begin(), said.end());
    }
  EXPECT_FALSE(members[0].threshold->key()) << "a key was made from a raised dealing";
  EXPECT_TRUE(says(lines, "the dealing of " + members[2].node + " does not hold"));
}

// A signing request whose chosen set is smaller than the key's t: no holder signs its part.
TEST_F(Laws, FewerThanTPartsSignNothing) {
  start(3);
  make_key();
  const auto key = *members[0].threshold->key();
  ASSERT_EQ(key.t, 2u);
  const std::string zone = "example.com.";
  Threshold::Wanted wanted = whole();
  const manannan::test::DnssecAdapters dnssec;
  wanted.key_sets[zone] = {manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer).public_key())};
  wanted.window = {1000, 0x7fffffff};
  // The request is asked and every holder commits; nobody is chosen yet.
  Threshold::Wanted coordinating = wanted;
  coordinating.coordinator_epoch = lease.epoch;
  coordinating.majority = true;
  coordinating.lease = lease;
  members[0].threshold->step(coordinating);
  for (std::size_t i = 0; i < 3; ++i) members[i].threshold->step(wanted);
  const auto space = nodes[0]->api().heads().id_of(Threshold::space);
  const auto got = nodes[0]->api().registers().get(space, "sign/" + zone, std::chrono::seconds(10));
  ASSERT_TRUE(got.value);
  std::string request(got.value->value.begin(), got.value->value.end());
  const auto at = request.find("set: []");
  ASSERT_NE(at, std::string::npos) << request;
  request.replace(at, 7, "set: [" + members[1].node + "]");
  put_raw(*nodes[0], {{"sign/" + zone, request}});
  for (std::size_t i = 0; i < 3; ++i) EXPECT_FALSE(says(members[i].threshold->step(wanted), "signed its part")) << members[i].node;
  EXPECT_FALSE(nodes[1]->api().registers().get(space, "round2/" + zone + "/" + members[1].node, std::chrono::seconds(10)).value);
}

// An ask for d; e is absent, and a yes for e, written by a, counts for
// nothing: an answer counts only when written by the node it names. a and b
// answer; two of the three yes answers five holders need: d is not retired.
TEST_F(Laws, AnAnswerCountsOnlyFromItsOwnNode) {
  start(5);
  make_key();
  ask(0, 3);
  const auto id = members[0].threshold->retire_asks().front().id;
  put_raw(*nodes[0], {{"retire-answer/" + id + "/" + members[4].node, "yes"}});
  const auto view = [&](std::size_t i) {
    Threshold::Wanted w = whole();
    w.absent = {members[3].node, members[4].node};
    if (i < 2) w.gone = {members[3].node};
    return w;
  };
  run_views({0, 1, 2}, view, [] { return false; }, 6);
  EXPECT_TRUE(members[0].threshold->retired().empty());
  const auto asks = members[0].threshold->retire_asks();
  ASSERT_EQ(asks.size(), 1u);
  EXPECT_EQ(std::set<std::string>(asks.front().answered.begin(), asks.front().answered.end()), (std::set<std::string>{members[0].node, members[1].node}));
  EXPECT_EQ(asks.front().needed, 3u);
}

// A register any writer can put that does not decode ends no step: it is
// said, and the rest of the step goes on.
class Decode : public Laws {
 protected:
  // Steps every member `rounds` times, each with a key set for example.com and
  // example.net, the first coordinating; every line said, and whether any step threw.
  std::vector<std::string> steps(int rounds = 12) {
    std::vector<std::string> lines;
    for (int round = 0; round < rounds; ++round)
      for (std::size_t i = 0; i < members.size(); ++i) {
        Threshold::Wanted w = whole();
        for (const auto& zone : {std::string("example.com."), std::string("example.net.")}) w.key_sets[zone] = {zsk};
        w.window = {1000, 0x7fffffff};
        w.now = now;
        if (i == 0) {
          w.coordinator_epoch = lease.epoch;
          w.majority = true;
          w.lease = lease;
        }
        try {
          const auto said = members[i].threshold->step(w);
          lines.insert(lines.end(), said.begin(), said.end());
        } catch (const std::exception& error) {
          ADD_FAILURE() << members[i].node << "'s step threw: " << error.what();
          return lines;
        }
      }
    return lines;
  }
  bool signs(const std::string& zone) { return members[0].threshold->signed_set(zone).has_value(); }
  // A signing request for example.com's set as the coordinator wants it, chosen `set`, asked at `asked`.
  std::string request_of(const std::vector<std::string>& set, std::uint64_t asked) {
    const auto key = *members[0].threshold->key();
    std::set<std::string> dnskeys{hex_of(zsk), hex_of(key.dnskey())};
    std::string out = "{id: x, epoch: " + std::to_string(lease.epoch) + ", generation: " + std::to_string(key.generation) + ", dnskeys: [";
    for (const auto& k : dnskeys) out += k + ", ";
    out += "], inception: 1000, expiration: 2147483647, ttl: 3600, set: [";
    for (const auto& s : set) out += s + ", ";
    return out + "], asked: " + std::to_string(asked) + "}";
  }
  // A ceremony opened by the coordinator, nobody having dealt.
  void open_ceremony() {
    Threshold::Wanted w = whole();
    w.coordinator_epoch = lease.epoch;
    w.majority = true;
    w.lease = lease;
    ASSERT_TRUE(says(members[0].threshold->step(w), "ceremony 1 opened"));
  }

  const manannan::test::DnssecAdapters dnssec;
  const std::vector<std::uint8_t> zsk = manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer).public_key());
  std::uint32_t now = 0;
};

TEST_F(Decode, AnUnreadableKeyIsSaidOnceAPassAndNothingIsSigned) {
  start(3);
  make_key();
  put_raw(*nodes[0], {{"ksk", "["}});
  const auto lines = steps(2);
  EXPECT_TRUE(says(lines, "the key-signing key cannot be read"));
  EXPECT_FALSE(signs("example.com."));
}

// An ask that cannot be read is lifted, and a retirement that cannot be read
// retires nobody: neither ends the step or the reading of the retired.
TEST_F(Decode, AnUnreadableAskIsLiftedAndAnUnreadableRetirementRetiresNobody) {
  start(3);
  make_key();
  put_raw(*nodes[0], {{"retire-asked/" + members[2].node, "["}});
  agree("{epoch: 1, nodes: [" + members[1].node + "]}");
  EXPECT_TRUE(members[0].threshold->retired().empty());
  const auto lines = steps(1);
  EXPECT_TRUE(says(lines, "the ask to retire " + members[2].node + " is lifted: it cannot be read"));
  EXPECT_TRUE(members[0].threshold->retire_asks().empty());
}

// A node's own report of the holders gone that cannot be read is written again.
TEST_F(Decode, AnUnreadableReportOfTheGoneIsWrittenAgain) {
  start(3);
  make_key();
  put_raw(*nodes[0], {{"gone/" + members[0].node, "["}});
  Threshold::Wanted w = whole();
  w.gone = {members[2].node};
  members[0].threshold->step(w);
  const auto got = nodes[0]->api().registers().get(nodes[0]->api().heads().id_of(Threshold::space), "gone/" + members[0].node, std::chrono::seconds(10));
  ASSERT_TRUE(got.finished && got.value);
  const std::string report(got.value->value.begin(), got.value->value.end());
  EXPECT_NE(report.find(members[2].node), std::string::npos) << report;
}

// Retirements that cannot be read hold no epoch: one under the lease passes them.
TEST_F(Decode, UnreadableRetirementsHoldNoEpoch) {
  start(3);
  make_key();
  agree("[");
  EXPECT_TRUE(members[0].threshold->retire(lease, {members[2].node}));
  EXPECT_EQ(members[0].threshold->retired(), std::set<std::string>{members[2].node});
}

// The operator's ask for a holder already retired is lifted as retired, not left to wait.
TEST_F(Laws, AnAskForAHolderRetiredIsLiftedAsRetired) {
  start(3);
  make_key();
  ask(0, 2);
  const auto epoch = std::to_string(lease.epoch);
  agree("{epoch: " + epoch + ", nodes: {" + members[2].node + ": " + epoch + "}}");
  Threshold::Wanted w = whole();
  w.absent = {members[2].node};
  w.coordinator_epoch = lease.epoch;
  w.majority = true;
  w.lease = lease;
  EXPECT_TRUE(says(members[0].threshold->step(w), "the ask to retire " + members[2].node + " is lifted: it is retired"));
  EXPECT_TRUE(members[0].threshold->retire_asks().empty());
}

// An ask answered by enough holders is not retired, and stands, when the
// coordinator's lease no longer stands: the fenced write refuses it.
TEST_F(Laws, AnAskAnsweredUnderALeaseNoLongerStandingIsNotRetired) {
  start(3);
  make_key();
  ask(0, 2);
  auto stale = lease;
  ++stale.epoch;
  std::vector<std::string> lines;
  for (int round = 0; round < 3; ++round)
    for (std::size_t i = 0; i < 2; ++i) {
      Threshold::Wanted w = whole();
      w.absent = {members[2].node};
      w.gone = {members[2].node};
      if (i == 0) {
        w.coordinator_epoch = stale.epoch;
        w.majority = true;
        w.lease = stale;
      }
      const auto said = members[i].threshold->step(w);
      lines.insert(lines.end(), said.begin(), said.end());
    }
  EXPECT_TRUE(says(lines, "not retired, the lease no longer standing or no majority agreeing: " + members[2].node));
  EXPECT_TRUE(members[0].threshold->retired().empty());
  EXPECT_EQ(members[0].threshold->retire_asks().size(), 1u);
}

TEST_F(Decode, AnUnreadableCeremonyIsEnded) {
  start(3);
  put_raw(*nodes[0], {{"ceremony", "["}});
  steps();
  EXPECT_TRUE(members[0].threshold->key());
}

TEST_F(Decode, AnUnreadableDealingDoesNotHold) {
  start(3);
  open_ceremony();
  put_raw(*nodes[0], {{"deal/1/" + members[1].node, "["}});
  const auto lines = steps(1);
  EXPECT_TRUE(says(lines, "the dealing of " + members[1].node + " does not hold"));
}

TEST_F(Decode, AnotherNodesUnreadableShareIsWaitedFor) {
  start(3);
  open_ceremony();
  put_raw(*nodes[0], {{"held/" + members[2].node, "["}});
  steps(1);
  EXPECT_FALSE(members[0].threshold->key());
}

TEST_F(Decode, ItsOwnUnreadableShareIsTakenAgain) {
  start(3);
  make_key();
  put_raw(*nodes[0], {{"held/" + members[1].node, "["}});
  steps();
  EXPECT_TRUE(signs("example.com.") && signs("example.net."));
}

TEST_F(Decode, AnUnreadableSignatureIsSignedAgain) {
  start(3);
  make_key();
  put_raw(*nodes[0], {{"rrsig/example.com.", "["}});
  steps();
  EXPECT_TRUE(signs("example.com.") && signs("example.net."));
}

TEST_F(Decode, AnUnreadableRequestIsAskedAgain) {
  start(3);
  make_key();
  put_raw(*nodes[0], {{"sign/example.com.", "["}});
  steps();
  EXPECT_TRUE(signs("example.com.") && signs("example.net."));
}

TEST_F(Decode, AnUnreadableCommitmentIsLeftOut) {
  start(3);
  make_key();
  put_raw(*nodes[0], {{"round1/example.com./" + members[2].node, "["}});
  steps();
  EXPECT_TRUE(signs("example.com.") && signs("example.net."));
}

// Put while a request choosing b and c stands, so both the coordinator and c read it.
TEST_F(Decode, AnUnreadablePartIsLeftOut) {
  start(3);
  make_key();
  put_raw(*nodes[0], {{"sign/example.com.", request_of({members[1].node, members[2].node}, 0)}, {"round2/example.com./" + members[2].node, "["}});
  steps();
  EXPECT_TRUE(signs("example.com.") && signs("example.net."));
}

// C2: a request whose set names a node that holds no share.
TEST_F(Decode, ARequestNamingANonHolderIsAskedAgain) {
  start(3);
  make_key();
  put_raw(*nodes[0], {{"sign/example.com.", request_of({std::string(32, 'z'), members[1].node}, 0)}});
  steps();
  EXPECT_TRUE(signs("example.com.") && signs("example.net."));
}

// C3: a re-sharing ceremony whose dealers are not holders of the key.
TEST_F(Decode, ACeremonyWhoseDealersAreNotHoldersIsEnded) {
  start(3);
  make_key();
  const auto key = *members[0].threshold->key();
  const std::string all = members[0].node + ", " + members[1].node + ", " + members[2].node;
  put_raw(*nodes[0], {{"ceremony", "{id: " + std::to_string(key.generation + 1) + ", epoch: " + std::to_string(lease.epoch) + ", t: 2, members: [" + all +
                                       "], dealers: [" + std::string(32, 'z') + ", " + members[1].node + "], from: " + std::to_string(key.generation) + "}"}});
  steps();
  EXPECT_EQ(members[0].threshold->key()->group_key, key.group_key);
  EXPECT_TRUE(signs("example.com."));
}

// A request asked so late that asked + the answer window passes 2^32: a
// second later its signers still have their ten minutes, and it is not asked again.
TEST_F(Decode, ARequestAskedNearTheEndOfTimeIsNotAskedAgainEarly) {
  start(3);
  make_key();
  put_raw(*nodes[0], {{"sign/example.com.", request_of({members[1].node, members[2].node}, 4294967000u)}});
  now = 4294967001u;
  const auto lines = steps(1);
  EXPECT_FALSE(says(lines, "a chosen holder did not answer in time"));
}

TEST_F(Decode, ACeremonyOfTZeroOrAboveItsMembersIsEnded) {
  start(3);
  const std::string all = members[0].node + ", " + members[1].node + ", " + members[2].node;
  for (const char* t : {"0", "4"}) {
    put_raw(*nodes[0],
            {{"ceremony", "{id: 1, epoch: " + std::to_string(lease.epoch) + ", t: " + t + ", members: [" + all + "], dealers: [" + all + "], from: 0}"}});
    steps(1);
  }
  steps();
  ASSERT_TRUE(members[0].threshold->key());
  EXPECT_EQ(members[0].threshold->key()->t, 2u);
}

TEST_F(Decode, AKeyOfTZeroOrAboveItsHoldersSignsNothing) {
  start(3);
  make_key();
  const auto key = *members[0].threshold->key();
  for (const std::uint32_t t : {0u, 4u}) {
    std::string encoded = "{generation: " + std::to_string(key.generation) + ", group_key: " + hex_of(key.group_key) + ", t: " + std::to_string(t) +
                          ", holders: [" + key.holders[0] + ", " + key.holders[1] + ", " + key.holders[2] + "], public: {";
    for (const auto& [holder, share] : key.public_shares) encoded += holder + ": " + hex_of(share) + ", ";
    encoded += "}}";
    put_raw(*nodes[0], {{"ksk", encoded}});
    EXPECT_TRUE(says(steps(1), "the key-signing key cannot be read")) << t;
  }
}

// S2 (Decision 127): the key-signing key signs the DNSKEY set and the CDS and
// CDNSKEY sets derived from it (RFC 7344 section 4.1: by a key in both the
// DNSKEY and the DS set), each at the zone's TTL (RFC 4034 3.1.4), and each
// signed set carries the coordinator's epoch and a round that goes on from
// the one stored.
class KeyRecords : public Laws {
 protected:
  Threshold::Wanted wanted_at(std::uint32_t ttl) const {
    Threshold::Wanted wanted = whole();
    wanted.key_sets[zone] = {zsk};
    wanted.ttls[zone] = ttl;
    wanted.window = {1000, 0x7fffffff};
    return wanted;
  }
  // Steps every member, `coordinator` coordinating under `epoch`, until the stored set holds `done`.
  bool sign_until(const Threshold::Wanted& wanted, std::size_t coordinator, std::uint64_t epoch, const std::function<bool(const SignedKeySet&)>& done) {
    for (int round = 0; round < 14; ++round) {
      for (std::size_t i = 0; i < members.size(); ++i) {
        Threshold::Wanted mine = wanted;
        if (i == coordinator) {
          mine.coordinator_epoch = epoch;
          mine.majority = true;
        }
        members[i].threshold->step(mine);
      }
      const auto now = members[0].threshold->signed_set(zone);
      if (now && done(*now)) return true;
    }
    return false;
  }
  // Every RRSIG of `s` is the key-signing key's over its set at `ttl`, and the CDS is the key's DS.
  void expect_signed_by_the_key(const SignedKeySet& s, std::uint32_t ttl) {
    const auto key = *members[0].threshold->key();
    const auto origin = *manannan::dns::Name::from_text(zone);
    const auto records = manannan::daemon::key_set_records(origin, s.dnskeys, adapters.sha256);
    ASSERT_EQ(records.cds.size(), 1u);
    EXPECT_EQ(records.cds[0], manannan::dns::ds_rdata(origin, key.dnskey(), adapters.sha256)) << "the CDS is not the key-signing key's DS";
    EXPECT_EQ(records.cdnskey, std::vector<std::vector<std::uint8_t>>{key.dnskey()});
    const std::array<std::tuple<std::uint16_t, const std::vector<std::vector<std::uint8_t>>*, const std::vector<std::uint8_t>*>, 3> sets{
        std::tuple{manannan::dns::rr_type::dnskey, &records.dnskey, &s.rrsig}, std::tuple{manannan::dns::rr_type::cds, &records.cds, &s.cds_rrsig},
        std::tuple{manannan::dns::rr_type::cdnskey, &records.cdnskey, &s.cdnskey_rrsig}};
    for (const auto& [type, rdatas, rrsig] : sets) {
      const auto parsed = manannan::dns::parse_rrsig(*rrsig);
      ASSERT_TRUE(parsed) << type;
      EXPECT_EQ(parsed->type_covered, type);
      EXPECT_EQ(parsed->key_tag, manannan::dns::key_tag(key.dnskey())) << type;
      EXPECT_EQ(parsed->original_ttl, ttl) << type;
      const manannan::dns::RRset rrset{origin, type, manannan::dns::rr_class::in, ttl, *rdatas};
      EXPECT_TRUE(manannan::dns::verify_rrsig(rrset, *rrsig, key.dnskey(), dnssec.ed25519)) << type;
    }
  }

  const std::string zone = "example.com.";
  const manannan::test::DnssecAdapters dnssec;
  const std::vector<std::uint8_t> zsk = manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate(dnssec.ed25519_signer).public_key());
};

// One node: the key is 1 of 1, and its one holder signs all three sets.
TEST_F(KeyRecords, OneHolderSignsTheCdsAndCdnskeySetsWithTheKey) {
  start(1);
  make_key();
  ASSERT_EQ(members[0].threshold->key()->t, 1u);
  ASSERT_TRUE(sign_until(wanted_at(300), 0, lease.epoch, [](const SignedKeySet&) { return true; }));
  expect_signed_by_the_key(*members[0].threshold->signed_set(zone), 300);
}

// Three nodes: 2 of 3 sign all three sets, at a TTL above 3600 as well.
TEST_F(KeyRecords, TwoOfThreeSignTheCdsAndCdnskeySetsWithTheKey) {
  start(3);
  make_key();
  ASSERT_EQ(members[0].threshold->key()->t, 2u);
  ASSERT_TRUE(sign_until(wanted_at(86400), 0, lease.epoch, [](const SignedKeySet&) { return true; }));
  expect_signed_by_the_key(*members[0].threshold->signed_set(zone), 86400);
}

// The zone's TTL changes: the stored set is signed again for it.
TEST_F(KeyRecords, AChangedTtlIsSignedAgain) {
  start(3);
  make_key();
  ASSERT_TRUE(sign_until(wanted_at(300), 0, lease.epoch, [](const SignedKeySet&) { return true; }));
  ASSERT_TRUE(sign_until(wanted_at(7200), 0, lease.epoch, [](const SignedKeySet& s) { return s.ttl == 7200; })) << "never signed again for the new TTL";
  expect_signed_by_the_key(*members[0].threshold->signed_set(zone), 7200);
}

// Two sets signed in the same hour, so with one inception: the round orders
// them. A new coordinator, under a later epoch, goes on from the stored round.
TEST_F(KeyRecords, TheRoundGoesOnAcrossTheHourAndACoordinatorsHandover) {
  start(3);
  make_key();
  ASSERT_TRUE(sign_until(wanted_at(300), 0, lease.epoch, [](const SignedKeySet&) { return true; }));
  const auto first = *members[0].threshold->signed_set(zone);
  EXPECT_EQ(first.round, 1u);
  EXPECT_EQ(first.epoch, lease.epoch);
  // The same window, another TTL: a second set in the same hour.
  ASSERT_TRUE(sign_until(wanted_at(600), 0, lease.epoch, [](const SignedKeySet& s) { return s.ttl == 600; }));
  const auto second = *members[0].threshold->signed_set(zone);
  EXPECT_EQ(second.inception, first.inception);
  EXPECT_EQ(second.round, 2u);
  EXPECT_TRUE(manannan::daemon::signed_after(second, first));
  EXPECT_FALSE(manannan::daemon::signed_after(first, second));
  // b coordinates now, under a later epoch: round 3, not 1.
  ASSERT_TRUE(sign_until(wanted_at(900), 1, lease.epoch + 1, [](const SignedKeySet& s) { return s.ttl == 900; }));
  const auto third = *members[0].threshold->signed_set(zone);
  EXPECT_EQ(third.round, 3u);
  EXPECT_EQ(third.epoch, lease.epoch + 1);
  EXPECT_TRUE(manannan::daemon::signed_after(third, second));
}

// The order of signed sets: by (epoch, round) when both have a round; one with a round is after one
// without; otherwise by inception, then expiration.
TEST(SignedKeySets, AreOrderedByEpochAndRoundThenInceptionThenExpiration) {
  using manannan::daemon::signed_after;
  const auto set = [](std::uint64_t epoch, std::uint64_t round, std::uint32_t inception, std::uint32_t expiration) {
    SignedKeySet s;
    s.epoch = epoch;
    s.round = round;
    s.inception = inception;
    s.expiration = expiration;
    return s;
  };
  EXPECT_TRUE(signed_after(set(2, 1, 0, 0), set(1, 9, 5, 5))) << "a later epoch wins over a later round";
  EXPECT_TRUE(signed_after(set(1, 2, 0, 0), set(1, 1, 5, 5))) << "a later round wins over a later inception";
  EXPECT_FALSE(signed_after(set(1, 1, 5, 5), set(1, 1, 5, 5)));
  EXPECT_TRUE(signed_after(set(1, 1, 0, 0), set(0, 0, 9, 9))) << "a round wins over none";
  EXPECT_FALSE(signed_after(set(0, 0, 9, 9), set(1, 1, 0, 0)));
  EXPECT_TRUE(signed_after(set(0, 0, 6, 1), set(0, 0, 5, 9))) << "without rounds, inception first";
  EXPECT_TRUE(signed_after(set(0, 0, 5, 9), set(0, 0, 5, 8))) << "then expiration";
}

// Decision 139: the lease holder off the majority side opens no ceremony,
// however long it steps, and says why; on the majority side it opens one.
TEST_F(Laws, ACoordinatorOffTheMajoritySideWritesNothing) {
  start(2);
  const auto ceremony = [&] {
    return nodes[0]->api().registers().get(nodes[0]->api().heads().id_of(Threshold::space), "ceremony", std::chrono::seconds(10)).value.has_value();
  };
  Threshold::Wanted minority = whole();
  minority.majority = false;
  bool said = false;
  for (int round = 0; round < 14; ++round) {
    Threshold::Wanted mine = minority;
    mine.coordinator_epoch = lease.epoch;
    mine.lease = lease;
    said = says(members[0].threshold->step(mine), "not on the majority side") || said;
    members[1].threshold->step(minority);
  }
  EXPECT_TRUE(said);
  EXPECT_FALSE(ceremony());
  EXPECT_FALSE(members[0].threshold->key());
  EXPECT_TRUE(run_views({0, 1}, [&](std::size_t) { return whole(); }, ceremony));
}

// manannan-keycheck's report, what the upgrade steps read on a copy of each
// node's state (Decision 141): the space's records counted past one page, 0.5's
// kinds named, the key and this node's share, each update key and whether its
// sealing opens here, and the relaxations used. Exit 0 when all this node
// should open opens, 3 when a share or a sealing does not, 1 when the space
// cannot be listed.
TEST(Keycheck, SaysWhatANodesStoreHoldsAndWhatOpensThere) {
  dagda::test::Cluster cluster;
  manannan::test::CountingEntropy entropy;
  const manannan::frost::FrostEd25519 frost(entropy);
  std::vector<dagda::test::ClusterNode*> nodes;
  for (const char* name : {"a", "b", "c"}) nodes.push_back(&cluster.add(name));
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const manannan::test::SealingAdapters adapters;
  const std::string a(32, 'a');
  const HybridSealer a_sealer = adapters.hybrid(1);
  using Admitted = std::vector<std::pair<manannan::daemon::Sealing::Form, std::string>>;
  struct Report {
    int result;
    std::string out;
    std::string err;
  };
  // As the tool runs: node a's state opened afresh, nothing else holding its
  // spaces, a report, and the node stopped; `unlisted`: its lists unfinished.
  const auto report = [&](const Sealer& sealing, const Admitted& admitted, bool unlisted = false) {
    std::ostringstream out;
    std::ostringstream err;
    int result = -1;
    {
      manannan::daemon::DagdaStore real(nodes[0]->api());
      manannan::test::RefusedCommits store(real);
      store.unlisted = unlisted;
      result = manannan::daemon::keycheck(store, a, sealing, frost, entropy, adapters.sha256, admitted, out, err);
    }
    nodes[0]->restart();
    EXPECT_TRUE(cluster.converged());
    return Report{result, out.str(), err.str()};
  };
  const auto has = [](const Report& r, const std::string& text) { return r.out.find(text) != std::string::npos; };

  const auto before = report(a_sealer, {});
  EXPECT_EQ(before.result, 0) << before.out;
  EXPECT_TRUE(has(before, "records\t0 in manannan/keys, 0 of 0.5's kinds\n")) << before.out;
  EXPECT_TRUE(has(before, "ksk\tnone 0.6 decodes\n")) << before.out;
  EXPECT_TRUE(has(before, "update-keys\t0, 0 open here\n")) << before.out;

  std::vector<Member> members;
  for (std::size_t i = 0; i < 3; ++i)
    members.push_back(member(adapters, *nodes[i], std::string(32, static_cast<char>('a' + i)), static_cast<std::uint8_t>(i + 1), frost, entropy));

  const auto lease = nodes[0]->api().leases().acquire(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(10));
  ASSERT_TRUE(lease.lease);
  Threshold::Wanted wanted;
  for (const auto& m : members) wanted.holders.push_back(m.node);
  ASSERT_TRUE(run(members, wanted, lease.lease->epoch, [&] { return members[0].threshold->key().has_value(); })) << "no key was made";
  // 0.5's records, past one page of the list.
  std::map<std::string, std::string> old;
  for (int i = 0; i < 300; ++i) old["old/" + std::to_string(1000 + i)] = "0.5";
  put_raw(*nodes[0], old);
  {
    // An update key sealed to a and b, another to b alone.
    manannan::daemon::Zones zones(*members[0].store);
    zones.open();
    zones.put_zone("example.com", manannan::daemon::ZoneSettings{"ns1.example.com.", "h.example.com.", 3600, 600, 1209600, 300, 3600, {"ns1.example.com."}});
    const auto sealing_keys = members[0].threshold->sealing_keys();
    const std::vector<std::uint8_t> secret(32, 0x5a);
    const auto sealed_to = [&](const std::string& name, const std::vector<std::size_t>& to) {
      std::map<std::string, std::string> sealed;
      for (const auto i : to) {
        const auto& node = members[i].node;
        sealed[node] = *manannan::daemon::seal_secret(*members[0].sealer, secret, sealing_keys.at(node), manannan::daemon::update_key_context(name, node));
      }
      return sealed;
    };
    manannan::daemon::create_update_key(zones, {"k.example.com.", "example.com.", "example.com.", 600, sealed_to("k.example.com.", {0, 1}), "01"});
    manannan::daemon::create_update_key(zones, {"m.example.com.", "example.com.", "example.com.", 600, sealed_to("m.example.com.", {1}), "02"});
  }
  // a's daemon gone, as for the copy of its state the tool is run on.
  members[0].threshold.reset();
  members[0].store.reset();
  nodes[0]->restart();
  ASSERT_TRUE(cluster.converged());

  const auto after = report(a_sealer, {{manannan::daemon::Sealing::Form::box, "tsig-seal/k"}});
  EXPECT_EQ(after.result, 0) << after.out;
  EXPECT_TRUE(has(after, "record\told\told/1299\t0.5's kind, left alone by 0.6\n")) << after.out;
  EXPECT_TRUE(has(after, ", 300 of 0.5's kinds\n")) << after.out;
  EXPECT_TRUE(has(after, "ksk\treadable: generation ")) << after.out;
  EXPECT_TRUE(has(after, ", 2 of 3, holders ")) << after.out;
  EXPECT_TRUE(has(after, "share\ta holder; its share opens\n")) << after.out;
  EXPECT_TRUE(has(after, "update-key\tk.example.com.\tzone example.com.\t0.6's\tsealed to " + members[0].node + "," + members[1].node + "\topens\n"))
      << after.out;
  EXPECT_TRUE(has(after, "update-key\tm.example.com.\tzone example.com.\t0.6's\tsealed to " + members[1].node + "\tnot sealed to this node\n")) << after.out;
  EXPECT_TRUE(has(after, "update-keys\t2, 1 open here\n")) << after.out;
  EXPECT_TRUE(has(after, "relaxed\t1 values opened with 0.5's box (sealing.x25519): tsig-seal/k\n")) << after.out;
  EXPECT_TRUE(has(after, "relaxed\t0 values opened with custody version 1's key (sealing.custody_v1):\n")) << after.out;

  // Another node's custody, as after a wrong upgrade: neither the share nor the sealing opens.
  const auto lost = report(adapters.hybrid(9), {});
  EXPECT_EQ(lost.result, 3) << lost.out;
  EXPECT_TRUE(has(lost, "share\ta holder; its share does not open\n")) << lost.out;
  EXPECT_TRUE(has(lost, "\tdoes NOT open\n")) << lost.out;

  const auto unread = report(a_sealer, {}, true);
  EXPECT_EQ(unread.result, 1);
  EXPECT_EQ(unread.err, "manannan-keycheck: cannot list manannan/keys: the store is not answering\n");
}

}  // namespace
