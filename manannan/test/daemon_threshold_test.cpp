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
#include <chrono>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "dagda/test/fixtures/cluster.h"
#include "manannan/daemon/threshold.h"
#include "manannan/dns/dnssec.h"
#include "manannan/frost/frost.h"
#include "manannan/frost/frost_ed25519.h"
#include "manannan/test/fixtures/crypto.h"

namespace {
using manannan::daemon::HybridSealer;
using manannan::daemon::Sealer;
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
  std::unique_ptr<Threshold> threshold;
};

// Node `id` on `on`, its sealer's custody filled with `fill`, its space open.
Member member(const manannan::test::SealingAdapters& adapters, dagda::test::ClusterNode& on, const std::string& id, std::uint8_t fill,
              const manannan::frost::FrostEd25519& frost, dannan::crypto::Entropy& entropy) {
  Member m{id, std::make_unique<HybridSealer>(adapters.hybrid(fill)), nullptr};
  m.threshold = std::make_unique<Threshold>(on.api(), id, *m.sealer, frost, entropy);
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
      if (i == 0) mine.coordinator_epoch = epoch;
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

TEST(Threshold, SizesTheKey) {
  EXPECT_EQ(threshold_for(1), 1u);
  EXPECT_EQ(threshold_for(2), 2u);
  EXPECT_EQ(threshold_for(3), 3u);
  EXPECT_EQ(threshold_for(5), 3u);
  EXPECT_EQ(threshold_for(9), 3u);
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
  EXPECT_EQ(key.t, 3u);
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
  const manannan::daemon::Sealing sealing(hybrid, previous, box, [&](std::string_view context) {
    admitted.emplace_back(context);
    return admit;
  });

  // Never opened: nothing can be read.
  Threshold unopened(a.api(), node, sealing, frost, entropy);
  EXPECT_THROW(unopened.sealers(), std::runtime_error);
  EXPECT_THROW(unopened.sealing_keys(), std::runtime_error);
  EXPECT_THROW(unopened.signed_sets(), std::runtime_error);

  Threshold threshold(a.api(), node, sealing, frost, entropy);
  threshold.open();
  threshold.publish_sealing_key();
  const manannan::frost::Scalar one{1};
  put_raw(a, {{"ksk", "{generation: 1, group_key: " + hex_of(manannan::frost::base_times(one)) + ", t: 1, holders: [" + node + "], public: {}}"}});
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
  EXPECT_TRUE(threshold.holds_share());
  EXPECT_TRUE(says(threshold.step({}), "sealed again in the current one"));
  EXPECT_FALSE(says(threshold.step({}), "sealed again"));
  EXPECT_TRUE(admitted.empty());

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
  Threshold threshold(a.api(), node, sealer, frost, entropy);
  threshold.open();
  threshold.publish_sealing_key();
  Threshold::Wanted wanted;
  wanted.holders = {node};

  // A re-sharing of a generation this node holds no share of.
  put_raw(a, {{"ceremony", "{id: 7, epoch: 0, t: 1, members: [" + node + "], dealers: [" + node + "], from: 5}"}});
  auto lines = threshold.step(wanted);
  EXPECT_TRUE(says(lines, "ceremony 7: this node cannot deal, holding no share of generation 5")) << (lines.empty() ? "no lines" : lines.front());

  // The coordinator waits for the dealing.
  Threshold::Wanted coordinating = wanted;
  coordinating.coordinator_epoch = 1;
  lines = threshold.step(coordinating);
  EXPECT_TRUE(says(lines, "ceremony 7 waits for a dealing from " + node)) << (lines.empty() ? "no lines" : lines.front());

  // A member no longer here: the ceremony is abandoned.
  coordinating.holders = {other};
  lines = threshold.step(coordinating);
  EXPECT_TRUE(says(lines, "ceremony 7 abandoned: a member is no longer here")) << (lines.empty() ? "no lines" : lines.front());

  // A dealing that gives this node no share does not hold.
  put_raw(a, {{"ceremony", "{id: 8, epoch: 0, t: 1, members: [" + node + "], dealers: [" + dealer + "], from: 0}"},
              {"deal/8/" + dealer, "{published: 00, shares: {}}"}});
  lines = threshold.step(wanted);
  EXPECT_TRUE(says(lines, "ceremony 8: the dealing of " + dealer + " does not hold")) << (lines.empty() ? "no lines" : lines.front());

  // A member whose published key is hex but no key: nothing is dealt to anyone.
  put_raw(a, {{"ceremony", "{id: 9, epoch: 0, t: 1, members: [" + node + ", " + other + "], dealers: [" + node + "], from: 0}"}, {"kem/" + other, "abcd"}});
  lines = threshold.step(wanted);
  EXPECT_TRUE(says(lines, "ceremony 9: this node cannot seal to the key " + other + " published, and dealt nothing"))
      << (lines.empty() ? "no lines" : lines.front());
  EXPECT_FALSE(says(lines, "ceremony 9: this node dealt"));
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
  ASSERT_TRUE(run(members, alone, epoch, [&] { return threshold.key().has_value(); }));
  const auto key = *threshold.key();

  // The second node joins; the first deals and takes its new share, the second does nothing yet.
  members.push_back(member(adapters, b, std::string(32, 'b'), 2, frost, entropy));
  Threshold::Wanted both = alone;
  both.holders.push_back(members.back().node);
  Threshold::Wanted coordinating = both;
  coordinating.coordinator_epoch = epoch;
  bool took = false;
  for (int round = 0; round < 6 && !took; ++round) took = says(threshold.step(coordinating), "this node holds its share");
  ASSERT_TRUE(took);
  EXPECT_TRUE(threshold.holds_share()) << "the share of the key in use went with the new one";

  // It leaves: abandoned, and the key still signs.
  coordinating = alone;
  coordinating.coordinator_epoch = epoch;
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

}  // namespace
