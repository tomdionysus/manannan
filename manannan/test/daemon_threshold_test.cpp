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
#include <sodium.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "dagda/lease/lease.h"
#include "dagda/test/fixtures/cluster.h"
#include "manannan/daemon/key_records.h"
#include "manannan/daemon/threshold.h"
#include "manannan/dns/dnssec.h"

namespace {
using manannan::daemon::BoxKeys;
using manannan::daemon::Threshold;
using manannan::daemon::threshold_for;

BoxKeys box(std::uint8_t fill) { return BoxKeys::from_seed(std::vector<std::uint8_t>(32, fill)); }

std::string hex_of(std::span<const std::uint8_t> octets) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out;
  for (const auto o : octets) out += std::string{digits[o >> 4], digits[o & 0x0f]};
  return out;
}

// `plain` sealed to the box key `to`, as a dealer seals a share, in hex.
std::string sealed_hex(const manannan::frost::Scalar& plain, const std::array<std::uint8_t, 32>& to) {
  std::vector<std::uint8_t> sealed(plain.size() + crypto_box_SEALBYTES);
  if (crypto_box_seal(sealed.data(), plain.data(), plain.size(), to.data()) != 0) throw std::runtime_error("cannot seal");
  return hex_of(sealed);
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

struct Member {
  std::string node;
  std::unique_ptr<Threshold> threshold;
};

// Node `id` on `on`, its box key from `fill`, its space open and its sealing key published.
Member member(dagda::test::ClusterNode& on, const std::string& id, std::uint8_t fill) {
  Member m{id, std::make_unique<Threshold>(on.api(), id, box(fill))};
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
bool verifies(const manannan::daemon::SignedKeySet& signed_set, const std::string& zone, const std::vector<std::uint8_t>& ksk) {
  const manannan::dns::RRset rrset{*manannan::dns::Name::from_text(zone), manannan::dns::rr_type::dnskey, manannan::dns::rr_class::in, 3600,
                                   signed_set.dnskeys};
  return manannan::dns::verify_rrsig(rrset, signed_set.rrsig, ksk);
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
    members.back().threshold->publish_sealing_key();
  }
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
  members.back().threshold->publish_sealing_key();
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
    members.back().threshold->publish_sealing_key();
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

// What the space holds that this node cannot use: a share that is not one,
// a signature that cannot be read, a sealing key that is not hex; and the
// space read past one page.
TEST(Threshold, PassesOverWhatItCannotUse) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const std::string node(32, 'a');

  // Never opened: nothing can be read.
  Threshold unopened(a.api(), node, box(1));
  EXPECT_THROW(unopened.sealers(), std::runtime_error);
  EXPECT_THROW(unopened.sealing_keys(), std::runtime_error);
  EXPECT_THROW(unopened.signed_sets(), std::runtime_error);

  Threshold threshold(a.api(), node, box(1));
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
  const auto seal = [&](const manannan::frost::Scalar& plain) {
    std::vector<std::uint8_t> sealed(plain.size() + crypto_box_SEALBYTES);
    EXPECT_EQ(crypto_box_seal(sealed.data(), plain.data(), plain.size(), box(1).public_key.data()), 0);
    return hex_of(sealed);
  };
  manannan::frost::Scalar too_large{};
  too_large.fill(0xff);
  put_raw(a, {{"held/" + node, "{generation: 1, public: " + hex_of(manannan::frost::base_times(one)) + ", sealed: " + seal(too_large) + "}"}});
  EXPECT_FALSE(threshold.holds_share());
  put_raw(a, {{"held/" + node, "{generation: 1, public: " + hex_of(manannan::frost::base_times(one)) + ", sealed: " + seal(one) + "}"}});
  EXPECT_TRUE(threshold.holds_share());

  // Two kept, the one in use beside a later ceremony's: the one in use is read.
  put_raw(a, {{"held/" + node, "{generation: 2, public: " + hex_of(manannan::frost::base_times(one)) + ", sealed: " + seal(one) +
                                   ", previous: {generation: 1, public: " + hex_of(manannan::frost::base_times(one)) + ", sealed: " + seal(one) + "}}"}});
  EXPECT_TRUE(threshold.holds_share());

  // A signature that cannot be read is no signature.
  put_raw(a, {{"rrsig/good.", "{dnskeys: [" + hex_of(manannan::dns::dnskey_rdata(256, 15, std::vector<std::uint8_t>(32, 7))) +
                                  "], rrsig: " + std::string(166, '1') + ", expiration: 5}"},
              {"rrsig/bad.", "plain"}});
  const auto sets = threshold.signed_sets();
  ASSERT_EQ(sets.size(), 1u);
  EXPECT_EQ(sets.at("good.").expiration, 5u);
  EXPECT_EQ(sets.at("good.").rrsig, std::vector<std::uint8_t>(83, 0x11));

  // Three hundred more sealers than fit a page; none of their keys is one.
  for (int batch = 0; batch < 3; ++batch) {
    std::map<std::string, std::string> fill;
    for (int i = 0; i < 100; ++i) fill["box/n" + std::to_string(1000 + batch * 100 + i)] = "not hex";
    put_raw(a, fill);
  }
  EXPECT_EQ(threshold.sealers().size(), 301u);
  const auto keys = threshold.sealing_keys();
  ASSERT_EQ(keys.size(), 1u);
  EXPECT_EQ(keys.at(node), box(1).public_key);
}

// What a member says of a ceremony it cannot take part in, and a
// coordinator of one that waits or has lost a member.
TEST(Threshold, SaysWhyACeremonyCannotGoOn) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const std::string node(32, 'a');
  const std::string other(32, 'b');
  const std::string dealer(32, 'd');
  Threshold threshold(a.api(), node, box(1));
  threshold.open();
  threshold.publish_sealing_key();
  Threshold::Wanted wanted;
  wanted.holders = {node};

  // A re-sharing of a generation this node holds no share of: the key's record names it a holder.
  const manannan::frost::Scalar one{1};
  const std::string point = hex_of(manannan::frost::base_times(one));
  put_raw(a, {{"ksk", "{generation: 5, group_key: " + point + ", t: 1, holders: [" + node + "], public: {" + node + ": " + point + "}}"},
              {"ceremony", "{id: 7, epoch: 0, t: 1, members: [" + node + "], dealers: [" + node + "], from: 5}"}});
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

  // A dealing whose share for this node does not open does not hold.
  put_raw(a, {{"ceremony", "{id: 8, epoch: 0, t: 1, members: [" + node + "], dealers: [" + node + "], from: 5}"},
              {"dkg/8/" + node, "{dealer: 1, commitments: [" + point + "], r: " + point + ", z: " + hex_of(one) + ", shares: {" + node + ": " +
                                    std::string(2 * (32 + crypto_box_SEALBYTES), 'a') + "}}"}});
  lines = threshold.step(wanted);
  EXPECT_TRUE(says(lines, "ceremony 8: the dealing of " + node + " does not hold")) << (lines.empty() ? "no lines" : lines.front());
}

// A register removed long ago can come back from an old store: a ceremony
// already closed is taken up by no member and removed by the coordinator,
// the key and the share as they were; so is a request for a signature that
// nothing needs.
TEST(Threshold, TakesUpNothingAlreadyClosed) {
  dagda::test::Cluster cluster;
  auto& a = cluster.add("a");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  const std::string node(32, 'a');
  std::vector<Member> members;
  members.push_back(member(a, node, 1));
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
  EXPECT_FALSE(held("dkg/1/" + node));
  Threshold::Wanted coordinating = wanted;
  coordinating.coordinator_epoch = epoch;
  put_raw(a, {{"dkg/1/" + node, "{published: 00, shares: {}}"}});
  lines = threshold.step(coordinating);
  EXPECT_TRUE(says(lines, "ceremony 1 removed: the key is past it, at generation 1")) << (lines.empty() ? "no lines" : lines.front());
  EXPECT_FALSE(held("ceremony"));
  EXPECT_FALSE(held("dkg/1/" + node));
  for (int round = 0; round < 4; ++round) threshold.step(coordinating);
  EXPECT_EQ(threshold.key()->group_key, key.group_key);
  EXPECT_EQ(threshold.key()->generation, 1u);
  EXPECT_TRUE(threshold.holds_share());

  // A zone's set signed, then an older request for the same set back.
  const std::string zone = "example.com.";
  const auto zsk = manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate().public_key());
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
  auto& a = cluster.add("a");
  auto& b = cluster.add("b");
  cluster.start_all();
  ASSERT_TRUE(cluster.converged());
  std::vector<Member> members;
  members.push_back(member(a, std::string(32, 'a'), 1));
  const auto lease = a.api().leases().acquire(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(10));
  ASSERT_TRUE(lease.lease);
  const std::uint64_t epoch = lease.lease->epoch;
  auto& threshold = *members.front().threshold;
  Threshold::Wanted alone;
  alone.holders = {members.front().node};
  ASSERT_TRUE(run(members, alone, epoch, [&] { return threshold.key().has_value(); }));
  const auto key = *threshold.key();

  // The second node joins; the first deals and takes its new share, the second does nothing yet.
  members.push_back(member(b, std::string(32, 'b'), 2));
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
  std::vector<Member> first;
  first.push_back(std::move(members.front()));
  alone.key_sets[zone] = {manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate().public_key())};
  alone.window = {1000, 0x7fffffff};
  ASSERT_TRUE(run(first, alone, epoch, [&] { return threshold.signed_set(zone).has_value(); })) << "the key was lost";
  EXPECT_TRUE(verifies(*threshold.signed_set(zone), zone, key.dnskey()));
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

// A cluster of members on loopback, the first coordinating under the lease.
class Laws : public ::testing::Test {
 protected:
  void start(std::size_t count) {
    for (std::size_t i = 0; i < count; ++i) nodes.push_back(&cluster.add(std::string(1, static_cast<char>('a' + i))));
    cluster.start_all();
    ASSERT_TRUE(cluster.converged());
    for (std::size_t i = 0; i < count; ++i) members.push_back(member(*nodes[i], name(i), static_cast<std::uint8_t>(40 + i)));
    const auto acquired = nodes[0]->api().leases().acquire(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(10));
    ASSERT_TRUE(acquired.lease);
    lease = *acquired.lease;
  }
  static std::string name(std::size_t i) { return std::string(32, static_cast<char>('a' + i)); }
  // Every member a holder, present, none gone, on the majority side.
  Threshold::Wanted whole() const {
    Threshold::Wanted wanted;
    for (const auto& m : members) wanted.holders.push_back(m.node);
    wanted.majority = true;
    return wanted;
  }
  // Steps the members named, each with its own view; the first, when named, coordinates under the lease.
  template <typename View, typename Done>
  bool run_views(const std::set<std::size_t>& which, View view_of, Done done, int rounds = 14) {
    for (int round = 0; round < rounds; ++round) {
      for (const auto i : which) {
        Threshold::Wanted mine = view_of(i);
        if (i == 0) {
          mine.coordinator_epoch = lease.epoch;
          mine.lease = lease;
        }
        members[i].threshold->step(mine);
      }
      if (done()) return true;
    }
    return false;
  }
  void make_two_of_two();
  // A key made by every member.
  void make_key() {
    std::set<std::size_t> all;
    for (std::size_t i = 0; i < members.size(); ++i) all.insert(i);
    ASSERT_TRUE(run_views(all, [&](std::size_t) { return whole(); }, [&] { return members[0].threshold->key().has_value(); }));
  }
  std::optional<std::string> held(std::size_t on, const std::string& node) {
    const auto got = nodes[on]->api().registers().get(nodes[on]->api().heads().id_of(Threshold::space), "held/" + node, std::chrono::seconds(10));
    EXPECT_TRUE(got.finished) << got.why;
    if (!got.value) return std::nullopt;
    return std::string(got.value->value.begin(), got.value->value.end());
  }

  dagda::test::Cluster cluster;
  std::vector<dagda::test::ClusterNode*> nodes;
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
  const auto lines = members[0].threshold->step(wanted);
  EXPECT_TRUE(says(lines, "waits for " + members[2].node + " to be here")) << (lines.empty() ? "no lines" : lines.front());
  EXPECT_FALSE(nodes[0]->api().registers().get(nodes[0]->api().heads().id_of(Threshold::space), "ceremony", std::chrono::seconds(10)).value);
  // It comes: the key is re-shared to all three, 2 of 3, its group key kept.
  ASSERT_TRUE(run_views({0, 1, 2}, [&](std::size_t) { return whole(); }, [&] { return members[0].threshold->key()->holders.size() == 3; }));
  EXPECT_EQ(members[0].threshold->key()->t, 2u);
  EXPECT_EQ(members[0].threshold->key()->group_key, key.group_key);
}

// c is gone for good: a and b, the majority, both report it; it is retired,
// the key re-shared to them without it, and it still signs.
TEST_F(Laws, AGoneHolderIsRetiredAndTheKeyStillSigns) {
  start(3);
  make_key();
  const auto key = *members[0].threshold->key();
  ASSERT_EQ(key.t, 2u);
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
  auto signing = gone_c(0);
  signing.key_sets[zone] = {manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate().public_key())};
  signing.window = {1000, 0x7fffffff};
  ASSERT_TRUE(run_views({0}, [&](std::size_t) { return signing; }, [&] { return members[0].threshold->signed_set(zone).has_value(); }));
  EXPECT_TRUE(verifies(*members[0].threshold->signed_set(zone), zone, key.dnskey()));
}

// After the re-sharing that retired c, no register holds a past generation's
// share: not c's, and not the one each holder kept beside its new one.
TEST_F(Laws, NoNodeHoldsAPastGenerationsShare) {
  start(3);
  make_key();
  const auto gone_c = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = w.gone = {members[2].node};
    return w;
  };
  ASSERT_TRUE(run_views({0, 1}, gone_c, [&] {
    const auto k = members[0].threshold->key();
    return k->holders.size() == 2 && !held(0, members[2].node) && held(0, members[0].node)->find("previous") == std::string::npos &&
           held(0, members[1].node)->find("previous") == std::string::npos;
  })) << "a past generation's share was left";
  const auto generation = members[0].threshold->key()->generation;
  for (std::size_t i = 0; i < 2; ++i) EXPECT_NE(held(0, members[i].node)->find("generation: " + std::to_string(generation)), std::string::npos);
}

// c comes back after its retirement: its old share is gone, and it is a holder
// again by a re-sharing, as a new one.
TEST_F(Laws, ARetiredNodeRejoinsAsNewHoldingNoOldShare) {
  start(3);
  make_key();
  const auto key = *members[0].threshold->key();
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
  const auto gone_c = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = w.gone = {members[2].node};
    return w;
  };
  ASSERT_TRUE(run_views({0, 1}, gone_c, [&] { return members[0].threshold->key()->holders.size() == 2 && !held(0, members[2].node); }));
  put_raw(*nodes[2], {{"held/" + members[2].node, *old_share}});
  ASSERT_TRUE(held(2, members[2].node));
  Threshold::Wanted outside;
  outside.holders = {members[0].node, members[1].node};
  const auto lines = members[2].threshold->step(outside);
  EXPECT_TRUE(says(lines, "its past share is removed")) << (lines.empty() ? "no lines" : lines.front());
  EXPECT_FALSE(held(2, members[2].node));
  EXPECT_FALSE(members[2].threshold->holds_share());
}

// A split of four, two and two: neither side has a majority, so nobody is
// retired, whatever each side's reports say.
TEST_F(Laws, EvenSplitRetiresNobody) {
  start(4);
  make_key();
  const auto key = *members[0].threshold->key();
  const auto side = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = w.gone = {members[2].node, members[3].node};
    w.majority = false;
    return w;
  };
  run_views({0, 1}, side, [] { return false; }, 6);
  EXPECT_TRUE(members[0].threshold->retired().empty());
  EXPECT_EQ(members[0].threshold->key()->generation, key.generation);
  // Even read as a majority (a partition reading wrong), two reports of four are not more than half.
  const auto misread = [&](std::size_t i) {
    Threshold::Wanted w = side(i);
    w.majority = true;
    return w;
  };
  run_views({0, 1}, misread, [] { return false; }, 6);
  EXPECT_TRUE(members[0].threshold->retired().empty());
  EXPECT_EQ(members[0].threshold->key()->generation, key.generation);
}

// A split of three, two and one: the two retire the one, and the one, whose
// reports name the two, retires nobody.
TEST_F(Laws, MajoritySideRetiresOnlyTheOther) {
  start(3);
  make_key();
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
  EXPECT_EQ(members[0].threshold->key()->holders, (std::vector<std::string>{members[0].node, members[1].node}));
}

// Reports enough to retire c, but Dannan does not put the coordinator on the
// majority's side: nobody is retired until it does.
TEST_F(Laws, WithoutTheMajorityNobodyIsRetired) {
  start(3);
  make_key();
  const auto key = *members[0].threshold->key();
  bool majority = false;
  const auto view = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.absent = w.gone = {members[2].node};
    w.majority = majority;
    return w;
  };
  run_views({0, 1}, view, [] { return false; }, 6);
  EXPECT_TRUE(members[0].threshold->retired().empty());
  EXPECT_EQ(members[0].threshold->key()->generation, key.generation);
  majority = true;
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
  const auto view = [&](std::size_t i) {
    Threshold::Wanted w = whole();
    if (i == 0) w.absent = w.gone = {members[2].node};
    return w;
  };
  run_views({0, 1, 2}, view, [] { return false; }, 6);
  EXPECT_TRUE(members[0].threshold->retired().empty());
  EXPECT_EQ(members[0].threshold->key()->generation, key.generation);
}

// Five holders; a, b and e are the majority side. c is absent and gone, and
// a and b report it: two of five, not more than half. d, down for now, left a
// report naming c before it went: counted, it would make three and retire c.
// A report is counted only while its writer is present, so c stays.
TEST_F(Laws, AnAbsentHoldersReportCountsForNothing) {
  start(5);
  make_key();
  const auto key = *members[0].threshold->key();
  put_raw(*nodes[0], {{"gone/" + members[3].node, "{gone: [" + members[2].node + "]}"}});
  const auto view = [&](std::size_t i) {
    Threshold::Wanted w = whole();
    w.absent = {members[2].node, members[3].node};
    if (i < 2) w.gone = {members[2].node};
    return w;
  };
  run_views({0, 1, 4}, view, [] { return false; }, 6);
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
  put_raw(*nodes[1], {{"retired/" + std::string(32, 'z'), "{epoch: " + std::to_string(lease.epoch) + "}"}});
  EXPECT_EQ(members[1].threshold->retired(), (std::set<std::string>{members[0].node}));
}

// The live key made before Decision 67: 2 of 2, by a founding ceremony written as 0.5.3 wrote it.
void Laws::make_two_of_two() {
  start(2);
  put_raw(*nodes[0], {{"ceremony", "{id: 1, epoch: " + std::to_string(lease.epoch) + ", t: 2, members: [" + members[0].node + ", " + members[1].node +
                                       "], dealers: [" + members[0].node + ", " + members[1].node + "], from: 0}"}});
  ASSERT_TRUE(run_views({0, 1}, [&](std::size_t) { return whole(); }, [&] { return members[0].threshold->key().has_value(); }));
  ASSERT_EQ(members[0].threshold->key()->t, 2u);
}

// Until the coordinator's dnssec.resize_key allows it, a 2 of 2 key keeps its
// size, and the coordinator says why: the upgrade step runs only at the
// operator's go.
TEST_F(Laws, ATwoOfTwoKeyStaysUntilTheResizeIsAllowed) {
  make_two_of_two();
  const auto before = *members[0].threshold->key();
  run_views({0, 1}, [&](std::size_t) { return whole(); }, [] { return false; }, 6);
  EXPECT_EQ(members[0].threshold->key()->t, 2u);
  EXPECT_EQ(members[0].threshold->key()->generation, before.generation);
  Threshold::Wanted wanted = whole();
  wanted.coordinator_epoch = lease.epoch;
  wanted.lease = lease;
  const auto lines = members[0].threshold->step(wanted);
  EXPECT_TRUE(says(lines, "the key is 2 of 2, not 1: it is re-shared once dnssec.resize_key allows it")) << (lines.empty() ? "no lines" : lines.front());
}

// The live key made before Decision 67, 2 of 2, is re-shared to 1 of 2, its
// group key kept, once the coordinator's dnssec.resize_key allows it: the upgrade step.
TEST_F(Laws, ATwoOfTwoKeyIsResharedToOneOfTwo) {
  make_two_of_two();
  const auto before = *members[0].threshold->key();
  const auto resizing = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.resize_key = true;
    return w;
  };
  ASSERT_TRUE(run_views({0, 1}, resizing, [&] { return members[0].threshold->key()->t == 1; })) << "never re-shared";
  EXPECT_EQ(members[0].threshold->key()->group_key, before.group_key);
  EXPECT_EQ(members[0].threshold->key()->holders.size(), 2u);
}

// ---- Every record in the keys' space, read bounded (0.5.5, Decision 70) ----
//
// Each record kind has a written definition (docs/running.md, "The key-signing
// key's records"); each test below breaks it one way, plants the record as a
// faulty or hostile cluster member could, and asserts the refusal with its
// reason, said once, and that the step goes on: the DNSKEY set is signed again.

std::size_t count(const std::vector<std::string>& lines, const std::string& text) {
  return static_cast<std::size_t>(std::count_if(lines.begin(), lines.end(), [&](const std::string& l) { return l.find(text) != std::string::npos; }));
}

std::string shown(const std::vector<std::string>& lines) {
  std::string out;
  for (const auto& l : lines) out += "\n  " + l;
  return out.empty() ? " (no lines)" : out;
}

const manannan::frost::Scalar one_scalar{1};
std::string a_point() { return hex_of(manannan::frost::base_times(one_scalar)); }
std::string a_scalar() { return hex_of(one_scalar); }
// 32 octets of zero: y = 0 is of small order, so no element of the group.
std::string not_a_point() { return std::string(64, '0'); }
std::vector<std::uint8_t> new_zsk() { return manannan::dns::dnskey_rdata(256, 15, manannan::dns::Ed25519Key::generate().public_key()); }

// A keyed cluster whose zone is signed, stepped a pass at a time, every throw
// caught and failed with its message, so a red run says what went wrong.
class Records : public Laws {
 protected:
  // `count` members make the key, and the zone's DNSKEY set is signed with it.
  void keyed(std::size_t count) {
    start(count);
    make_key();
    zsks.push_back(new_zsk());
    ASSERT_TRUE(signs()) << "the set was never signed" << shown(seen);
  }
  Threshold::Wanted view(std::size_t i) const {
    Threshold::Wanted w = whole();
    w.key_sets[zone] = zsks;
    w.window = {1000, 0x7fffffff};
    w.now = now;
    w.absent = absent;
    if (i == 0 && coordinating) {
      w.coordinator_epoch = lease.epoch;
      w.lease = lease;
    }
    return w;
  }
  std::vector<std::string> step(std::size_t i) {
    try {
      auto lines = members[i].threshold->step(view(i));
      seen.insert(seen.end(), lines.begin(), lines.end());
      return lines;
    } catch (const std::exception& e) {
      ADD_FAILURE() << "node " << members[i].node.substr(0, 1) << "'s step threw: " << e.what();
      return {};
    }
  }
  // One pass: the members named, in order, the first coordinating.
  std::vector<std::string> pass(const std::set<std::size_t>& which = {}) {
    std::vector<std::string> lines;
    for (std::size_t i = 0; i < members.size(); ++i) {
      if ((which.empty() && absent.count(members[i].node)) || (!which.empty() && !which.count(i))) continue;
      const auto more = step(i);
      lines.insert(lines.end(), more.begin(), more.end());
    }
    passes.push_back(lines);
    return lines;
  }
  std::vector<std::vector<std::string>> passes;
  bool signed_now() {
    try {
      const auto k = members[0].threshold->key();
      const auto s = members[0].threshold->signed_set(zone);
      return k && s && s->dnskeys.size() == zsks.size() + 1 && verifies(*s, zone, k->dnskey());
    } catch (const std::exception&) {
      return false;
    }
  }
  // Whether the set as now wanted is signed and verifies within the rounds; ten minutes pass after the fourth.
  bool signs(int rounds = 16) {
    for (int round = 0; round < rounds; ++round) {
      if (round == 4) now += 700;
      pass();
      if (signed_now()) return true;
    }
    return false;
  }
  // A changed set, signed again: the step goes on past what was planted.
  bool signs_again() {
    zsks.push_back(new_zsk());
    return signs();
  }
  // Read on node `on`: a node's own write is there at once, and on the others once it has spread.
  std::optional<std::string> get(const std::string& register_key, std::size_t on = 0) {
    const auto got = nodes[on]->api().registers().get(nodes[on]->api().heads().id_of(Threshold::space), register_key, std::chrono::seconds(10));
    EXPECT_TRUE(got.finished) << got.why;
    if (!got.value) return std::nullopt;
    return std::string(got.value->value.begin(), got.value->value.end());
  }
  // A plant written on each node named, so each reads it at its next step, whatever has spread.
  void plant(const std::set<std::size_t>& on, const std::map<std::string, std::string>& values) {
    for (const auto i : on) put_raw(*nodes[i], values);
  }
  std::vector<std::string> keys_under(const std::string& prefix, std::size_t on = 0) {
    const auto listed = nodes[on]->api().registers().list(nodes[on]->api().heads().id_of(Threshold::space), prefix, {}, 256, std::chrono::seconds(10));
    EXPECT_TRUE(listed.finished) << listed.why;
    std::vector<std::string> out;
    for (const auto& [key, held] : listed.page.items)
      if (key.starts_with(prefix)) out.push_back(key);
    return out;
  }
  std::string A() const { return name(0); }
  std::string B() const { return name(1); }
  std::string C() const { return name(2); }
  static std::string stranger() { return std::string(32, 'z'); }

  const std::string zone = "example.net.";
  std::vector<std::vector<std::uint8_t>> zsks;
  std::set<std::string> absent;
  bool coordinating = true;
  std::uint32_t now = 2000;
  std::vector<std::string> seen;
};

// C1: a dealing of no commitments, found at the close: refused, never c.front().
TEST_F(Records, AClosingCoordinatorRefusesADealingWithNoCommitments) {
  start(1);
  const std::string n = A();
  put_raw(*nodes[0], {{"ceremony", "{id: 7, epoch: 0, t: 1, members: [" + n + "], dealers: [" + n + "], from: 0}"},
                      {"held/" + n, "{generation: 7, public: " + a_point() + ", sealed: " + sealed_hex(one_scalar, box(40).public_key) + "}"},
                      {"dkg/7/" + n, "{dealer: 1, commitments: [], r: " + a_point() + ", z: " + a_scalar() + ", shares: {}}"}});
  const auto lines = step(0);
  EXPECT_EQ(count(lines, "ceremony 7 abandoned: the dealing of " + n + " cannot be used: 0 commitments, not 1"), 1u) << shown(lines);
  EXPECT_FALSE(get("ksk")) << "a key made of no commitments";
}

// A ceremony of t 0 reaches the same close; it is refused when read.
TEST_F(Records, ACeremonyOfNoThresholdIsRefused) {
  start(1);
  const std::string n = A();
  put_raw(*nodes[0], {{"ceremony", "{id: 7, epoch: 0, t: 0, members: [" + n + "], dealers: [" + n + "], from: 0}"},
                      {"held/" + n, "{generation: 7, public: " + a_point() + ", sealed: " + sealed_hex(one_scalar, box(40).public_key) + "}"},
                      {"dkg/7/" + n, "{dealer: 1, commitments: [], r: " + a_point() + ", z: " + a_scalar() + ", shares: {}}"}});
  const auto lines = step(0);
  EXPECT_EQ(count(lines, "the ceremony cannot be used: t is 0"), 1u) << shown(lines);
  EXPECT_FALSE(get("ksk"));
  EXPECT_FALSE(get("ceremony")) << "the ceremony was not removed";
}

// The harm the count guards against: a dealer whose polynomial is of a higher
// degree than t - 1 would raise the key's real threshold. Both sides refuse
// it, the next ceremony makes the key, and two of the three then sign without
// the third.
TEST_F(Records, ADealerOfAHigherDegreeCannotRaiseTheThreshold) {
  start(3);
  pass({0});  // ceremony 1 opens, 2 of 3; a deals
  const std::vector<std::uint32_t> recipients{1, 2, 3};
  const auto dealing = manannan::frost::deal(3, 3, recipients, "manannan ceremony 1", std::nullopt);
  std::string commitments;
  for (const auto& c : dealing.commitments) commitments += (commitments.empty() ? "" : ", ") + hex_of(c);
  std::string shares;
  for (const auto& [recipient, share] : dealing.shares)
    shares += (shares.empty() ? "" : ", ") + name(recipient - 1) + ": " + sealed_hex(share, box(static_cast<std::uint8_t>(40 + recipient - 1)).public_key);
  plant({0, 1}, {{"dkg/1/" + C(), "{dealer: 3, commitments: [" + commitments + "], r: " + hex_of(dealing.proof_r) + ", z: " + hex_of(dealing.proof_z) +
                                      ", shares: {" + shares + "}}"}});
  const auto member_lines = pass({1});
  EXPECT_EQ(count(member_lines, "ceremony 1: the dealing of " + C() + " does not hold: 3 commitments, not 2"), 1u) << shown(member_lines);
  EXPECT_EQ(count(member_lines, "this node holds its share"), 0u) << shown(member_lines);
  const auto coordinator_lines = pass({0});
  EXPECT_EQ(count(coordinator_lines, "ceremony 1 abandoned: the dealing of " + C() + " cannot be used: 3 commitments, not 2"), 1u) << shown(coordinator_lines);
  // The next ceremony opens and makes the key, 2 of 3.
  bool made = false;
  for (int round = 0; round < 14 && !made; ++round) {
    pass();
    try {
      made = members[0].threshold->key().has_value();
    } catch (const std::exception&) {
    }
  }
  ASSERT_TRUE(made) << "no key after the abandoned ceremony" << shown(seen);
  EXPECT_GT(members[0].threshold->key()->generation, 1u);
  EXPECT_EQ(members[0].threshold->key()->t, 2u);
  absent = {C()};
  zsks.push_back(new_zsk());
  EXPECT_TRUE(signs()) << "two of three did not sign" << shown(seen);
}

// C2, the coordinator's side: a request whose chosen set names a stranger is
// dropped and asked again, and the next one signs.
TEST_F(Records, ARequestNamingAStrangerIsDroppedAndTheNextSigns) {
  keyed(1);
  zsks.push_back(new_zsk());
  pass();  // asked; a commits
  const auto request = get("sign/" + zone);
  ASSERT_TRUE(request);
  std::string planted = *request;
  const auto at = planted.find("set: []");
  ASSERT_NE(at, std::string::npos) << planted;
  planted.replace(at, 7, "set: [" + stranger() + "]");
  put_raw(*nodes[0], {{"sign/" + zone, planted}});
  const auto lines = pass();
  EXPECT_EQ(count(lines, "the signing request for " + zone + " cannot be used: the set names " + stranger() + ", who is no holder"), 1u) << shown(lines);
  EXPECT_TRUE(signs()) << shown(seen);
}

// C2, the member's side (threshold.cpp's second *frost_id): a set naming a
// stranger, with a commitment planted for it, is refused and no part signed.
TEST_F(Records, AMemberSignsNoPartForASetNamingAStranger) {
  keyed(1);
  zsks.push_back(new_zsk());
  pass();  // asked; a commits
  const auto request = get("sign/" + zone);
  ASSERT_TRUE(request);
  std::string planted = *request;
  const auto at = planted.find("set: []");
  ASSERT_NE(at, std::string::npos) << planted;
  planted.replace(at, 7, "set: [" + A() + ", " + stranger() + "]");
  put_raw(*nodes[0], {{"sign/" + zone, planted},
                      {"commit/" + zone + "/" + stranger(),
                       "{request: " + planted.substr(planted.find("id: ") + 4, 16) + ", hiding: " + a_point() + ", binding: " + a_point() + "}"}});
  coordinating = false;
  const auto lines = pass();
  EXPECT_EQ(count(lines, "the signing request for " + zone + " cannot be used: the set names " + stranger() + ", who is no holder"), 1u) << shown(lines);
  EXPECT_FALSE(get("part/" + zone + "/" + A())) << "a part signed for a set naming a stranger";
  coordinating = true;
  EXPECT_TRUE(signs()) << shown(seen);
}

// C3: a re-sharing whose dealers name one that holds no share of the old key.
// A dealer that does hold one reads the list to find the others' old
// identifiers: it refuses the ceremony and deals nothing, and the coordinator
// abandons it.
TEST_F(Records, AResharingNamingANonHolderAsDealerIsAbandoned) {
  start(4);
  // a, b and c make the key, 2 of 3; d is no holder.
  const auto three = [&](std::size_t) {
    Threshold::Wanted w = whole();
    w.holders = {A(), B(), C()};
    return w;
  };
  ASSERT_TRUE(run_views({0, 1, 2}, three, [&] { return members[0].threshold->key().has_value(); }));
  const std::string D = name(3);
  const std::string g = std::to_string(members[0].threshold->key()->generation);
  const std::string id = std::to_string(members[0].threshold->key()->generation + 1);
  put_raw(*nodes[0], {{"ceremony", "{id: " + id + ", epoch: " + std::to_string(lease.epoch) + ", t: 3, members: [" + A() + ", " + B() + ", " + C() + ", " + D +
                                       "], dealers: [" + A() + ", " + D + "], from: " + g + "}"}});
  coordinating = false;
  const auto member_lines = pass({0});
  EXPECT_EQ(count(member_lines, "the ceremony cannot be used: dealer " + D + " is no holder of generation " + g), 1u) << shown(member_lines);
  EXPECT_FALSE(get("dkg/" + id + "/" + A())) << "a dealing made over a stranger's identifier";
  coordinating = true;
  const auto coordinator_lines = pass({0});
  EXPECT_EQ(count(coordinator_lines, "the ceremony cannot be used: dealer " + D + " is no holder of generation " + g), 1u) << shown(coordinator_lines);
  const auto left = get("ceremony");
  EXPECT_FALSE(left && left->find("id: " + id + ",") != std::string::npos) << "the ceremony was left open";
}

// A re-sharing of another number of dealers than the old key's t is refused.
TEST_F(Records, AResharingOfAnotherNumberOfDealersIsRefused) {
  keyed(2);  // 1 of 2
  const std::string g = std::to_string(members[0].threshold->key()->generation);
  put_raw(*nodes[0], {{"ceremony", "{id: 9, epoch: " + std::to_string(lease.epoch) + ", t: 1, members: [" + A() + ", " + B() + "], dealers: [" + A() + ", " +
                                       B() + "], from: " + g + "}"}});
  const auto lines = pass({0});
  EXPECT_EQ(count(lines, "the ceremony cannot be used: 2 dealers, not the key's 1"), 1u) << shown(lines);
  EXPECT_TRUE(signs_again()) << shown(seen);
}

// An unreadable key-signing key is never replaced: dnssec is wanted and no
// ceremony is open, which is where a new key would be made; none is, no
// signature is made over it, and the record is left as it is.
TEST_F(Records, AnUnreadableKeyIsNeverReplaced) {
  keyed(1);
  const auto signed_before = get("rrsig/" + zone);
  put_raw(*nodes[0], {{"ksk", "{generation: 1, t: 1, holders: [], public: {}, group_key: " + a_point() + "}"}});
  zsks.push_back(new_zsk());
  std::vector<std::string> lines;
  for (int round = 0; round < 6; ++round) {
    const auto more = pass();
    if (round == 0) {
      EXPECT_EQ(count(more, "the key-signing key cannot be read: holders is empty; it is kept as it is, and nothing is signed with it"), 1u) << shown(more);
    }
  }
  EXPECT_FALSE(get("ceremony")) << "a ceremony opened over an unreadable key" << shown(seen);
  EXPECT_EQ(get("ksk"), "{generation: 1, t: 1, holders: [], public: {}, group_key: " + a_point() + "}") << "the key was replaced";
  EXPECT_EQ(get("rrsig/" + zone), signed_before) << "a signature over an unreadable key";
  EXPECT_FALSE(get("sign/" + zone)) << "a signing request over an unreadable key";
  EXPECT_FALSE(members[0].threshold->holds_share());
}

// A share that cannot be read is set aside, its bytes kept, never overwritten:
// the owner says so; the others sign.
TEST_F(Records, QuarantinesAnUnreadableShareInsteadOfOverwritingIt) {
  keyed(3);  // 2 of 3
  plant({2}, {{"held/" + C(), "{generation: 1, public: " + not_a_point() + ", sealed: 00}"}});
  const auto lines = pass({2});
  EXPECT_EQ(count(lines, "this node's share cannot be read, and is set aside: public is not a point"), 1u) << shown(lines);
  const auto aside = keys_under("quarantine/held/" + C() + "/", 2);
  ASSERT_EQ(aside.size(), 1u) << "nothing set aside";
  EXPECT_EQ(get(aside.front(), 2), "{generation: 1, public: " + not_a_point() + ", sealed: 00}");
  EXPECT_FALSE(get("held/" + C(), 2)) << "the unreadable share was left in place";
  EXPECT_FALSE(members[2].threshold->holds_share());
  EXPECT_TRUE(signs_again()) << shown(seen);
}

// Only a share's `previous` that cannot be read: it alone is set aside, and
// the current share stays and signs.
TEST_F(Records, AMalformedPreviousKeepsTheCurrentShare) {
  keyed(1);
  const auto current = get("held/" + A());
  ASSERT_TRUE(current);
  std::string planted = *current;
  ASSERT_EQ(planted.back(), '}');
  planted.insert(planted.size() - 1, ", previous: {generation: x}");
  put_raw(*nodes[0], {{"held/" + A(), planted}});
  const auto lines = pass();
  EXPECT_EQ(count(lines, "this node's previous share cannot be read, and is set aside: generation is not a number"), 1u) << shown(lines);
  EXPECT_EQ(get("held/" + A()), current) << "the current share was not kept as it was";
  ASSERT_EQ(keys_under("quarantine/held/" + A() + "/").size(), 1u);
  EXPECT_TRUE(members[0].threshold->holds_share());
  EXPECT_TRUE(signs_again()) << shown(seen);
}

// A share that cannot be read at the close: the coordinator waits for it, and
// its owner sets it aside and takes its share again from the open ceremony's
// dealings; the ceremony closes.
TEST_F(Records, AShareThatCannotBeReadIsWaitedFor) {
  start(3);
  pass();     // opened; all deal; c, the last, takes its share
  pass({1});  // b takes its share
  coordinating = false;
  pass({0});  // a takes its share, not coordinating
  coordinating = true;
  ASSERT_TRUE(get("held/" + A()) && get("held/" + B()) && get("held/" + C())) << shown(seen);
  plant({0, 1}, {{"held/" + B(), "plain"}});
  const auto coordinator_lines = pass({0});
  EXPECT_EQ(count(coordinator_lines, "ceremony 1 waits for the share of " + B() + ", unreadable: not a map"), 1u) << shown(coordinator_lines);
  EXPECT_FALSE(get("ksk"));
  const auto owner_lines = pass({1});
  EXPECT_EQ(count(owner_lines, "this node's share cannot be read, and is set aside: not a map"), 1u) << shown(owner_lines);
  EXPECT_EQ(count(owner_lines, "ceremony 1: this node holds its share"), 1u) << shown(owner_lines);
  pass({0});
  ASSERT_TRUE(get("ksk")) << shown(seen);
  zsks.push_back(new_zsk());
  EXPECT_TRUE(signs()) << shown(seen);
}

// A sealing key that cannot be read: no dealing is made to its node, sealed to
// nothing; the dealer says why, once; the owner writes its key again, and the
// ceremony goes on to make the key, which signs.
TEST_F(Records, AnUnreadableSealingKeyIsWrittenAgainByItsOwner) {
  start(2);
  plant({0, 1}, {{"box/" + B(), "zz"}});
  const auto dealer_lines = pass({0});  // ceremony 1 opens, 1 of 2; a cannot seal to b
  EXPECT_EQ(count(dealer_lines, "ceremony 1: the sealing key of " + B() + " cannot be used: not 32 octets in hex"), 1u) << shown(dealer_lines);
  EXPECT_FALSE(get("dkg/1/" + A())) << "a dealing made with no key to seal to " + B();
  const auto owner_lines = pass({1});
  EXPECT_EQ(count(owner_lines, "this node's sealing key cannot be read, and is written again: not 32 octets in hex"), 1u) << shown(owner_lines);
  EXPECT_EQ(get("box/" + B(), 1), hex_of(box(41).public_key));
  zsks.push_back(new_zsk());
  EXPECT_TRUE(signs()) << shown(seen);
}

// A commitment made again after its part was signed: the part, made from the
// nonces now discarded, goes with the old commitment in the same write, so it
// is never paired with the new one; no aggregate ever fails for it.
TEST_F(Records, APartFromNoncesSinceReplacedIsNotCounted) {
  keyed(1);
  zsks.push_back(new_zsk());
  pass();  // asked; a commits
  pass();  // chosen; a signs its part
  ASSERT_TRUE(get("part/" + zone + "/" + A())) << shown(seen);
  put_raw(*nodes[0], {{"commit/" + zone + "/" + A(), "plain"}});
  const auto lines = pass();
  EXPECT_EQ(count(lines, "this node's commitment for " + zone + " cannot be read, and is made again: not a map"), 1u) << shown(lines);
  EXPECT_FALSE(get("part/" + zone + "/" + A())) << "a part from discarded nonces left beside the new commitment";
  EXPECT_TRUE(signs()) << shown(seen);
  EXPECT_EQ(count(seen, "did not hold"), 0u) << shown(seen);
}

// A dealer that keeps dealing badly abandons each ceremony, and each next one
// opens: a known limit, said once a pass.
TEST_F(Records, TheNextCeremonyOpensAfterAnAbandonedOne) {
  start(1);
  pass();  // ceremony 1 opened; a dealt
  put_raw(*nodes[0], {{"dkg/1/" + A(), "plain"}});
  auto lines = pass();
  EXPECT_EQ(count(lines, "ceremony 1 abandoned: the dealing of " + A() + " cannot be used: not a map"), 1u) << shown(lines);
  lines = pass();
  EXPECT_EQ(count(lines, "opened: 1 of 1, a new key"), 1u) << shown(lines);
}

// A ceremony id, an abandoned id and a dealing's id at the largest 64-bit
// integer: each is refused or passed over, and the next ceremony is 1, not a
// wrap to 0.
TEST_F(Records, ACeremonyIdAtTheLargestIntegerNeverWrapsTheNext) {
  start(1);
  const std::string largest = "18446744073709551615";
  put_raw(*nodes[0], {{"ceremony", "{id: " + largest + ", epoch: 0, t: 1, members: [" + A() + "], dealers: [" + A() + "], from: 0}"},
                      {"abandoned", largest},
                      {"dkg/" + largest + "/" + A(), "plain"}});
  auto lines = pass();
  EXPECT_EQ(count(lines, "the ceremony cannot be used: id is out of range"), 1u) << shown(lines);
  lines = pass();
  EXPECT_EQ(count(lines, "opened: 1 of 1, a new key"), 1u) << shown(lines);
  const auto opened = get("ceremony");
  ASSERT_TRUE(opened);
  const auto read = manannan::daemon::read_ceremony(*opened);
  ASSERT_TRUE(read.value) << read.why;
  EXPECT_EQ(read.value->id, 1u) << *opened;
}

// One bad record of each kind at once: the DNSKEY set is still signed.
TEST_F(Records, OneBadRecordOfEachKindNeverStopsDnskeySigning) {
  keyed(3);
  put_raw(*nodes[0], {{"ceremony", "plain"},
                      {"dkg/9/" + C(), "plain"},
                      {"held/" + C(), "plain"},
                      {"commit/" + zone + "/" + C(), "plain"},
                      {"part/" + zone + "/" + B(), "plain"},
                      {"sign/" + zone, "plain"},
                      {"rrsig/" + zone, "plain"},
                      {"box/" + stranger(), "zz"}});
  EXPECT_TRUE(signs_again()) << shown(seen);
}

// ---- One bad record at a time, by kind: refused with its reason, said once, and signing goes on ----

struct Planted {
  std::string name;     // the test's name
  std::string where;    // the register: ceremony, dkg, held, sign, commit, part, rrsig, box
  std::string value;    // with A, B, P (a point), S (a scalar), Z (a stranger), ZONE and EPOCH filled in
  std::string said;     // the line, filled in alike
  bool member = false;  // seen by a member's step, the coordinator not stepping
};

std::string fill(std::string text, const std::map<std::string, std::string>& with) {
  for (const auto& [from, to] : with)
    for (auto at = text.find(from); at != std::string::npos; at = text.find(from, at + to.size())) text.replace(at, from.size(), to);
  return text;
}

class OneBadRecord : public Records, public ::testing::WithParamInterface<Planted> {};

TEST_P(OneBadRecord, IsRefusedAndSigningGoesOn) {
  const auto& planted = GetParam();
  keyed(1);
  zsks.push_back(new_zsk());
  const std::map<std::string, std::string> with{{"{A}", A()},           {"{Z}", stranger()}, {"{P}", a_point()},
                                                {"{S}", a_scalar()},    {"{ZONE}", zone},    {"{EPOCH}", std::to_string(lease.epoch)},
                                                {"{NP}", not_a_point()}};
  std::string where = planted.where;
  if (where == "dkg") where = "dkg/2/" + A();
  if (where == "held") where = "held/" + A();
  if (where == "sign" || where == "rrsig") where += "/" + zone;
  if (where == "commit" || where == "part") where += "/" + zone + "/" + A();
  if (where == "box") where = "box/" + stranger();
  put_raw(*nodes[0], {{where, fill(planted.value, with)}});
  coordinating = !planted.member;
  pass();
  coordinating = true;
  EXPECT_TRUE(signs()) << shown(seen);
  // Said once it is read, and never twice in one pass.
  const auto said = fill(planted.said, with);
  EXPECT_GE(count(seen, said), 1u) << planted.where << ": " << fill(planted.value, with) << shown(seen);
  for (const auto& lines : passes) EXPECT_LE(count(lines, said), 1u) << shown(lines);
}

INSTANTIATE_TEST_SUITE_P(
    ByKind, OneBadRecord,
    ::testing::Values(
        Planted{"NotYaml", "ceremony", "{id: [", "the ceremony cannot be used: not YAML"},
        Planted{"NotAMap", "ceremony", "plain", "the ceremony cannot be used: not a map"},
        Planted{"SignNotAMap", "sign", "plain", "the signing request for {ZONE} cannot be used: not a map"},
        Planted{"SignMemberSide", "sign", "plain", "the signing request for {ZONE} cannot be used: not a map", true},
        Planted{"SignStalledOverflow", "sign",
                "{id: 0123456789abcdef, epoch: {EPOCH}, generation: 1, dnskeys: [{P}], inception: 1000, expiration: 2000, ttl: 3600, set: [{A}], asked: "
                "4294967295}",
                "the signing request for {ZONE} cannot be used: dnskey 1 is not a DNSKEY"},
        Planted{"CommitNotAMap", "commit", "plain", "this node's commitment for {ZONE} cannot be read, and is made again: not a map"},
        Planted{"PartNotAMap", "part", "plain", "the part of {A} for {ZONE} cannot be used: not a map"},
        Planted{"SignedSetNotAMap", "rrsig", "plain", "the signed DNSKEY set of {ZONE} cannot be used: not a map"},
        Planted{"SignedSetShortRrsig", "rrsig", "{dnskeys: [{P}], rrsig: abcd, expiration: 5}",
                "the signed DNSKEY set of {ZONE} cannot be used: dnskey 1 is not a DNSKEY"},
        Planted{"NoId", "ceremony", "{epoch: 0, t: 1, members: [{A}], dealers: [{A}], from: 0}", "the ceremony cannot be used: no id"},
        Planted{"NoEpoch", "ceremony", "{id: 2, t: 1, members: [{A}], dealers: [{A}], from: 0}", "the ceremony cannot be used: no epoch"},
        Planted{"NoT", "ceremony", "{id: 2, epoch: 0, members: [{A}], dealers: [{A}], from: 0}", "the ceremony cannot be used: no t"},
        Planted{"NoMembers", "ceremony", "{id: 2, epoch: 0, t: 1, dealers: [{A}], from: 0}", "the ceremony cannot be used: no members"},
        Planted{"NoDealers", "ceremony", "{id: 2, epoch: 0, t: 1, members: [{A}], from: 0}", "the ceremony cannot be used: no dealers"},
        Planted{"NoFrom", "ceremony", "{id: 2, epoch: 0, t: 1, members: [{A}], dealers: [{A}]}", "the ceremony cannot be used: no from"},
        Planted{"IdZero", "ceremony", "{id: 0, epoch: 0, t: 1, members: [{A}], dealers: [{A}], from: 0}", "the ceremony cannot be used: id is 0"},
        Planted{"TNotANumber", "ceremony", "{id: 2, epoch: 0, t: x, members: [{A}], dealers: [{A}], from: 0}",
                "the ceremony cannot be used: t is not a number"},
        Planted{"TNegative", "ceremony", "{id: 2, epoch: 0, t: -1, members: [{A}], dealers: [{A}], from: 0}", "the ceremony cannot be used: t is not a number"},
        Planted{"TPlus", "ceremony", "{id: 2, epoch: 0, t: +1, members: [{A}], dealers: [{A}], from: 0}", "the ceremony cannot be used: t is not a number"},
        Planted{"TLeadingZero", "ceremony", "{id: 2, epoch: 0, t: 01, members: [{A}], dealers: [{A}], from: 0}",
                "the ceremony cannot be used: t is not a number"},
        Planted{"TSpaced", "ceremony", "{id: 2, epoch: 0, t: ' 1', members: [{A}], dealers: [{A}], from: 0}", "the ceremony cannot be used: t is not a number"},
        Planted{"TOverflow", "ceremony", "{id: 2, epoch: 0, t: 4294967296, members: [{A}], dealers: [{A}], from: 0}",
                "the ceremony cannot be used: t is not a number"},
        Planted{"TZero", "ceremony", "{id: 2, epoch: 0, t: 0, members: [{A}], dealers: [{A}], from: 0}", "the ceremony cannot be used: t is 0"},
        Planted{"TAboveMembers", "ceremony", "{id: 2, epoch: 0, t: 2, members: [{A}], dealers: [{A}], from: 0}",
                "the ceremony cannot be used: t is 2, above the 1 members"},
        Planted{"MembersNotAList", "ceremony", "{id: 2, epoch: 0, t: 1, members: {A}, dealers: [{A}], from: 0}",
                "the ceremony cannot be used: members is not a list of names"},
        Planted{"MembersEmpty", "ceremony", "{id: 2, epoch: 0, t: 1, members: [], dealers: [{A}], from: 0}", "the ceremony cannot be used: members is empty"},
        Planted{"MemberTwice", "ceremony", "{id: 2, epoch: 0, t: 1, members: [{A}, {A}], dealers: [{A}], from: 0}",
                "the ceremony cannot be used: members names {A} twice"},
        Planted{"DealersEmpty", "ceremony", "{id: 2, epoch: 0, t: 1, members: [{A}], dealers: [], from: 0}", "the ceremony cannot be used: dealers is empty"},
        Planted{"DealerNoMember", "ceremony", "{id: 2, epoch: 0, t: 1, members: [{A}], dealers: [{Z}], from: 0}",
                "the ceremony cannot be used: dealer {Z} is no member"},
        Planted{"FromAnotherGeneration", "ceremony", "{id: 6, epoch: 0, t: 1, members: [{A}], dealers: [{A}], from: 5}",
                "the ceremony cannot be used: from is 5, not the key's generation 1"},
        Planted{"MemberNameTooLong", "ceremony", "{id: 2, epoch: 0, t: 1, members: [{A}, " + std::string(256, 'n') + "], dealers: [{A}], from: 0}",
                "the ceremony cannot be used: a name is longer than 255 octets"},
        Planted{"MemberSideNotAMap", "ceremony", "plain", "the ceremony cannot be used: not a map", true},
        Planted{"MemberSideTZero", "ceremony", "{id: 2, epoch: {EPOCH}, t: 0, members: [{A}], dealers: [{A}], from: 1}", "the ceremony cannot be used: t is 0",
                true}),
    [](const ::testing::TestParamInfo<Planted>& planted) { return planted.param.name; });

}  // namespace
