//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// A zone-signing key rollover by pre-publication (RFC 7583 3.2.1): the next
// key published from the start; the switch only once the period is over
// and the next key has been in the signed DNSKEY sets for twice the TTL;
// the old key published until its signatures can no longer be cached.

#include <gtest/gtest.h>

#include <stdexcept>
#include <vector>

#include "manannan/daemon/rollover.h"

namespace {
using manannan::daemon::decode_rollover;
using manannan::daemon::encode_rollover;
using manannan::daemon::resume;
using manannan::daemon::roll;
using manannan::daemon::RolloverKeeping;
using manannan::daemon::RolloverState;
using manannan::daemon::RolloverTimes;
using manannan::daemon::take_up;
using manannan::daemon::turn;

const RolloverTimes times{.period = 1000, .ttl = 10, .retire = 50};

TEST(Rollover, PrePublishesSwitchesAndRetiresRfc7583Section3_2_1) {
  // The first step begins generation 0 and publishes the next key beside it.
  auto step = roll({}, 100, false, times);
  EXPECT_FALSE(step.advanced);
  EXPECT_EQ(step.state.since, 100);
  EXPECT_EQ(step.publish, (std::vector<std::uint64_t>{0, 1}));

  // The next key enters the signed sets; the period is not over: no switch.
  step = roll(step.state, 500, true, times);
  EXPECT_EQ(step.state.next_in_set, 500);
  EXPECT_FALSE(step.advanced);
  // Over the period, but the next key not yet in the sets for twice the TTL.
  step = roll(step.state, 1100, true, times);
  EXPECT_FALSE(roll(RolloverState{0, 100, 1095, 0, std::nullopt}, 1100, true, times).advanced);
  // Both: the switch, the old key kept until it retires.
  EXPECT_TRUE(step.advanced);
  EXPECT_EQ(step.state.generation, 1u);
  EXPECT_EQ(step.state.since, 1100);
  EXPECT_EQ(step.state.next_in_set, 0);
  EXPECT_EQ(step.publish, (std::vector<std::uint64_t>{1, 2, 0}));
  // Until the retire time the old key stays; then it goes.
  EXPECT_EQ(roll(step.state, 1149, false, times).publish, (std::vector<std::uint64_t>{1, 2, 0}));
  EXPECT_EQ(roll(step.state, 1150, false, times).publish, (std::vector<std::uint64_t>{1, 2}));
}

TEST(Rollover, WaitsAgainWhenASetLosesTheNextKey) {
  auto step = roll(RolloverState{3, 100, 200, 0, std::nullopt}, 900, false, times);
  EXPECT_EQ(step.state.next_in_set, 0);
  step = roll(step.state, 1500, true, times);
  EXPECT_FALSE(step.advanced);  // just seen again: the wait starts over
  EXPECT_TRUE(roll(step.state, 1520, true, times).advanced);
}

TEST(Rollover, KeepsTheSha384BoundaryAcrossASwitch) {
  const RolloverState state{5, 100, 200, 0, 7};
  const auto step = roll(state, 1500, true, times);
  ASSERT_TRUE(step.advanced);
  EXPECT_EQ(step.state.generation, 6u);
  EXPECT_EQ(step.state.sha384_from, std::optional<std::uint64_t>(7));
}

// A switch is saved before the sealed counter moves, so either may be all that landed.
TEST(Rollover, TakesUpASwitchWhoseCounterDidNotMove) {
  const RolloverState saved{5, 1000, 0, 1050, 0};
  const auto state = resume(saved, 4, 1010, times);
  EXPECT_EQ(state.generation, 5u);
  EXPECT_EQ(state.old_until, 1050);
  EXPECT_EQ(roll(state, 1010, false, times).publish, (std::vector<std::uint64_t>{5, 6, 4}));
}

TEST(Rollover, KeepsTheOldKeyWhenTheSwitchWasNotSaved) {
  // The counter is at 5 and the state still generation 4's: the old key stays
  // for the whole retire time, and the new one's period begins now.
  const RolloverState saved{4, 100, 200, 0, 0};
  const auto state = resume(saved, 5, 1000, times);
  EXPECT_EQ(state.generation, 5u);
  EXPECT_EQ(state.since, 1000);
  EXPECT_EQ(state.next_in_set, 0);
  EXPECT_EQ(state.old_until, 1000 + times.retire);
  EXPECT_EQ(roll(state, 1000, false, times).publish, (std::vector<std::uint64_t>{5, 6, 4}));
}

TEST(Rollover, TakesUpWhatItKept) {
  const RolloverState saved{4, 100, 200, 150, 2};
  EXPECT_EQ(encode_rollover(resume(saved, 4, 1000, times)), encode_rollover(saved));
  // 0.5's state: its current and next keys keep their derivation.
  EXPECT_EQ(resume(RolloverState{4, 100, 200, 150, std::nullopt}, 4, 1000, times).sha384_from, 6u);
  // None kept: every key is new.
  const auto fresh = resume(std::nullopt, 0, 1000, times);
  EXPECT_EQ(fresh.generation, 0u);
  EXPECT_EQ(fresh.sha384_from, 0u);
}

// What a node keeps, either part refused when told to. The counter moves only
// when its write is durable, as Dannan 0.15's does, so a restart finds the same.
struct Kept {
  std::optional<std::string> state;
  std::uint64_t counter = 0;
  bool refuse_state = false;
  bool refuse_counter = false;

  RolloverKeeping keeping() {
    return {[this] { return state; },
            [this](const std::string& value) {
              if (refuse_state) throw std::runtime_error("the store refused");
              state = value;
            },
            [this] { return counter; },
            [this](std::uint64_t generation) {
              if (refuse_counter) throw std::runtime_error("the disk refused");
              counter = generation;
            }};
  }
};

// Generation 4, its period over at 1100 and the next key long in the sets.
Kept due() { return {encode_rollover(RolloverState{4, 100, 200, 0, 0}), 4}; }

TEST(Rollover, ChangesNothingWhenTheStateIsRefused) {
  Kept node = due();
  const auto before = node.state;
  node.refuse_state = true;
  EXPECT_THROW(turn(node.keeping(), take_up(node.keeping(), 1100, times), 1100, true, times), std::runtime_error);
  EXPECT_EQ(node.state, before);
  EXPECT_EQ(node.counter, 4u);
  // Taken at the next step: one switch, the old key published.
  node.refuse_state = false;
  const auto step = turn(node.keeping(), take_up(node.keeping(), 1110, times), 1110, true, times);
  EXPECT_TRUE(step.advanced);
  EXPECT_EQ(step.publish, (std::vector<std::uint64_t>{5, 6, 4}));
  EXPECT_EQ(node.counter, 5u);
}

TEST(Rollover, GoesOnWhenTheCounterIsRefusedAfterTheStateWasSaved) {
  Kept node = due();
  node.refuse_counter = true;
  EXPECT_THROW(turn(node.keeping(), take_up(node.keeping(), 1100, times), 1100, true, times), std::runtime_error);
  EXPECT_EQ(node.counter, 4u);
  // The next step, or the first after a crash between the two, writes it: generation 5 signs, 4 is still published.
  node.refuse_counter = false;
  auto step = turn(node.keeping(), take_up(node.keeping(), 1110, times), 1110, true, times);
  EXPECT_EQ(step.state.generation, 5u);
  EXPECT_EQ(step.state.since, 1100);
  EXPECT_EQ(step.publish, (std::vector<std::uint64_t>{5, 6, 4}));
  EXPECT_EQ(node.counter, 5u);
  // A restart takes up the same key, and nothing rolls again.
  step = turn(node.keeping(), take_up(node.keeping(), 1120, times), 1120, true, times);
  EXPECT_EQ(step.state.generation, 5u);
  EXPECT_EQ(step.state.since, 1100);
  EXPECT_EQ(step.publish, (std::vector<std::uint64_t>{5, 6, 4}));
}

// Generation 4 signs for as long as the counter is refused, so it is kept the
// retire time from when it stops, not from when the switch was saved.
TEST(Rollover, KeepsTheOldKeyAfterACounterLongRefused) {
  Kept node = due();
  node.refuse_counter = true;
  EXPECT_THROW(turn(node.keeping(), take_up(node.keeping(), 1100, times), 1100, true, times), std::runtime_error);
  // Not saved again at each step, only once a TTL has gone; the step at 1105 saves when the next key was first in the sets.
  EXPECT_THROW(turn(node.keeping(), take_up(node.keeping(), 1105, times), 1105, true, times), std::runtime_error);
  const auto seen = node.state;
  EXPECT_THROW(turn(node.keeping(), take_up(node.keeping(), 1108, times), 1108, true, times), std::runtime_error);
  EXPECT_EQ(node.state, seen);
  EXPECT_THROW(turn(node.keeping(), take_up(node.keeping(), 1200, times), 1200, true, times), std::runtime_error);
  node.refuse_counter = false;
  const auto step = turn(node.keeping(), take_up(node.keeping(), 1300, times), 1300, true, times);
  EXPECT_EQ(step.state.generation, 5u);
  EXPECT_EQ(step.state.old_until, 1350);
  EXPECT_EQ(step.publish, (std::vector<std::uint64_t>{5, 6, 4}));
}

// What 0.5.x left when its counter's write failed: the counter read as moved,
// so its next step saved the new generation beside the old one's times.
TEST(Rollover, TakesUpA05SwitchWhoseCounterWasLostAndDoesNotRollAgainEarly) {
  Kept node{"{generation: 5, since: 100, next_in_set: 0, old_until: 0}", 4};
  auto step = turn(node.keeping(), take_up(node.keeping(), 1110, times), 1110, true, times);
  EXPECT_EQ(step.state.generation, 5u);
  EXPECT_EQ(step.state.since, 1110);
  EXPECT_EQ(step.state.sha384_from, 7u);
  EXPECT_EQ(step.publish, (std::vector<std::uint64_t>{5, 6, 4}));
  EXPECT_EQ(node.counter, 5u);
  EXPECT_FALSE(turn(node.keeping(), take_up(node.keeping(), 2109, times), 2109, true, times).advanced);
  EXPECT_TRUE(turn(node.keeping(), take_up(node.keeping(), 2110, times), 2110, true, times).advanced);
}

// What 0.5.x left when its save was lost: it moved the counter first, and its
// state names no SHA-384 boundary.
TEST(Rollover, TakesUpA05SwitchWhoseStateWasLostAndDoesNotRollAgainEarly) {
  Kept node{"{generation: 4, since: 100, next_in_set: 200, old_until: 0}", 5};
  auto state = take_up(node.keeping(), 1110, times);
  EXPECT_EQ(state.sha384_from, 7u);  // 0.5 published 5 and 6 under HKDF-SHA256
  auto step = turn(node.keeping(), state, 1110, true, times);
  EXPECT_FALSE(step.advanced);
  EXPECT_EQ(step.state.generation, 5u);
  EXPECT_EQ(step.publish, (std::vector<std::uint64_t>{5, 6, 4}));
  // Generation 5 signs for its whole period from now.
  step = turn(node.keeping(), take_up(node.keeping(), 2109, times), 2109, true, times);
  EXPECT_FALSE(step.advanced);
  EXPECT_EQ(step.publish, (std::vector<std::uint64_t>{5, 6}));
  step = turn(node.keeping(), take_up(node.keeping(), 2110, times), 2110, true, times);
  EXPECT_TRUE(step.advanced);
  EXPECT_EQ(step.state.generation, 6u);
  EXPECT_EQ(step.state.sha384_from, 7u);
}

// A 0.5.x state with both halves in place goes on as it was.
TEST(Rollover, TakesUpAWhole05State) {
  Kept node{"{generation: 5, since: 1100, next_in_set: 0, old_until: 1150}", 5};
  const auto step = turn(node.keeping(), take_up(node.keeping(), 1110, times), 1110, true, times);
  EXPECT_FALSE(step.advanced);
  EXPECT_EQ(step.state.since, 1100);
  EXPECT_EQ(step.state.old_until, 1150);
  EXPECT_EQ(step.state.sha384_from, 7u);
  EXPECT_EQ(step.publish, (std::vector<std::uint64_t>{5, 6, 4}));
}

TEST(Rollover, EncodesItsStateAndBack) {
  const RolloverState state{4, 1700000000, 1700000100, 1700000200, std::nullopt};
  const RolloverState back = decode_rollover(encode_rollover(state));
  EXPECT_EQ(back.generation, 4u);
  EXPECT_EQ(back.since, 1700000000);
  EXPECT_EQ(back.next_in_set, 1700000100);
  EXPECT_EQ(back.old_until, 1700000200);
  EXPECT_FALSE(back.sha384_from);  // a state 0.5 kept names none
  EXPECT_FALSE(decode_rollover("{generation: 4, since: 1, next_in_set: 0, old_until: 0}").sha384_from);
  RolloverState moved = state;
  moved.sha384_from = 6;
  EXPECT_EQ(decode_rollover(encode_rollover(moved)).sha384_from, std::optional<std::uint64_t>(6));
  EXPECT_THROW(decode_rollover("[1, 2]"), std::runtime_error);
  EXPECT_THROW(decode_rollover("{generation: x}"), std::runtime_error);
}

}  // namespace
