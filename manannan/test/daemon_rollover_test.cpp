//
// Manannan - plugin-based dynamic DNS updater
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
using manannan::daemon::roll;
using manannan::daemon::RolloverState;
using manannan::daemon::RolloverTimes;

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
  EXPECT_FALSE(roll(RolloverState{0, 100, 1095, 0}, 1100, true, times).advanced);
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
  auto step = roll(RolloverState{3, 100, 200, 0}, 900, false, times);
  EXPECT_EQ(step.state.next_in_set, 0);
  step = roll(step.state, 1500, true, times);
  EXPECT_FALSE(step.advanced);  // just seen again: the wait starts over
  EXPECT_TRUE(roll(step.state, 1520, true, times).advanced);
}

TEST(Rollover, EncodesItsStateAndBack) {
  const RolloverState state{4, 1700000000, 1700000100, 1700000200};
  const RolloverState back = decode_rollover(encode_rollover(state));
  EXPECT_EQ(back.generation, 4u);
  EXPECT_EQ(back.since, 1700000000);
  EXPECT_EQ(back.next_in_set, 1700000100);
  EXPECT_EQ(back.old_until, 1700000200);
  EXPECT_THROW(decode_rollover("[1, 2]"), std::runtime_error);
  EXPECT_THROW(decode_rollover("{generation: x}"), std::runtime_error);
}

}  // namespace
