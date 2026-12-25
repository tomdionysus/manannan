//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// How a node comes to say it journals zone changes, over parts the test
// answers for: each step tried again until it is done, why it is not said
// once, and nothing done once it is stopped.
#include <gtest/gtest.h>

#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "manannan/daemon/journal_start.h"

namespace {
using manannan::daemon::JournalStart;

// The parts, each call kept until the test answers it.
struct Fakes {
  bool ready = false;
  bool unfounded = false;
  std::vector<JournalStart::Done> recovers, founds;
  std::vector<std::function<void()>> timers;
  std::vector<std::chrono::milliseconds> delays;
  std::vector<std::string> info, warn;
  int adverts = 0;

  std::shared_ptr<JournalStart> start(bool founder) {
    JournalStart::Parts parts;
    parts.ready = [this] { return ready; };
    parts.recover = [this](JournalStart::Done done) { recovers.push_back(std::move(done)); };
    parts.unfounded = [this] { return unfounded; };
    if (founder) parts.found = [this](JournalStart::Done done) { founds.push_back(std::move(done)); };
    parts.advertise = [this] { ++adverts; };
    parts.after = [this](std::chrono::milliseconds delay, std::function<void()> task) {
      delays.push_back(delay);
      timers.push_back(std::move(task));
    };
    parts.info = [this](const std::string& line) { info.push_back(line); };
    parts.warn = [this](const std::string& line) { warn.push_back(line); };
    return std::make_shared<JournalStart>(std::move(parts));
  }
};

TEST(JournalStart, TriesEachStepUntilItIsDoneThenSaysTheNodeJournals) {
  Fakes fakes;
  const auto start = fakes.start(true);
  EXPECT_EQ(start->off(), "the zone serials' agreement is starting");
  start->begin();
  ASSERT_EQ(fakes.recovers.size(), 1u);
  fakes.recovers[0]("nobody answered");
  EXPECT_EQ(start->off(), "this node's store of the zone serials' agreement has not caught up from the other members: nobody answered");
  ASSERT_EQ(fakes.timers.size(), 1u);
  EXPECT_EQ(fakes.delays[0], JournalStart::pause);
  // The same reason again is not said again.
  fakes.timers[0]();
  ASSERT_EQ(fakes.recovers.size(), 2u);
  fakes.recovers[1]("nobody answered");
  EXPECT_EQ(fakes.warn.size(), 1u);
  // Caught up, by its answer, and still not to be voted from: the store's own fault.
  ASSERT_EQ(fakes.timers.size(), 2u);
  fakes.timers[1]();
  ASSERT_EQ(fakes.recovers.size(), 3u);
  fakes.recovers[2]("");
  EXPECT_EQ(start->off(), "this node's store of the zone serials' agreement does not keep what it is given; its log says why");
  EXPECT_TRUE(fakes.founds.empty());
  // Caught up: the space is founded next, and that is tried again without another recovery.
  ASSERT_EQ(fakes.timers.size(), 3u);
  fakes.timers[2]();
  ASSERT_EQ(fakes.recovers.size(), 4u);
  fakes.ready = true;
  fakes.recovers[3]("");
  ASSERT_EQ(fakes.founds.size(), 1u);
  fakes.founds[0]("no quorum");
  EXPECT_EQ(start->off(), "the zone serials' agreement is not founded: no quorum");
  EXPECT_EQ(fakes.adverts, 0);
  ASSERT_EQ(fakes.timers.size(), 4u);
  fakes.timers[3]();
  ASSERT_EQ(fakes.founds.size(), 2u);
  fakes.founds[1]("");
  EXPECT_EQ(fakes.recovers.size(), 4u);
  EXPECT_EQ(fakes.adverts, 1);
  EXPECT_EQ(start->off(), "");
  EXPECT_EQ(fakes.info, std::vector<std::string>{"zone changes are journalled under the serials the cluster agrees on"});
  EXPECT_EQ(fakes.warn.size(), 3u);
  EXPECT_EQ(fakes.timers.size(), 4u);
}

// Decision 157: a space new on nodes that already exist waits for the operator,
// says which act founds it, and goes on by itself once that is done.
TEST(JournalStart, SaysThatTheSpaceWaitsToBeFoundedAndByWhichAct) {
  Fakes fakes;
  const auto start = fakes.start(true);
  start->begin();
  ASSERT_EQ(fakes.recovers.size(), 1u);
  fakes.recovers[0]("nobody answered");
  EXPECT_FALSE(start->waits_to_be_founded());
  fakes.unfounded = true;
  ASSERT_EQ(fakes.timers.size(), 1u);
  fakes.timers[0]();
  ASSERT_EQ(fakes.recovers.size(), 2u);
  fakes.recovers[1]("nothing to recover from");
  EXPECT_TRUE(start->waits_to_be_founded());
  EXPECT_NE(start->off().find("waits to be founded"), std::string::npos) << start->off();
  EXPECT_NE(start->off().find("POST /api/v1/journal/found"), std::string::npos) << start->off();
  EXPECT_EQ(fakes.adverts, 0);
  fakes.unfounded = false;
  fakes.ready = true;
  ASSERT_EQ(fakes.timers.size(), 2u);
  fakes.timers[1]();
  ASSERT_EQ(fakes.founds.size(), 1u);
  fakes.founds[0]("");
  EXPECT_FALSE(start->waits_to_be_founded());
  EXPECT_EQ(start->off(), "");
  EXPECT_EQ(fakes.adverts, 1);
}

TEST(JournalStart, LeavesTheFoundingToTheMembersOfTheGenesisSet) {
  Fakes fakes;
  fakes.ready = true;
  const auto start = fakes.start(false);
  start->begin();
  EXPECT_EQ(fakes.adverts, 1);
  EXPECT_EQ(start->off(), "");
  EXPECT_TRUE(fakes.recovers.empty());
  EXPECT_TRUE(fakes.warn.empty());
}

TEST(JournalStart, SaysSoWhenTheStoreStopsVotingAfterwards) {
  Fakes fakes;
  fakes.ready = true;
  const auto start = fakes.start(false);
  start->begin();
  EXPECT_EQ(start->off(), "");
  fakes.ready = false;
  EXPECT_EQ(start->off(), "this node's store of the zone serials' agreement does not vote now; its log says why");
  fakes.ready = true;
  EXPECT_EQ(start->off(), "");
}

TEST(JournalStart, DoesNothingOnceStoppedOrGone) {
  Fakes answered, timed, gone;
  const auto first = answered.start(true);
  first->begin();
  first->stop();
  ASSERT_EQ(answered.recovers.size(), 1u);
  answered.ready = true;
  answered.recovers[0]("");
  EXPECT_TRUE(answered.founds.empty());
  EXPECT_EQ(answered.adverts, 0);

  const auto second = timed.start(true);
  second->begin();
  ASSERT_EQ(timed.recovers.size(), 1u);
  timed.recovers[0]("nobody answered");
  second->stop();
  ASSERT_EQ(timed.timers.size(), 1u);
  timed.timers[0]();
  EXPECT_EQ(timed.recovers.size(), 1u);

  auto third = gone.start(true);
  third->begin();
  ASSERT_EQ(gone.recovers.size(), 1u);
  gone.recovers[0]("nobody answered");
  third.reset();
  gone.recovers[0]("");
  ASSERT_EQ(gone.timers.size(), 1u);
  gone.timers[0]();
  EXPECT_EQ(gone.recovers.size(), 1u);
  EXPECT_EQ(gone.warn.size(), 1u);
}
}  // namespace
