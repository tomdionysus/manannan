//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The operator's founding of the serials' space, over an act the test answers.
#include <gtest/gtest.h>

#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "manannan/daemon/serials_founding.h"

namespace {
using manannan::daemon::SerialsFounding;
using Outcome = SerialsFounding::Member::Outcome;

struct Fakes {
  std::vector<std::function<void(const SerialsFounding::Answer&)>> acts;
  std::vector<std::string> info, warn;
  bool fails = false;

  std::shared_ptr<SerialsFounding> founding() {
    SerialsFounding::Parts parts;
    parts.act = [this](std::function<void(const SerialsFounding::Answer&)> done) {
      if (fails) throw std::runtime_error("no executor");
      acts.push_back(std::move(done));
    };
    parts.info = [this](const std::string& line) { info.push_back(line); };
    parts.warn = [this](const std::string& line) { warn.push_back(line); };
    return std::make_shared<SerialsFounding>(std::move(parts));
  }
};

TEST(SerialsFounding, RunsOneActAtATimeAndKeepsItsAnswer) {
  Fakes fakes;
  const auto founding = fakes.founding();
  EXPECT_FALSE(founding->state().running);
  EXPECT_FALSE(founding->state().last);
  founding->begin();
  EXPECT_TRUE(founding->state().running);
  try {
    founding->begin();
    ADD_FAILURE() << "a second act began";
  } catch (const SerialsFounding::Refused& refused) {
    EXPECT_EQ(refused.code, "founding");
  }
  ASSERT_EQ(fakes.acts.size(), 1u);
  // Held: the member that holds it is named, and the act may be asked for again.
  fakes.acts[0]({"not every member allows it", {{"aa", Outcome::already_founded}, {"bb", Outcome::held, "it did not answer"}}});
  auto state = founding->state();
  EXPECT_FALSE(state.running);
  ASSERT_TRUE(state.last);
  EXPECT_EQ(state.last->members.size(), 2u);
  EXPECT_EQ(fakes.warn, std::vector<std::string>{"the zone serials' space is not founded: not every member allows it; held by bb: it did not answer"});
  founding->begin();
  // While it runs the last answer is still there to read.
  EXPECT_TRUE(founding->state().running);
  EXPECT_TRUE(founding->state().last);
  ASSERT_EQ(fakes.acts.size(), 2u);
  fakes.acts[1]({"", {{"aa", Outcome::already_founded}, {"bb", Outcome::opened}}});
  state = founding->state();
  EXPECT_FALSE(state.running);
  ASSERT_TRUE(state.last);
  EXPECT_EQ(state.last->why, "");
  EXPECT_EQ(fakes.info.back(), "the zone serials' space is founded");
  EXPECT_EQ(fakes.warn.size(), 1u);
}

TEST(SerialsFounding, MayBeAskedForAgainWhenTheActCouldNotBegin) {
  Fakes fakes;
  const auto founding = fakes.founding();
  fakes.fails = true;
  EXPECT_THROW(founding->begin(), std::runtime_error);
  EXPECT_FALSE(founding->state().running);
  fakes.fails = false;
  founding->begin();
  EXPECT_EQ(fakes.acts.size(), 1u);
}

TEST(SerialsFounding, TakesNoAnswerOnceStoppedOrGone) {
  Fakes fakes;
  auto founding = fakes.founding();
  founding->begin();
  founding->stop();
  ASSERT_EQ(fakes.acts.size(), 1u);
  fakes.acts[0]({});
  EXPECT_FALSE(founding->state().last);
  EXPECT_THROW(founding->begin(), SerialsFounding::Refused);
  founding.reset();
  fakes.acts[0]({"late", {}});
  EXPECT_TRUE(fakes.warn.empty());
}
}  // namespace
