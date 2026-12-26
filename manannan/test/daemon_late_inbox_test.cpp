//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The late data waiting on a node, from its hand-over to the operator's answer.
#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "manannan/daemon/late_inbox.h"
#include "manannan/daemon/spaces.h"
#include "manannan/test/fixtures/late_port.h"

namespace {
using manannan::daemon::LateFacts;
using manannan::daemon::LateInbox;
using Answered = LateInbox::Answered;
using Item = LateInbox::Item;
namespace spaces = manannan::daemon::spaces;

const std::string www = "rrset/example.com./www.example.com./A";
const std::string mail = "rrset/example.com./mail.example.com./A";

struct LateInboxTest : testing::Test {
  manannan::test::FakeLatePort port;
  std::vector<std::string> warnings;
  LateFacts facts{[](const std::string&, const std::string&) { return true; }, [](const std::string&) { return true; },
                  [](const std::string&, const std::string&) { return true; }};
  LateInbox inbox{port, facts, [this](const std::string& line) { warnings.push_back(line); }};
  const std::string zones = spaces::zones.name;
};

TEST_F(LateInboxTest, ABatchGoesOnlyWhenEveryQuestionHasItsAnswer) {
  port.bring(1, zones, www);
  port.bring(1, zones, mail);
  port.bring(1, zones, "batch/example.com./1");
  port.bring(1, zones, "sig/example.com.//www.example.com./A");
  inbox.step();
  EXPECT_EQ(port.kept, std::vector<std::string>{"batch/example.com./1"});
  EXPECT_EQ(inbox.asked(std::nullopt, 10), (std::vector<Item>{{1, zones, mail}, {1, zones, www}}));
  EXPECT_EQ(warnings.size(), 1u);

  EXPECT_EQ(inbox.answer({1, zones, www}, true), Answered::kept);
  inbox.step();
  EXPECT_TRUE(port.finished.empty());
  EXPECT_EQ(inbox.answer({1, zones, mail}, false), Answered::dropped);
  inbox.step();
  EXPECT_EQ(port.finished, std::vector<std::uint64_t>{1});
  EXPECT_EQ(port.kept, (std::vector<std::string>{"batch/example.com./1", www}));
  EXPECT_EQ(warnings.size(), 1u);
}

TEST_F(LateInboxTest, ABatchWithNoQuestionGoesAtOnce) {
  port.bring(1, spaces::keys.name, "held/a");
  inbox.step();
  EXPECT_EQ(port.kept, std::vector<std::string>{"held/a"});
  EXPECT_EQ(port.finished, std::vector<std::uint64_t>{1});
  EXPECT_TRUE(warnings.empty());
}

TEST_F(LateInboxTest, ABatchThatCannotBeReadWaitsAndIsToldOnce) {
  port.bring(1, zones, www);
  port.refusal = "the disk is full";
  inbox.step();
  inbox.step();
  EXPECT_TRUE(inbox.asked(std::nullopt, 10).empty());
  EXPECT_TRUE(port.finished.empty());
  EXPECT_EQ(warnings.size(), 1u);
  port.refusal.clear();
  inbox.step();
  EXPECT_EQ(inbox.asked(std::nullopt, 10).size(), 1u);
}

TEST_F(LateInboxTest, AnAnswerTheStoreRefusesLeavesTheQuestion) {
  port.bring(1, zones, www);
  inbox.step();
  port.refusal = "the disk is full";
  EXPECT_THROW(inbox.answer({1, zones, www}, true), std::runtime_error);
  EXPECT_EQ(inbox.asked(std::nullopt, 10).size(), 1u);
}

TEST_F(LateInboxTest, AKeptWriteMayBeOlderThanTheClusters) {
  port.bring(1, zones, www);
  port.superseded.insert(www);
  inbox.step();
  EXPECT_EQ(inbox.answer({1, zones, www}, true), Answered::superseded);
  EXPECT_EQ(inbox.answer({1, zones, www}, true), Answered::not_asked);
}

TEST_F(LateInboxTest, TheListIsPagedAcrossBatches) {
  port.bring(1, zones, mail);
  port.bring(1, zones, www);
  port.bring(2, spaces::upstream.name, "target/aws_route53");
  inbox.step();
  const auto first = inbox.asked(std::nullopt, 2);
  ASSERT_EQ(first.size(), 2u);
  EXPECT_EQ(inbox.asked(first.back(), 2), (std::vector<Item>{{2, spaces::upstream.name, "target/aws_route53"}}));
  EXPECT_EQ(inbox.read(first.front())->brought, "brought");
  EXPECT_FALSE(inbox.read({2, zones, "target/aws_route53"}));
}

}  // namespace
