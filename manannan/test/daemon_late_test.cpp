//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// What becomes of a write a returning node brings, by what it is.
#include <gtest/gtest.h>

#include <string>
#include <utility>

#include "manannan/daemon/late.h"
#include "manannan/daemon/spaces.h"

namespace {
using manannan::daemon::judge_late;
using manannan::daemon::LateFacts;
using manannan::daemon::LateStanding;
using manannan::daemon::LateVerdict;
using manannan::daemon::LateWrite;
namespace spaces = manannan::daemon::spaces;

LateFacts all(bool answer) {
  return {[answer](const std::string&, const std::string&) { return answer; }, [answer](const std::string&) { return answer; },
          [answer](const std::string&, const std::string&) { return answer; }};
}
LateWrite brought(const manannan::daemon::Space& space, std::string key) {
  return {space.name, std::move(key), LateStanding::below_frontier, false, false, std::nullopt, "brought"};
}

TEST(Late, AnOperatorsDataIsAskedNeverDropped) {
  for (const char* key : {"zone/example.com.", "rrset/example.com./www.example.com./A", "view/office", "pending/example.com./1", "tsig-key/1", "tsig-seal/1/a",
                          "tsig-next/1", "tsig/k.example.com."})
    EXPECT_EQ(judge_late(brought(spaces::zones, key), all(false)), LateVerdict::ask) << key;
  EXPECT_EQ(judge_late(brought(spaces::upstream, "target/aws_route53"), all(true)), LateVerdict::ask);
  EXPECT_EQ(judge_late(brought(spaces::upstream, "removed/aws_route53/1"), all(true)), LateVerdict::ask);
  EXPECT_EQ(judge_late(brought(spaces::admin, "local/administrators/1"), all(true)), LateVerdict::ask);
}

TEST(Late, AKindNotKnownIsAsked) {
  for (const auto& space : spaces::all)
    if (std::string(space.name) != spaces::nodes.name) EXPECT_EQ(judge_late(brought(space, "new-kind/1"), all(true)), LateVerdict::ask) << space.name;
  EXPECT_EQ(judge_late(brought({"manannan/new", manannan::daemon::MergeRule::keep_both, false}, "a"), all(true)), LateVerdict::ask);
}

TEST(Late, WhatTheClusterRemovedAndWhatHasEndedIsDropped) {
  auto removed = brought(spaces::zones, "tsig-key/1");
  removed.standing = LateStanding::seen_and_removed;
  EXPECT_EQ(judge_late(removed, all(true)), LateVerdict::drop);
  auto ended = brought(spaces::zones, "rrset/example.com./_acme-challenge.example.com./TXT");
  ended.expired = true;
  EXPECT_EQ(judge_late(ended, all(true)), LateVerdict::drop);
}

TEST(Late, ARemovalIsAskedOnlyWhereSomethingIsHeld) {
  LateWrite removal{spaces::zones.name, "rrset/example.com./www.example.com./A", LateStanding::unseen, true, false, "held", std::nullopt};
  EXPECT_EQ(judge_late(removal, all(false)), LateVerdict::ask);
  removal.held.reset();
  EXPECT_EQ(judge_late(removal, all(false)), LateVerdict::drop);
}

TEST(Late, TheSameValueNeedsNoAnswer) {
  auto same = brought(spaces::zones, "zone/example.com.");
  same.held = same.brought;
  EXPECT_EQ(judge_late(same, all(false)), LateVerdict::drop);
}

TEST(Late, AShareAnEntryAndARecordGoByWhatIsKnownOfThem) {
  EXPECT_EQ(judge_late(brought(spaces::keys, "held/a"), all(true)), LateVerdict::keep);
  EXPECT_EQ(judge_late(brought(spaces::keys, "held/a"), all(false)), LateVerdict::drop);
  EXPECT_EQ(judge_late(brought(spaces::zones, "journal/example.com./1/0"), all(true)), LateVerdict::drop);
  EXPECT_EQ(judge_late(brought(spaces::zones, "journal/example.com./1/0"), all(false)), LateVerdict::ask);
  EXPECT_EQ(judge_late(brought(spaces::upstream, "record/aws_route53/1"), all(true)), LateVerdict::keep);
  EXPECT_EQ(judge_late(brought(spaces::upstream, "record/aws_route53/1"), all(false)), LateVerdict::ask);
}

TEST(Late, HistoryIsKeptAndWhatIsMadeAgainIsDropped) {
  EXPECT_EQ(judge_late(brought(spaces::admin, "audit/1"), all(false)), LateVerdict::keep);
  EXPECT_EQ(judge_late(brought(spaces::zones, "batch/example.com./1"), all(false)), LateVerdict::keep);
  EXPECT_EQ(judge_late(brought(spaces::zones, "tsig-gone/1"), all(false)), LateVerdict::keep);
  EXPECT_EQ(judge_late(brought(spaces::zones, "sig/example.com.//www.example.com./A"), all(false)), LateVerdict::drop);
  EXPECT_EQ(judge_late(brought(spaces::keys, "rrsig/example.com."), all(false)), LateVerdict::drop);
  EXPECT_EQ(judge_late(brought(spaces::nodes, "a"), all(false)), LateVerdict::drop);
}

TEST(Late, NoSecretIsShown) {
  for (const char* key : {"tsig-key/1", "tsig-seal/1/a", "tsig-next/1", "tsig/k.example.com.", "new-kind/1"})
    EXPECT_FALSE(manannan::daemon::late_value_shown(brought(spaces::zones, key))) << key;
  EXPECT_FALSE(manannan::daemon::late_value_shown(brought(spaces::keys, "held/a")));
  EXPECT_FALSE(manannan::daemon::late_value_shown(brought(spaces::admin, "local/administrators/1")));
  EXPECT_FALSE(manannan::daemon::late_value_shown(brought(spaces::upstream, "target/aws_route53")));
  EXPECT_TRUE(manannan::daemon::late_value_shown(brought(spaces::zones, "rrset/example.com./www.example.com./A")));
  EXPECT_TRUE(manannan::daemon::late_value_shown(brought(spaces::upstream, "record/aws_route53/1")));
}

}  // namespace
