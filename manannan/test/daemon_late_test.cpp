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
#include "manannan/daemon/upstream.h"

namespace {
using manannan::daemon::judge_late;
using manannan::daemon::LateFacts;
using manannan::daemon::LateStanding;
using manannan::daemon::LateVerdict;
using manannan::daemon::LateWrite;
namespace spaces = manannan::daemon::spaces;

// This node is "a"; every share and every entry has `verdict`.
LateFacts all(LateVerdict verdict) {
  return {"a", [verdict](const std::string&, const std::string&) { return verdict; }, [verdict](const std::string&) { return verdict; }};
}
std::string record_of(const std::string& node) { return manannan::daemon::encode_record({node, YAML::Load("{zone: Z, name: www.example.com}")}); }
LateWrite brought(const manannan::daemon::Space& space, std::string key) {
  return {space.name, std::move(key), LateStanding::below_frontier, false, false, std::nullopt, "brought"};
}

TEST(Late, AnOperatorsDataIsAskedNeverDropped) {
  for (const char* key : {"zone/example.com.", "rrset/example.com./www.example.com./A", "view/office", "pending/example.com./1", "tsig-key/1", "tsig-seal/1/a",
                          "tsig-next/1", "tsig/k.example.com."})
    EXPECT_EQ(judge_late(brought(spaces::zones, key), all(LateVerdict::drop)), LateVerdict::ask) << key;
  EXPECT_EQ(judge_late(brought(spaces::upstream, "target/aws_route53"), all(LateVerdict::keep)), LateVerdict::ask);
  EXPECT_EQ(judge_late(brought(spaces::upstream, "removed/aws_route53/1"), all(LateVerdict::keep)), LateVerdict::ask);
  EXPECT_EQ(judge_late(brought(spaces::administrators, "local/administrators/1"), all(LateVerdict::keep)), LateVerdict::ask);
  EXPECT_EQ(judge_late(brought(spaces::admin, "local/administrator"), all(LateVerdict::keep)), LateVerdict::ask);  // 0.5's
}

TEST(Late, AKindNotKnownIsAsked) {
  for (const auto& space : spaces::all)
    if (std::string(space.name) != spaces::nodes.name)
      EXPECT_EQ(judge_late(brought(space, "new-kind/1"), all(LateVerdict::keep)), LateVerdict::ask) << space.name;
  EXPECT_EQ(judge_late(brought({"manannan/new", manannan::daemon::MergeRule::keep_both, false}, "a"), all(LateVerdict::keep)), LateVerdict::ask);
}

TEST(Late, WhatTheClusterRemovedAndWhatHasEndedIsDropped) {
  auto removed = brought(spaces::zones, "tsig-key/1");
  removed.standing = LateStanding::seen_and_removed;
  EXPECT_EQ(judge_late(removed, all(LateVerdict::keep)), LateVerdict::drop);
  auto ended = brought(spaces::zones, "rrset/example.com./_acme-challenge.example.com./TXT");
  ended.expired = true;
  EXPECT_EQ(judge_late(ended, all(LateVerdict::keep)), LateVerdict::drop);
}

TEST(Late, ARemovalIsAskedOnlyWhereSomethingIsHeld) {
  LateWrite removal{spaces::zones.name, "rrset/example.com./www.example.com./A", LateStanding::unseen, true, false, "held", std::nullopt};
  EXPECT_EQ(judge_late(removal, all(LateVerdict::drop)), LateVerdict::ask);
  removal.held.reset();
  EXPECT_EQ(judge_late(removal, all(LateVerdict::drop)), LateVerdict::drop);
}

TEST(Late, TheSameValueNeedsNoAnswer) {
  auto same = brought(spaces::zones, "zone/example.com.");
  same.held = same.brought;
  EXPECT_EQ(judge_late(same, all(LateVerdict::drop)), LateVerdict::drop);
}

TEST(Late, AShareAndAnEntryGoByWhatTheDaemonKnowsOfThem) {
  for (const auto verdict : {LateVerdict::keep, LateVerdict::drop, LateVerdict::ask}) {
    EXPECT_EQ(judge_late(brought(spaces::keys, "held/a"), all(verdict)), verdict);
    EXPECT_EQ(judge_late(brought(spaces::zones, "journal/example.com./1/0"), all(verdict)), verdict);
  }
}

TEST(Late, ANodesOwnRegistryRecordIsKeptUnlessAnotherTookItOver) {
  auto record = brought(spaces::upstream, "record/aws_route53/1");
  record.brought = record_of("a");
  EXPECT_EQ(judge_late(record, all(LateVerdict::drop)), LateVerdict::keep);
  record.held = record_of("b");
  EXPECT_EQ(judge_late(record, all(LateVerdict::drop)), LateVerdict::ask);
  record.held.reset();
  record.brought = record_of("b");
  EXPECT_EQ(judge_late(record, all(LateVerdict::drop)), LateVerdict::ask);
  record.brought = "unreadable";
  EXPECT_EQ(judge_late(record, all(LateVerdict::drop)), LateVerdict::ask);
}

TEST(Late, HistoryIsKeptAndWhatIsMadeAgainIsDropped) {
  EXPECT_EQ(judge_late(brought(spaces::admin, "audit/1"), all(LateVerdict::drop)), LateVerdict::keep);
  EXPECT_EQ(judge_late(brought(spaces::administrators, "local/seeded"), all(LateVerdict::drop)), LateVerdict::keep);
  EXPECT_EQ(judge_late(brought(spaces::zones, "batch/example.com./1"), all(LateVerdict::drop)), LateVerdict::keep);
  EXPECT_EQ(judge_late(brought(spaces::zones, "tsig-gone/1"), all(LateVerdict::drop)), LateVerdict::keep);
  EXPECT_EQ(judge_late(brought(spaces::zones, "sig/example.com.//www.example.com./A"), all(LateVerdict::drop)), LateVerdict::drop);
  EXPECT_EQ(judge_late(brought(spaces::keys, "rrsig/example.com."), all(LateVerdict::drop)), LateVerdict::drop);
  EXPECT_EQ(judge_late(brought(spaces::nodes, "a"), all(LateVerdict::drop)), LateVerdict::drop);
}

TEST(Late, NoSecretIsShown) {
  for (const char* key : {"tsig-key/1", "tsig-seal/1/a", "tsig-next/1", "tsig/k.example.com.", "new-kind/1"})
    EXPECT_FALSE(manannan::daemon::late_value_shown(brought(spaces::zones, key))) << key;
  EXPECT_FALSE(manannan::daemon::late_value_shown(brought(spaces::keys, "held/a")));
  EXPECT_FALSE(manannan::daemon::late_value_shown(brought(spaces::administrators, "local/administrators/1")));
  EXPECT_FALSE(manannan::daemon::late_value_shown(brought(spaces::upstream, "target/aws_route53")));
  EXPECT_TRUE(manannan::daemon::late_value_shown(brought(spaces::zones, "rrset/example.com./www.example.com./A")));
  EXPECT_TRUE(manannan::daemon::late_value_shown(brought(spaces::upstream, "record/aws_route53/1")));
}

}  // namespace
