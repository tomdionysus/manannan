//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/late.h"

#include <algorithm>
#include <initializer_list>
#include <string_view>

#include "manannan/daemon/spaces.h"

namespace manannan::daemon {
namespace {

bool under(const std::string& key, std::initializer_list<std::string_view> prefixes) {
  return std::ranges::any_of(prefixes, [&](std::string_view prefix) { return key.starts_with(prefix); });
}

LateVerdict judge_zones(const LateWrite& write, const LateFacts& facts) {
  // An entry of an agreed serial is the cluster's already; another holds a change nobody numbered.
  if (write.key.starts_with("journal/")) return facts.entry_agreed(write.key) ? LateVerdict::drop : LateVerdict::ask;
  // Made again from the zone as it stands, or by each node for itself: a roll under way starts again.
  if (under(write.key, {"applied/", "zone-serial/", "serial/", "snapshot/", "snapshot-index/", "journalled/", "damage/", "numbered/", "sig/", "denial/",
                        "keystate/", "dnskey/", "rollover/", "tsig-ini/", "tsig-roll/"}))
    return LateVerdict::drop;
  // What was done, and that an update key was removed: neither gives anybody anything.
  if (under(write.key, {"batch/", "tsig-gone/"})) return LateVerdict::keep;
  return LateVerdict::ask;
}

LateVerdict judge_keys(const LateWrite& write, const LateFacts& facts) {
  if (write.key.starts_with("held/"))
    return !write.removal && write.brought && facts.share_wanted(write.key, *write.brought) ? LateVerdict::keep : LateVerdict::drop;
  // The rounds of ceremonies and signatures long over, and what each node says of itself again.
  if (write.key == "ceremony" || under(write.key, {"kem/", "box/", "deal/", "gone/", "sign/", "round1/", "round2/", "rrsig/"})) return LateVerdict::drop;
  return LateVerdict::ask;
}

LateVerdict judge_upstream(const LateWrite& write, const LateFacts& facts) {
  if (write.key.starts_with("record/") && !write.removal && write.brought && facts.record_unclaimed(write.key, *write.brought)) return LateVerdict::keep;
  return LateVerdict::ask;
}

}  // namespace

LateVerdict judge_late(const LateWrite& write, const LateFacts& facts) {
  // The cluster's own removal stands, and an ended lifetime has nothing left to keep.
  if (write.standing == LateStanding::seen_and_removed || write.expired) return LateVerdict::drop;
  // It would change nothing.
  if (write.removal ? !write.held : write.held == write.brought) return LateVerdict::drop;
  if (write.space == spaces::zones.name) return judge_zones(write, facts);
  if (write.space == spaces::keys.name) return judge_keys(write, facts);
  if (write.space == spaces::upstream.name) return judge_upstream(write, facts);
  // Each node writes its own addresses again.
  if (write.space == spaces::nodes.name) return LateVerdict::drop;
  if (write.space == spaces::admin.name && write.key.starts_with("audit/")) return LateVerdict::keep;
  return LateVerdict::ask;
}

bool late_value_shown(const LateWrite& write) {
  if (write.space == spaces::zones.name) return under(write.key, {"zone/", "rrset/", "view/", "pending/", "journal/"});
  return write.space == spaces::upstream.name && write.key.starts_with("record/");
}

}  // namespace manannan::daemon
