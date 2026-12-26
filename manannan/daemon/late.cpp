//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/late.h"

#include <algorithm>
#include <exception>
#include <initializer_list>
#include <string_view>

#include "manannan/admin/local_administrator.h"
#include "manannan/daemon/spaces.h"
#include "manannan/daemon/upstream.h"

namespace manannan::daemon {
namespace {

bool under(const std::string& key, std::initializer_list<std::string_view> prefixes) {
  return std::ranges::any_of(prefixes, [&](std::string_view prefix) { return key.starts_with(prefix); });
}

LateVerdict judge_zones(const LateWrite& write, const LateFacts& facts) {
  if (write.key.starts_with("journal/")) return write.removal ? LateVerdict::drop : facts.entry(write.key);
  // Made again from the zone as it stands, or by each node for itself: a roll under way starts again.
  if (under(write.key, {"applied/", "zone-serial/", "serial/", "snapshot/", "snapshot-index/", "journalled/", "damage/", "numbered/", "sig/", "denial/",
                        "keystate/", "dnskey/", "rollover/", "tsig-ini/", "tsig-roll/"}))
    return LateVerdict::drop;
  // What was done, and that an update key was removed: neither gives anybody anything.
  if (under(write.key, {"batch/", "tsig-gone/"})) return LateVerdict::keep;
  return LateVerdict::ask;
}

LateVerdict judge_keys(const LateWrite& write, const LateFacts& facts) {
  if (write.key.starts_with("held/")) return write.removal || !write.brought ? LateVerdict::drop : facts.share(write.key, *write.brought);
  // The rounds of ceremonies and signatures long over, and what each node says of itself again.
  if (write.key == "ceremony" || under(write.key, {"kem/", "box/", "deal/", "gone/", "sign/", "round1/", "round2/", "rrsig/"})) return LateVerdict::drop;
  return LateVerdict::ask;
}

// A registry record that cannot be read is nobody's.
bool bound_to(const std::string& node, const std::string& value) {
  try {
    return decode_record(value).node == node;
  } catch (const std::exception&) {
    return false;
  }
}

LateVerdict judge_upstream(const LateWrite& write, const LateFacts& facts) {
  // A record this node publishes, which no other has taken over meanwhile.
  if (write.key.starts_with("record/") && !write.removal && write.brought && bound_to(facts.node, *write.brought) &&
      (!write.held || bound_to(facts.node, *write.held)))
    return LateVerdict::keep;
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
  // That the administrators were seeded, which gives nobody anything.
  if (write.space == spaces::administrators.name && write.key == admin::local_seeded_key && !write.removal) return LateVerdict::keep;
  return LateVerdict::ask;
}

bool late_value_shown(const LateWrite& write) {
  if (write.space == spaces::zones.name) return under(write.key, {"zone/", "rrset/", "view/", "pending/", "journal/"});
  return write.space == spaces::upstream.name && write.key.starts_with("record/");
}

}  // namespace manannan::daemon
