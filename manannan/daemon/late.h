//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Late data: what a node brings back that the store will not merge unasked,
// since the cluster may have removed it meanwhile and forgotten that it did.
// Each write is kept, dropped, or put to the operator, by what it is and never
// by its age. What is asked is not served until it is answered.
#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

namespace manannan::daemon {

// What the cluster knows of a late write.
enum class LateStanding : std::uint8_t {
  unseen,            // it never saw it
  seen_and_removed,  // it saw it, and has removed it since
  below_frontier,    // it cannot be told which of the two
};

struct LateWrite {
  std::string space;
  std::string key;
  LateStanding standing = LateStanding::below_frontier;
  bool removal = false;                // it is a removal, not a value
  bool expired = false;                // its own lifetime has ended
  std::optional<std::string> held;     // what the cluster holds there now
  std::optional<std::string> brought;  // none for a removal
};

// What a verdict needs of the daemon beyond the write itself. Each throws for
// what the node cannot tell yet, so nothing is judged on a guess.
struct LateFacts {
  // Whether a held/ register has the share of a key in use, or of an older one
  // a DS still names, and its holder is not retired.
  std::function<bool(const std::string& key, const std::string& value)> share_wanted;
  // Whether a journal/ register belongs to a serial the cluster agreed.
  std::function<bool(const std::string& key)> entry_agreed;
  // Whether a record/ register is the returning node's own, with no other node
  // holding the outside record now.
  std::function<bool(const std::string& key, const std::string& value)> record_unclaimed;
};

enum class LateVerdict : std::uint8_t { keep, drop, ask };

// A key of no kind this knows is asked, so nothing is lost for being new.
LateVerdict judge_late(const LateWrite& write, const LateFacts& facts);

// Whether the operator may be shown the write's value: never one that holds a
// secret, sealed or hashed.
bool late_value_shown(const LateWrite& write);

}  // namespace manannan::daemon
