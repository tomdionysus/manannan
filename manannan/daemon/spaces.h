//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Every space the daemon keeps in the store, with its kind and merge rule. A
// node records both for good at its first open of a space, and nodes whose
// records differ cannot be founded together: the table is the same on every
// node, whatever its settings, and every node opens all of it. An entry's kind
// or rule is never changed once released.
#pragma once

#include <array>
#include <cstdint>

namespace manannan::daemon {

// How two writes of one key, made on nodes that could not hear each other, merge.
enum class MergeRule : std::uint8_t {
  later_write,  // the later by its stamp stands
  keep_both,    // both are kept until a write replaces them, so the one that yields can be reported
};

// A merged space: a write is taken by the node alone. `takes_decided`: some of
// its keys are also written on a condition or under a lease, which a majority
// decides; those calls alone wait for one.
struct Space {
  const char* name;
  MergeRule rule;
  bool takes_decided;
};

namespace spaces {

// Zones, record sets, update keys (zones.h).
inline constexpr Space zones{"manannan/zones", MergeRule::keep_both, true};
// The key-signing key's ceremony (threshold.h): each node's own registers are
// merged, the coordinator's decided under its lease.
inline constexpr Space keys{"manannan/keys", MergeRule::keep_both, true};
// Registry settings and records (upstream.h).
inline constexpr Space upstream{"manannan/upstream", MergeRule::keep_both, false};
// Each node's own addresses (upstream.h): one writer a key.
inline constexpr Space nodes{"manannan/nodes", MergeRule::later_write, false};
// Administrators, their sessions and the change log (admin_log.h).
inline constexpr Space admin{"manannan/admin", MergeRule::keep_both, false};

inline constexpr std::array all{zones, keys, upstream, nodes, admin};

}  // namespace spaces

}  // namespace manannan::daemon
