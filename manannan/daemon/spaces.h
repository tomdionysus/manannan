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
// decides; those calls alone wait for one. `removal_final`: a removal beats
// every write of its key, later ones too, and its marker is kept for good, so
// nothing is removed there but what may never be written again, and no key is
// used twice. An entry that expires leaves no marker.
struct Space {
  const char* name;
  MergeRule rule;
  bool takes_decided;
  bool removal_final = false;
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
// The change log (admin_log.h): an entry has an id of its own and expires. Up
// to 0.5 the local administrator was here too.
inline constexpr Space admin{"manannan/admin", MergeRule::later_write, false};
// The administrators (admin/local_administrator.h), each a record under a
// random identity: of two edits of one the later stands, a removed one never
// comes back, and the same person added again is a new record. A space of
// their own, since a space's rules are fixed where it was founded.
inline constexpr Space administrators{"manannan/administrators", MergeRule::later_write, false, true};

inline constexpr std::array all{zones, keys, upstream, nodes, admin, administrators};

}  // namespace spaces

}  // namespace manannan::daemon
