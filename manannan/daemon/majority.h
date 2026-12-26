//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The majority gate (Decision 139). A register write taken on both sides of a
// split is dropped unflagged at the heal, so the writes the cluster keeps as
// one (update keys and their rolls, the threshold coordinator's) are refused,
// with nothing written, on a node that is not on the majority side of the
// agreed roster. The API answers 409 no_majority with the evidence. The
// registries' writes are not among them (Decision 166).
#pragma once
#include <cstddef>
#include <stdexcept>
#include <string>

#include "dannan/membership/agreed_roster.h"

namespace manannan::daemon {

// What this node reads of its side: whether it may act, and why.
struct Majority {
  bool ok = false;
  std::size_t reachable = 0;  // voting members reachable, this node counted if it votes
  std::size_t needed = 0;     // more than half of the voting members
  std::size_t members = 0;    // the agreed roster, this node included
};

// Dannan's partition reading as the gate's: whole or majority may act.
inline Majority majority_of(const dannan::membership::Partition& partition) {
  return {partition.majority, partition.reachable, partition.voting / 2 + 1, partition.members};
}

// A write refused on the minority side.
class NoMajority : public std::runtime_error {
 public:
  NoMajority(const std::string& what, const Majority& evidence)
      : std::runtime_error(what + " is refused: this node is not on the majority side of the cluster (" + std::to_string(evidence.reachable) +
                           " voting members reachable, " + std::to_string(evidence.needed) + " needed, " + std::to_string(evidence.members) + " members)"),
        _evidence(evidence) {}
  const Majority& evidence() const noexcept { return _evidence; }

 private:
  Majority _evidence;
};

// Throws NoMajority, naming `what`, unless `majority` lets this node act.
inline void require_majority(const Majority& majority, const std::string& what) {
  if (!majority.ok) throw NoMajority(what, majority);
}

}  // namespace manannan::daemon
