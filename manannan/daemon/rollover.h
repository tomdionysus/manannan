//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// A node's zone-signing key rollover by pre-publication (RFC 7583 3.2.1;
// Decision 30: every 90 days). Each generation's key is derived from the
// node's custody, so a rollover only moves the generation on, a counter
// sealed beside custody.
//
// The next generation's key is published beside the current one from the
// start. Once the period is over, and the next key has been in the zones'
// signed DNSKEY sets for long enough that resolvers hold it (twice the
// DNSKEY TTL), the node signs with it. The old key stays published while
// signatures made with it may still be cached, then goes.
#pragma once
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace manannan::daemon {

// What the node keeps of its rollover, beside the generation counter.
struct RolloverState {
  std::uint64_t generation = 0;
  std::int64_t since = 0;        // unix seconds the generation began signing
  std::int64_t next_in_set = 0;  // when the next key was first seen in every signed set; 0: not yet
  std::int64_t old_until = 0;    // the previous key is published until then
  // The first generation whose key is derived with SHA-384 (Dannan 0.15's
  // derive_local); those before it keep HKDF-SHA256. None: a state 0.5 kept.
  std::optional<std::uint64_t> sha384_from;
};

struct RolloverTimes {
  std::int64_t period = 90LL * 24 * 3600;  // how long a key signs
  std::int64_t ttl = 3600;                 // the DNSKEY TTL
  std::int64_t retire = 2LL * 24 * 3600;   // how long the old key stays after a switch
};

struct RolloverStep {
  RolloverState state;
  bool advanced = false;               // the node now signs with the next generation
  std::vector<std::uint64_t> publish;  // the generations whose keys are published
};

// The step at `now`, given whether the next generation's key is in every
// signed DNSKEY set this node serves (none signed: false).
RolloverStep roll(RolloverState state, std::int64_t now, bool next_in_sets, const RolloverTimes& times = {});

// The state to go on from: what was saved, against the sealed counter. A
// switch is saved first and the counter moved after, so a state one ahead of
// the counter is a switch to finish (the caller moves the counter), the old
// key, which signed until then, kept for the retire time from now. Any other
// disagreement means a switch was never saved: the counter is right, and the
// old key is kept for the whole retire time from now. A state 0.5 kept has
// its current and next keys published under HKDF-SHA256, so the SHA-384
// boundary is the generation after them; with no state none is published.
RolloverState resume(const std::optional<RolloverState>& saved, std::uint64_t counter, std::int64_t now, const RolloverTimes& times = {});

std::string encode_rollover(const RolloverState& state);
// Throws std::runtime_error for a value that is not one.
RolloverState decode_rollover(const std::string& text);

// Where a node keeps its rollover: the state, encoded, in the store, and the
// generation in the counter sealed beside its custody. Each may throw.
struct RolloverKeeping {
  std::function<std::optional<std::string>()> saved;
  std::function<void(const std::string& state)> save;
  std::function<std::uint64_t()> counter;
  std::function<void(std::uint64_t generation)> advance;
};

// resume() from what is kept.
RolloverState take_up(const RolloverKeeping& kept, std::int64_t now, const RolloverTimes& times = {});
// roll() from `state`, kept before it is returned: the state is saved, then
// the counter moved. Throws with nothing to sign differently when either is
// refused; whichever landed, take_up() goes on from it.
RolloverStep turn(const RolloverKeeping& kept, const RolloverState& state, std::int64_t now, bool next_in_sets, const RolloverTimes& times = {});

}  // namespace manannan::daemon
