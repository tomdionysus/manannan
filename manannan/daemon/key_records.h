//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The records of the keys' space (manannan/keys), read bounded (Decision 70).
// Each kind has a written definition (docs/running.md, "The key-signing key's
// records"); a reader checks a record against it, field by field, and either
// gives the record or says why it cannot be used. No reader throws on what a
// record holds: a record is input, whoever wrote it.
//
// Every kind alike, before its fields: no more than 1 MiB ("too large"),
// YAML ("not YAML"), nested no deeper than the parser's bound ("nested too
// deeply"), and a map ("not a map"). A missing field is "no <field>";
// an integer is plain decimal, no sign, no leading zero, within its width
// ("<field> is not a number"); a point or a scalar is 32 octets in lowercase
// hex that the group accepts; a name is 1 to 255 octets, and a list of names
// holds at most 1024, none twice. A ceremony id or key generation is below the
// largest 64-bit integer ("<field> is out of range"), so the next is always one more.
#pragma once
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "manannan/daemon/threshold.h"
#include "manannan/frost/frost.h"

namespace manannan::daemon {

// A record's largest size, a list of names' longest, and a name's.
constexpr std::size_t record_limit = std::size_t{1} << 20;
constexpr std::size_t names_limit = 1024;
constexpr std::size_t name_limit = 255;

// A plain decimal integer: digits only, no sign, no leading zero, within 64 bits.
std::optional<std::uint64_t> read_u64(std::string_view text);

// A record read: the value, or why it cannot be used.
template <typename T>
struct Read {
  std::optional<T> value;
  std::string why;
};

// ceremony: a key generation (from 0), or a re-sharing of generation `from`.
struct Ceremony {
  std::uint64_t id = 0;
  std::uint64_t epoch = 0;
  std::uint32_t t = 0;
  std::vector<std::string> members;
  std::vector<std::string> dealers;
  std::uint64_t from_generation = 0;  // a re-sharing's old key; 0 for a generation
};

// dkg/<ceremony>/<node>: a dealer's commitments and proof, and each member's share sealed to it.
struct DealingRecord {
  std::uint32_t dealer = 0;
  std::vector<frost::Element> commitments;
  frost::Element r{};
  frost::Scalar z{};
  std::map<std::string, std::vector<std::uint8_t>> shares;  // sealed, by member
};

// One share as held/<node> keeps it.
struct Share {
  std::uint64_t generation = 0;
  frost::Element public_share{};
  std::vector<std::uint8_t> sealed;
};

// held/<node>: the share taken last and, until the ceremony that gave it
// closes, the one before. A previous that cannot be read costs only itself.
struct HeldShares : Share {
  std::optional<Share> previous;
  std::string previous_why;  // why a previous there cannot be used; empty when none is, or it can
};

// sign/<zone>: the coordinator's request to sign a DNSKEY set.
struct Request {
  std::string id;
  std::uint64_t epoch = 0;
  std::uint64_t generation = 0;
  std::vector<std::vector<std::uint8_t>> dnskeys;
  std::uint32_t inception = 0;
  std::uint32_t expiration = 0;
  std::uint32_t ttl = 0;
  std::vector<std::string> set;  // the signers chosen, once chosen
  std::uint32_t asked = 0;       // unix seconds
};

// commit/<zone>/<node>: round one.
struct CommitRecord {
  std::string request;
  frost::Element hiding{};
  frost::Element binding{};
};

// part/<zone>/<node>: round two.
struct PartRecord {
  std::string request;
  frost::Scalar share{};
};

Read<Ceremony> read_ceremony(std::string_view text);
Read<ThresholdKey> read_key(std::string_view text);
// With `t`, a dealing whose commitments are not t in number is refused for it, before anything else about them.
Read<DealingRecord> read_dealing(std::string_view text, std::optional<std::uint32_t> t = std::nullopt);
Read<HeldShares> read_held(std::string_view text);
Read<Request> read_request(std::string_view text);
Read<CommitRecord> read_commit(std::string_view text);
Read<PartRecord> read_part(std::string_view text);
Read<SignedKeySet> read_signed(std::string_view text);
// box/<node>: 32 octets in lowercase hex, no YAML.
Read<std::array<std::uint8_t, 32>> read_box(std::string_view text);
// abandoned, and the <id> of dkg/<id>/<node>: a ceremony id, plain decimal, below the largest 64-bit integer, no YAML.
Read<std::uint64_t> read_id(std::string_view text);
// gone/<node>: {gone: [names]}, the holders this node has seen gone longer than the window.
Read<std::vector<std::string>> read_gone(std::string_view text);
// retired/<node>: {epoch: N}, the coordinator lease's epoch it was written under.
Read<std::uint64_t> read_retired(std::string_view text);

}  // namespace manannan::daemon
