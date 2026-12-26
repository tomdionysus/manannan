//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The explicit roll of an update key (Decision 74), for a node retired or
// suspected: nothing rolls by itself.
//
// 1 Stage: a new secret and id, sealed only to the serving nodes, is the
//   "next" of one making of the key, "tsig-next/<its id>" (updates.h); while
//   it stands both secrets sign.
// 2 Rewrite: a node configured with a certbot ini for the key claims it,
//   "tsig-ini/<key>/<node>". Seeing a next for a key it claims, it opens the
//   next secret, rewrites the ini's dns_rfc2136_secret line alone through
//   SecretFiles, reads it back, and says "tsig-roll/<key>/<node>" =
//   "<next id>: done" or "<next id>: failed: <why>".
// 3 Commit: once every claimant not retired has said done for that id, the
//   next becomes a making of its own and every other making of the name in
//   that zone is removed, so one secret signs. A failure, or a claimant silent
//   for claimant_window: no commit, and the report names each node and why;
//   both secrets still sign.
// 4 Abort: claimants write the current secret back and say "<id>: restored";
//   the next is dropped once every claimant that took it has. A staged roll
//   older than its lifetime aborts by itself.
//
// Any node stages, commits or aborts, with no agreement waited for. Two sides
// cut off from each other can each roll a key: each next that commits is a
// making, and both sign. What a node last said stays after a roll, so one
// whose ini was left with a secret that no longer signs writes the current one
// into it at its next step.
//
// A key no node claims rolls only when staged as external: the next secret is
// then given once, to the caller, and the roll commits only on commit_roll.
// No secret is in any log line, status register or report.
#pragma once
#include <yaml-cpp/yaml.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "dannan/crypto/ports.h"
#include "manannan/daemon/sealing.h"
#include "manannan/daemon/updates.h"
#include "manannan/daemon/zones.h"

namespace manannan::daemon {

constexpr const char* roll_claim_prefix = "tsig-ini/";
constexpr const char* roll_status_prefix = "tsig-roll/";

// A node's status of a roll, "tsig-roll/<key>/<node>" = "<id>: done",
// "<id>: restored" or "<id>: failed: <why>", read as peer input by
// roll_status_of: none, never thrown, when it is longer than
// most_status_octets, names another roll's id, or holds a state not known.
constexpr std::size_t most_status_octets = 512;
struct RollStatus {
  enum class State { done, restored, failed };
  State state = State::done;
  std::string why;  // failed: why
};
std::optional<RollStatus> roll_status_of(std::string_view value, std::string_view id);

struct RollSettings {
  std::chrono::seconds lifetime{3600};        // a staged roll older than this aborts
  std::chrono::seconds claimant_window{600};  // a claimant silent this long stops the roll
};

// A roll that cannot be staged, committed or aborted as asked: why, for a 409.
class RollRefused : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Secret files on this host (the certbot inis). A file refused (a symlink,
// one or its directory not owned by the owner, or group- or other-writable)
// throws SecretFileRefused, naming why and never the content.
class SecretFileRefused : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};
class SecretFiles {
 public:
  virtual ~SecretFiles() = default;
  virtual std::string read(const std::filesystem::path& path) = 0;
  // Replaced whole: staged beside it, 0600 before the text, renamed over it.
  virtual void replace(const std::filesystem::path& path, const std::string& text) = 0;
};

// The update keys this node keeps a certbot ini for, from the configuration's
// block update_keys.<key>.certbot_ini: key name, as the store keys it
// (key_name), to an absolute path. None without the block. Throws
// std::runtime_error naming what is wrong: a block or entry that is no
// mapping, a name that is no key name or is named twice, a setting not known,
// a path that is not absolute, or one ini named for two keys.
std::map<std::string, std::filesystem::path> update_key_inis(const YAML::Node& document);

// `ini` with its dns_rfc2136_secret line's value made `secret` (base64), every
// other line, comment and the order kept. Throws std::invalid_argument when it
// has no such line, or more than one.
std::string rewrite_certbot_secret(const std::string& ini, const std::string& secret);

// Stages a roll of the key `name` of the zone `origin`: a next secret from
// `entropy`, sealed by `sealer` to each of `serving` (node id to sealing key).
// Returns the next secret when `external`, and none otherwise. Throws
// RollRefused when a roll is already staged, or when no node claims the key
// and it is not external; NoZone, or std::out_of_range for no such key.
std::optional<std::vector<std::uint8_t>> stage_roll(Zones& zones, const std::string& origin, const std::string& name, const Sealer& sealer,
                                                    const std::map<std::string, Sealer::Octets>& serving, dannan::crypto::Entropy& entropy, std::uint64_t now,
                                                    bool external);
// This node's claim of the key `name`'s certbot ini.
void claim_ini(Zones& zones, const std::string& name, const std::string& node);
// This node's claims made those of `names` alone: each claimed, and any other
// it holds withdrawn, so no roll waits on an ini the node no longer keeps.
// Writes nothing when they already are.
void keep_claims(Zones& zones, const std::set<std::string>& names, const std::string& node);
// Commits an external roll (RollRefused for any other, or none staged).
void commit_roll(Zones& zones, const std::string& origin, const std::string& name);
// Aborts a staged roll (RollRefused when none is staged).
void abort_roll(Zones& zones, const std::string& origin, const std::string& name);

struct RollReport {
  enum class State { none, waiting, stopped, aborting };
  State state = State::none;
  std::string next_id;
  std::map<std::string, std::string> outstanding;  // node -> why it is waited for, or why it stopped the roll
};
// Where the key `name`'s roll stands, the nodes in `retired` not waited for.
RollReport roll_report(Zones& zones, const std::string& name, const std::set<std::string>& retired, std::uint64_t now, const RollSettings& settings);

// This node's part in every staged roll, at `now`: rewrites each ini it
// claims (`inis`, key name to path) to the next secret, or back when
// aborting, and says so; commits a roll every claimant has taken; aborts one
// past its lifetime; drops the next once an abort is done. Returns what to log.
// Outside a roll, an ini left with a secret that no longer signs is given the
// current one.
std::vector<std::string> step_rolls(Zones& zones, const std::string& node, const Sealer& sealer, SecretFiles& files,
                                    const std::map<std::string, std::filesystem::path>& inis, const std::set<std::string>& retired, std::uint64_t now,
                                    const RollSettings& settings);

}  // namespace manannan::daemon
