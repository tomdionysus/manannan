//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Signed dynamic update into the store (spec 8.4): self-registration.
//
// A key is "tsig/<key name>" in manannan/zones: the zone it may change, the
// subtree within it, the lifetime its records get, and its secret sealed to
// each node's sealing key, so any node can take an update and no node holds
// the secret in clear on disk. A node that publishes its sealing key after the
// key was made is sealed to by a node that can open it, in a register of its
// own, "tsig-seal/<key name>/<node id>": a key removed meanwhile is not
// brought back, since a sealing without its key is never read. An update must be signed (TSIG, HMAC-SHA256)
// by a key for its zone; what it changes is written as record sets that
// expire after the key's lifetime unless renewed. Responses are signed over
// the request's MAC. All of it runs off the query path.
//
// Records at an "_acme-challenge" name (RFC 8555 8.4) are written with
// acme_challenge_ttl, whatever TTL the update gave: a CA validating one
// node's challenge must not be answered from a cache holding another's.
#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "manannan/daemon/threshold.h"
#include "manannan/daemon/zones.h"

namespace manannan::daemon {

inline constexpr std::uint32_t acme_challenge_ttl = 0;

struct UpdateKey {
  std::string name;                           // the TSIG key's name
  std::string zone;                           // the zone it may change
  std::string subtree;                        // names at or below this
  std::uint32_t lifetime = 3600;              // seconds its records live unless renewed
  std::map<std::string, std::string> sealed;  // node id -> its secret sealed to that node (hex)
};

constexpr const char* update_key_prefix = "tsig/";
constexpr const char* update_seal_prefix = "tsig-seal/";

std::string encode_update_key(const UpdateKey& key);
UpdateKey decode_update_key(const std::string& text);
// The secret sealed to a node's sealing key, as `sealed` holds it; and
// opened with the node's keys, none when it cannot be.
std::string seal_secret(std::span<const std::uint8_t> secret, const std::array<std::uint8_t, 32>& node_public_key);
std::optional<std::vector<std::uint8_t>> open_secret(const std::string& sealed, const BoxKeys& box);

// Every update key the store holds, by name, the sealings added since it was
// made in `sealed`; one that cannot be read is left out.
std::map<std::string, UpdateKey> read_update_keys(Zones& zones);
// A key written whole, replacing one of its name and the sealings added to
// it; and one removed with them.
void put_update_key(Zones& zones, const UpdateKey& key);
void remove_update_key(Zones& zones, const std::string& name);
// Seals each key's secret that `box` opens to each node of `sealers` (node
// id to sealing public key) it is not yet sealed to. Returns how many it
// wrote.
std::size_t reseal_update_keys(Zones& zones, const std::string& node, const BoxKeys& box, const std::map<std::string, std::array<std::uint8_t, 32>>& sealers);

class Updates {
 public:
  Updates(Zones& zones, std::string node, BoxKeys box);

  // The response to `message`, an update, at `now` (unix seconds): empty
  // when none should be sent. Waits on the store; never on an io thread.
  std::vector<std::uint8_t> handle(std::span<const std::uint8_t> message, std::uint64_t now);
  // reseal_update_keys as this node.
  std::size_t reseal(const std::map<std::string, std::array<std::uint8_t, 32>>& sealers);

 private:
  Zones& _zones;
  std::string _node;
  BoxKeys _box;
};

}  // namespace manannan::daemon
