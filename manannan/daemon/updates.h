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
// the secret in clear on disk. An update must be signed (TSIG, HMAC-SHA256)
// by a key for its zone; what it changes is written as record sets that
// expire after the key's lifetime unless renewed. Responses are signed over
// the request's MAC. All of it runs off the query path.
#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "manannan/daemon/threshold.h"
#include "manannan/daemon/zones.h"

namespace manannan::daemon {

struct UpdateKey {
  std::string name;                           // the TSIG key's name
  std::string zone;                           // the zone it may change
  std::string subtree;                        // names at or below this
  std::uint32_t lifetime = 3600;              // seconds its records live unless renewed
  std::map<std::string, std::string> sealed;  // node id -> its secret sealed to that node (hex)
};

std::string encode_update_key(const UpdateKey& key);
UpdateKey decode_update_key(const std::string& text);
// The secret sealed to a node's sealing key, as `sealed` holds it.
std::string seal_secret(std::span<const std::uint8_t> secret, const std::array<std::uint8_t, 32>& node_public_key);

class Updates {
 public:
  Updates(Zones& zones, std::string node, BoxKeys box);

  // The response to `message`, an update, at `now` (unix seconds): empty
  // when none should be sent. Waits on the store; never on an io thread.
  std::vector<std::uint8_t> handle(std::span<const std::uint8_t> message, std::uint64_t now);

 private:
  Zones& _zones;
  std::string _node;
  BoxKeys _box;
};

}  // namespace manannan::daemon
