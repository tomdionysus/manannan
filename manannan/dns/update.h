//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Dynamic update (RFC 2136) as a pure step: an update message and the
// zone's record sets in, the response code and the record sets changed
// out. The zone section, the prerequisites (3.2), the key's permission
// (3.3: names within its subtree), the prescan (3.4.1) and the updates
// (3.4.2). The apex SOA and NS are the zone's settings', not an update's:
// changes to them are ignored, as RFC 2136 3.4.2.3 and 3.4.2.4 ignore some.
#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "manannan/dns/message.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/zone.h"

namespace manannan::dns {

inline constexpr std::uint8_t opcode_update = 5;
inline constexpr std::uint16_t rr_class_none = 254;

namespace rcode {
inline constexpr std::uint16_t yxdomain = 6;
inline constexpr std::uint16_t yxrrset = 7;
inline constexpr std::uint16_t nxrrset = 8;
inline constexpr std::uint16_t notauth = 9;
inline constexpr std::uint16_t notzone = 10;
}  // namespace rcode

// The zone's record sets, keyed by lowered owner text and type.
using RecordSets = std::map<std::pair<std::string, std::uint16_t>, RRset>;

struct UpdateChange {
  Name owner;
  std::uint16_t type = 0;
  std::optional<RRset> set;  // nothing: the record set is removed
};

struct UpdateResult {
  std::uint16_t rcode = rcode::noerror;
  std::vector<UpdateChange> changes;
};

// Applies `update` to the zone at `origin` holding `sets`, for a key that
// may change names at or below `subtree`. In a zone the server signs
// (`server_signs`), the types it makes itself (signer_type_name) are its
// own: an update naming one, in a prerequisite or an update, is REFUSED.
UpdateResult apply_update(const Message& update, const Name& origin, const RecordSets& sets, const Name& subtree, bool server_signs = false);

}  // namespace manannan::dns
