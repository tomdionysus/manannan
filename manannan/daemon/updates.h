//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Signed dynamic update into the store (spec 8.4): self-registration.
//
// A key is "tsig/<key name>" in manannan/zones: the zone it may change, the
// subtree within it, the lifetime its records get, and its secret sealed to
// each node's sealing key (sealing.h), so any node can take an update and no
// node holds the secret in clear on disk. A node that publishes its sealing
// key after the key was made, or whose sealing is in an older form, is sealed
// to by a node that can open its own, in a register of its own,
// "tsig-seal/<key name>/<node id>", which stands over the key's own sealing
// to that node: a key removed meanwhile is not brought back, since a sealing
// without its key is never read. It carries the id of the key it was made for,
// so that of a key deleted and made again under the same name is not taken for
// the new one's. A deleted key's register stays, saying so: a store older than
// the deletion then has nothing to bring back. A key made or removed writes
// its zone's register too, as the zone has it, so all that is decided from a
// zone's keys is decided again when they change (Zones::change).
//
// An update must be signed (TSIG, under the key's own algorithm: HMAC-SHA256,
// -SHA384 or -SHA512) by a key for its zone; what it
// changes is written as record sets that expire after the key's lifetime
// unless renewed. Its key, its prerequisites and its changes are judged from
// one read of the zone and written on that zone being unchanged; otherwise it
// is judged again, whole. Responses are signed over the request's MAC. All of
// it runs off the query path.
//
// Records at an "_acme-challenge" name (RFC 8555 8.4) are written with
// acme_challenge_ttl, whatever TTL the update gave: a CA validating one
// node's challenge must not be answered from a cache holding another's.
#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

#include "dannan/crypto/ports.h"
#include "manannan/daemon/sealing.h"
#include "manannan/daemon/zones.h"
#include "manannan/dns/name.h"
#include "manannan/dns/tsig.h"

namespace manannan::daemon {

inline constexpr std::uint32_t acme_challenge_ttl = 0;

// A roll staged for a key (key_roll.h): the next secret, sealed to the
// serving nodes, beside the current one until it commits or aborts.
struct UpdateKeyNext {
  std::string id;                             // of the next secret (hex)
  std::map<std::string, std::string> sealed;  // node id -> the next secret sealed to that node (hex)
  std::uint64_t staged = 0;                   // unix seconds
  bool external = false;                      // no node claims it: commits only when told
  bool aborting = false;
  std::set<std::string> restoring;  // aborting: the nodes that took it, each to put its ini back
  bool operator==(const UpdateKeyNext&) const = default;
};

struct UpdateKey {
  std::string name;                           // the TSIG key's name
  std::string zone;                           // the zone it may change
  std::string subtree;                        // names at or below this
  std::uint32_t lifetime = 3600;              // seconds its records live unless renewed
  std::map<std::string, std::string> sealed;  // node id -> its secret sealed to that node (hex)
  std::string id = {};                        // of this making of the key (hex), another each time; empty for 0.5's
  std::optional<UpdateKeyNext> next = {};     // a staged roll, as "next"
  std::string algorithm = {};                 // "hmac-sha384" or "hmac-sha512"; empty for HMAC-SHA256, as 0.5 made every key
  bool update = true;                         // false: for zone transfers only, and an UPDATE it signs is NOTAUTH (Decision 108)
};

// What `algorithm` is stored as in UpdateKey::algorithm.
std::string stored_algorithm(const dns::Name& algorithm);
// The key's TSIG algorithm, and how many octets its secret is made of: its hash's (RFC 8945 6).
dns::Name update_key_algorithm(const UpdateKey& key);
std::size_t update_key_secret_size(const UpdateKey& key);

constexpr const char* update_key_prefix = "tsig/";
constexpr const char* update_seal_prefix = "tsig-seal/";

std::string encode_update_key(const UpdateKey& key);
UpdateKey decode_update_key(const std::string& text);
// Where the key `name`'s secret sealed to `node` is kept: its sealing's context.
std::string update_key_context(const std::string& name, const std::string& node);
// The secret sealed to a node's sealing key `to` under `context`, as
// `sealed` holds it (hex), none when `to` is not a key; and a sealing opened
// with this node's key, none when it cannot be.
std::optional<std::string> seal_secret(const Sealer& sealer, std::span<const std::uint8_t> secret, std::span<const std::uint8_t> to,
                                       const std::string& context);
std::optional<Sealer::Secret> open_secret(const Sealer& sealer, const std::string& sealed, const std::string& context);

// Adds to `counts` the form of each of `node`'s sealings of each key, the
// current secret's and a staged roll's next, as `sealing` opens it.
void count_forms(Zones& zones, const std::string& node, const Sealing& sealing, OlderForms& counts);
// Every update key the store holds, by name, the sealings added since it was
// made in `sealed`; one that cannot be read is left out. Read under `bound`:
// a change's own, or Zones::Bound{} outside any change.
std::map<std::string, UpdateKey> read_update_keys(Zones& zones, const Zones::Bound& bound);
// The keys each zone's acl rules and notify targets name that are no key of
// that zone (removed since), by zone: such a key matches nothing (Decision 108).
std::map<std::string, std::vector<std::string>> dangling_keys(Zones& zones);
// A key made for its zone, over what a deleted one of its name left. Throws
// AlreadyExists when there is one of its name, NoZone when there is no such zone.
void create_update_key(Zones& zones, const UpdateKey& key);
// How create_update_key decides, for Zones::change; `zones` outlives it.
Zones::Decide update_key_creation(Zones& zones, UpdateKey key);
// The key `name` of the zone `origin` removed, and the sealings added to it;
// nothing when the zone has no such key. Throws NoZone when there is no such zone.
void remove_update_key(Zones& zones, const std::string& origin, const std::string& name);
// What removes every key of the zone `origin`, for the zone's own removal.
std::vector<dagda::heads::RegisterOp> update_key_removals(Zones& zones, const std::string& origin, const Zones::Bound& bound);
// Seals each key's secret that `sealer` opens, as `node`'s, to each node of
// `sealers` (node id to sealing public key) it is not yet sealed to in
// `sealer`'s current form, this node among them; and, when this node is among
// them and opens a key, drops the key's sealings to nodes that are not (a
// node that stopped serving), never its own. Returns how many sealings it
// wrote or dropped.
// A sealing's drop waits for a reseed of its zone no later than `deadline`
// (Zones::change): past it, the other keys are still sealed and dropped, and
// then ReseedPending is thrown, so the next load tries again.
std::size_t reseal_update_keys(Zones& zones, const std::string& node, const Sealer& sealer, const std::map<std::string, Sealer::Octets>& sealers,
                               std::optional<dannan::contract::TimePoint> deadline = std::nullopt);

// The most records, questions among them, that a message of 65535 octets
// holds: twelve octets of header, and five for each root-named question. An
// update is read up to this unless dns.update_records sets fewer.
inline constexpr std::size_t default_update_records = (65535 - 12) / 5;

// A request's TSIG checked (RFC 8945 5.2) against every key sealed to `node`
// that `sealer` opens and, when its MAC does not verify, against each staged
// roll's next secret sealed to it (key_roll.h).
struct CheckedRequest {
  dns::TsigCheck check;             // its key unset: `key` holds it
  std::optional<dns::TsigKey> key;  // the key it names, when known
  std::optional<UpdateKey> stored;  // that key as stored, when verified
};
CheckedRequest check_request(std::span<const std::uint8_t> message, Zones& zones, const std::string& node, const Sealer& sealer, std::uint64_t now,
                             const dns::TsigMacs& macs, const Zones::Bound& bound);
// The answer to a request whose TSIG is malformed (FORMERR) or refused
// (NOTAUTH: for BADTIME signed, with the server's time, RFC 8945 5.2.3;
// otherwise under an unsigned TSIG with the error, 5.3.2). `response` gives
// the unsigned answer with an RCODE.
std::vector<std::uint8_t> tsig_failure_answer(const CheckedRequest& checked, const std::function<std::vector<std::uint8_t>(std::uint16_t)>& response,
                                              std::uint64_t now, const dns::TsigMacs& macs);

class Updates {
 public:
  // `sealer` opens this node's sealings and seals to the others; `macs`
  // sign and check the TSIGs. Both outlive this. An update of more than
  // `max_records` records, every section's together, is FORMERR.
  Updates(Zones& zones, std::string node, const Sealer& sealer, const dns::TsigMacs& macs, std::size_t max_records = default_update_records);

  // The response to `message`, an update, at `now` (unix seconds): empty
  // when none should be sent. Waits on the store; never on an io thread.
  // While the zone's reseed is decided it waits no later than `deadline`
  // (Zones::change), and past it answers SERVFAIL, nothing written.
  std::vector<std::uint8_t> handle(std::span<const std::uint8_t> message, std::uint64_t now,
                                   std::optional<dannan::contract::TimePoint> deadline = std::nullopt);
  // reseal_update_keys as this node.
  std::size_t reseal(const std::map<std::string, Sealer::Octets>& sealers, std::optional<dannan::contract::TimePoint> deadline = std::nullopt);

 private:
  Zones& _zones;
  std::string _node;
  const Sealer& _sealer;
  const dns::TsigMacs& _macs;
  std::size_t _max_records;
};

}  // namespace manannan::daemon
