//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Signed dynamic update into the store (spec 8.4): self-registration.
//
// Each making of a key is "tsig-key/<id>" in manannan/zones, its id random:
// its name, the zone it may change, the subtree within it, the lifetime its
// records get, and its secret sealed to each node's sealing key (sealing.h),
// so any node can take an update and no node holds the secret in clear on
// disk. Two nodes cut off from each other can each make a key of one name, so
// a name may have several makings, and each signs with its own secret and its
// own rights until the name is rolled or removed: neither secret is lost. Keys
// are merged data: made, rolled and removed on any node, with no agreement
// waited for, and on no zone's serial.
//
// A node that publishes its sealing key after the key was made, or whose
// sealing is in an older form, is sealed to by a node that can open its own,
// in "tsig-seal/<id>/<node id>", which stands over the making's own sealing to
// that node; a sealing without its making is never read. A roll staged for a
// making (key_roll.h) is "tsig-next/<id>". A removal is "tsig-gone/<id>",
// kept: whatever another side, or a store older than it, writes of that making
// afterwards, it stays removed.
//
// 0.5 kept a key as "tsig/<key name>" and its added sealings as
// "tsig-seal/<key name>/<node id>", marked with the key's id: both are read,
// and such a key is one of its name's makings. Its removal and its roll go by
// its id or, for one with none, its name.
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
  bool older = false;                         // kept by its name, as 0.5 kept every key
  std::vector<UpdateKey> others = {};         // of read_update_keys: the other live makings of its name
};

// What `algorithm` is stored as in UpdateKey::algorithm.
std::string stored_algorithm(const dns::Name& algorithm);
// The key's TSIG algorithm, and how many octets its secret is made of: its hash's (RFC 8945 6).
dns::Name update_key_algorithm(const UpdateKey& key);
std::size_t update_key_secret_size(const UpdateKey& key);

constexpr const char* update_making_prefix = "tsig-key/";
constexpr const char* update_seal_prefix = "tsig-seal/";
constexpr const char* update_next_prefix = "tsig-next/";
constexpr const char* update_gone_prefix = "tsig-gone/";
constexpr const char* update_key_prefix = "tsig/";  // 0.5's

std::string encode_update_key(const UpdateKey& key);
UpdateKey decode_update_key(const std::string& text);
std::string encode_update_next(const UpdateKeyNext& next);
UpdateKeyNext decode_update_next(const std::string& text);
// What a making's removal and roll go by: its id or, for one of 0.5's with none, its name.
std::string update_key_id(const UpdateKey& key);
// The register a making is kept in.
std::string update_key_register(const UpdateKey& key);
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
// Every live making of every key, 0.5's first and then by id: the sealings
// added since it was made in `sealed`, and a roll staged for it in `next`; one
// that cannot be read is left out. Read under `bound`: a change's own, or
// Zones::Bound{} outside any change.
std::vector<UpdateKey> read_makings(Zones& zones, const Zones::Bound& bound);
// The same by name, one making for each: the one a roll is staged for, if any,
// and otherwise the first; the others of its name are in `others`.
std::map<std::string, UpdateKey> read_update_keys(Zones& zones, const Zones::Bound& bound);
// Of the key as read_update_keys gives it, its makings for `zone` alone, in the
// same form; none when it has none there.
std::optional<UpdateKey> key_of_zone(const UpdateKey& key, const std::string& zone);
// The keys each zone's acl rules and notify targets name that are no key of
// that zone (removed since), by zone: such a key matches nothing (Decision 108).
std::map<std::string, std::vector<std::string>> dangling_keys(Zones& zones);
// A key made for its zone, by a random id in hex. Judged from what this node
// holds: throws AlreadyExists when that has one of its name, NoZone when it
// has no such zone, std::invalid_argument for an id that is not one.
void create_update_key(Zones& zones, const UpdateKey& key);
// Every making of the key `name` of the zone `origin` that this node holds
// removed; nothing when there is none. Throws NoZone when there is no such zone.
void remove_update_key(Zones& zones, const std::string& origin, const std::string& name);
// Adds to `writes` what removes the making `key`.
void add_making_removal(Zones& zones, const UpdateKey& key, const Zones::Bound& bound, RegisterWrites& writes);
// What removes every key of the zone `origin`, for the zone's own removal.
std::vector<dagda::heads::RegisterOp> update_key_removals(Zones& zones, const std::string& origin, const Zones::Bound& bound);
// Seals each key's secret that `sealer` opens, as `node`'s, to each node of
// `sealers` (node id to sealing public key) it is not yet sealed to in
// `sealer`'s current form, this node among them; and, when this node is among
// them and opens a key, drops the key's sealings to nodes that are not (a
// node that stopped serving), never its own. Returns how many sealings it
// wrote or dropped.
std::size_t reseal_update_keys(Zones& zones, const std::string& node, const Sealer& sealer, const std::map<std::string, Sealer::Octets>& sealers);

// The most records, questions among them, that a message of 65535 octets
// holds: twelve octets of header, and five for each root-named question. An
// update is read up to this unless dns.update_records sets fewer.
inline constexpr std::size_t default_update_records = (65535 - 12) / 5;

// A request's TSIG checked (RFC 8945 5.2) against each making of the key it
// names that is sealed to `node` and `sealer` opens and, when its MAC verifies
// under none, against each one's staged next secret (key_roll.h).
struct CheckedRequest {
  dns::TsigCheck check;             // its key unset: `key` holds it
  std::optional<dns::TsigKey> key;  // the key it names, when known
  std::optional<UpdateKey> stored;  // the making of it that verified
  bool unopened = false;            // refused, but a making of that key is not one this node can open yet: it may have signed it
};
CheckedRequest check_request(std::span<const std::uint8_t> message, Zones& zones, const std::string& node, const Sealer& sealer, std::uint64_t now,
                             const dns::TsigMacs& macs, const Zones::Bound& bound);
// The answer to a request whose TSIG is malformed (FORMERR) or refused
// (NOTAUTH: for BADTIME signed, with the server's time, RFC 8945 5.2.3;
// otherwise under an unsigned TSIG with the error, 5.3.2), or SERVFAIL when
// this node cannot tell, so that the client asks another. `response` gives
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
  std::size_t reseal(const std::map<std::string, Sealer::Octets>& sealers);

 private:
  Zones& _zones;
  std::string _node;
  const Sealer& _sealer;
  const dns::TsigMacs& _macs;
  std::size_t _max_records;
};

}  // namespace manannan::daemon
