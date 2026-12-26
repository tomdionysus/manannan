//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin API's resources as JSON (spec 11.1 and 11.2): zones, record sets
// and change batches. Reading is strict (reader.h); writing leaves out what
// is at its default.
#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "manannan/admin/reader.h"
#include "manannan/daemon/updates.h"
#include "manannan/daemon/zones.h"

namespace manannan::admin {

// A zone: {"name", "primary", "contact", "refresh", "retry", "expire",
// "minimum", "ttl", "ns", "dnssec", "nsec", "acl": [{"action", "networks",
// "keys", "deny"}], "transfer_from_notify", "notify": [{"address", "key"?}],
// "notify_ns", "provide_ixfr"} (Decision 108). On reading, each field but
// primary, contact and ns may be left out for its default; `name` is read
// only when `with_name`, since a zone's own route names it. An acl rule's
// action is "transfer"; its networks ADDRESS/PREFIX; a notify address
// ADDRESS or ADDRESS:PORT, stored with its port (53 when none is given).
json::object zone_json(const std::string& origin, const daemon::ZoneSettings& zone);
daemon::ZoneSettings read_zone(const json::value& value, bool with_name, std::string* name = nullptr);
// The same fields, each optional, over `zone` as it is (PATCH).
daemon::ZoneSettings patch_zone(const json::value& value, daemon::ZoneSettings zone);

// A record set: {"name", "type", "ttl", "records", "nodes", "internal",
// "view", "service": {"advert", "follow_health", "port", "priority",
// "weight"}}. name and type are required; ttl defaults to 300.
json::object record_set_json(const daemon::RecordSet& set);
daemon::RecordSet read_record_set(const json::value& value);
// The set with its owner and type as the store keys them (lowercase and
// absolute, the type's canonical text); a 400 for either that is not one.
daemon::RecordSet keyed(daemon::RecordSet set);

// A change batch (spec 11.1): CREATE, UPSERT and DELETE actions on record
// sets, applied whole or not at all.
enum class Action { create, upsert, remove };
struct Change {
  Action action = Action::upsert;
  daemon::RecordSet set;
};
// {"comment"?, "changes": [{"action", "record_set"}]}, at most
// `most_changes` changes and at least one.
struct ChangeRequest {
  std::string comment;
  std::vector<Change> changes;
};
ChangeRequest read_change_request(const json::value& value, std::size_t most_changes = 1000);

// PENDING until every live serving node holds the batch, INSYNC after that;
// SUPERSEDED once a record set it wrote holds something else, a later change
// or one that won a merge over it. A node that is down holds nothing at
// PENDING; a live serving node that lacks the batch is listed as behind.
enum class BatchStatus { pending, insync, superseded };
struct Batch {
  std::string id;  // 32 lowercase hex digits
  std::string zone;
  std::string comment;
  // As submitted; a batch read back from the store holds each set's owner,
  // type and view alone.
  std::vector<Change> changes;
  std::string submitted_by;  // the identity's subject
  std::int64_t submitted_ns = 0;
  BatchStatus status = BatchStatus::pending;
  std::vector<std::string> behind{};  // node ids, while PENDING
};
// {"id", "zone", "status", "submitted_by", "submitted_ns", "comment"?,
// "changes": [{"action", "name", "type", "view"?}], "behind"?}: what each
// change named, not its records, as Route 53's GetChange.
json::object batch_json(const Batch& batch);

const char* action_name(Action action);
const char* status_name(BatchStatus status);

// The changes resolved against the zone's record sets as they stand, in
// order: CREATE needs the set absent, DELETE needs it present and equal to
// the one given, UPSERT either. What is left to write and to remove; each
// set at most once. A refusal is an ApiError, 400 "conflict" naming it.
struct Resolved {
  std::vector<daemon::RecordSet> puts;
  std::vector<daemon::SetKey> removes;
};
Resolved resolve(const std::vector<daemon::ZoneState::Stored>& sets, const std::vector<Change>& changes);

// In a zone with dnssec on, the server signs the zone and makes its DNSKEY,
// RRSIG, NSEC, NSEC3, NSEC3PARAM, CDS and CDNSKEY records itself: a CREATE
// or UPSERT of one of those types is an ApiError, 400 "signed_type" naming
// it. A DELETE is taken, so a set stored before can be removed.
void refuse_signer_types(const std::vector<Change>& changes);

// A strong ETag from a stamp: "\"<16 hex digits>\"".
std::string etag(std::uint64_t stamp);

// A node as the API shows it (spec 11.1): its addresses and when it observed
// them, whether the roster has it active, whether it is reachable from
// outside, whether it serves the zones, and its health.
struct NodeInfo {
  std::string id;  // 32 lowercase hex digits
  std::string ipv4{};
  std::string ipv6{};
  std::int64_t observed_ns = 0;  // none: 0
  bool active = false;
  bool public_path = false;
  bool serves = false;
  std::uint8_t health = 0;  // 0 ready, 1 degraded, 2 draining, 3 not ready
};
// {"id", "ipv4"?, "ipv6"?, "observed_ns"?, "active", "public", "serves", "health"}.
json::object node_json(const NodeInfo& node);

// The cluster as the answering node sees it.
struct ClusterStatus {
  std::string node;     // the answering node's id
  std::string version;  // Manannan's
  std::vector<NodeInfo> nodes;
  std::size_t zones = 0;
  std::vector<std::string> repairs;                           // what the last build of the zones dropped
  std::size_t sealed_custody_v1 = 0;                          // values sealed to the answering node's custody version 1 key
  std::size_t sealed_box = 0;                                 // and in 0.5's X25519 box (Decision 79)
  std::string standing = "member";                            // with the cluster's founding: "member", "unfounded" or "not_founded"
  std::string found_command{};                                // while it waits, the command that founds the cluster
  std::string journal_off{};                                  // why this node does not journal zone changes; empty while it does
  std::map<std::string, std::string> unbuilt{};               // journalled zones not served here, each with why (Decision 100)
  std::map<std::string, std::vector<std::string>> damaged{};  // their entries and snapshots found damaged, by key
  std::uint64_t tcp_refused = 0;                              // DNS connections over TCP closed past dns.tcp_connections or dns.tcp_per_client
  std::map<std::string, std::size_t> waiting{};               // accepted changes that wait on this node to be numbered, by zone (Decision 168)
  std::uint64_t reseed_waits_refused = 0;                     // changes refused when their deadline passed while their zone's reseed was decided
  // The materialiser (Decision 121): the bound and service sets it stored, those of them stored back to the value before,
  // the expired sets it removed, and the sets transfers left out for never having been stored resolved; its changes whose
  // outcome is not known here, the sets due whose register was gone by the decision (Decision 122), the sets whose
  // resolution failed otherwise; the stamp-keeping puts passed over where their register was gone as the entry was applied;
  // and the transfers answered SERVFAIL because the stored build at the served serial failed.
  std::uint64_t materialised_writes = 0;
  std::uint64_t materialised_restores = 0;
  std::uint64_t expired_removed = 0;
  std::uint64_t unresolved_left_out = 0;
  std::uint64_t materialised_unknown = 0;
  std::uint64_t materialised_absent = 0;
  std::uint64_t keeps_absent = 0;
  std::uint64_t materialise_failures = 0;
  std::uint64_t stored_build_failures = 0;
  // S4: the refresh changes this node made, and the stored signatures they signed again.
  std::uint64_t refreshed_entries = 0;
  std::uint64_t refreshed_signatures = 0;
  std::map<std::string, std::vector<std::string>> dangling{};  // keys zones' acl rules and notify targets name that are no key of theirs (Decision 108)
  // The threshold key's signatures over the zones' DNSKEY sets (Decision 118): how many loads found one due to be made
  // again and not made, how many found one run out, and each zone's as the last load served it.
  std::uint64_t key_set_signatures_due = 0;
  std::uint64_t key_set_signatures_expired = 0;
  std::map<std::string, daemon::Snapshot::KeySetSignature> key_set_signatures{};
};
// {"node", "version", "founding": {"standing", "command"?}, "nodes": {"known", "active", "serving"}, "zones", "repairs",
//  "sealed_older": {"custody_v1", "box"}, "journal": {"journalled", "why"?, "waiting": {zone: count}, "reseed_waits_refused"},
//  "unbuilt": {zone: why}, "damaged": {zone: [key]}, "dns": {"tcp_refused"},
//  "materialise": {"writes", "restores", "expired_removed", "unresolved_left_out", "unknown", "absent", "failures",
//  "stored_build_failures"},
//  "dangling": {zone: [key]}, "dnssec": {"key_set_signatures_due", "key_set_signatures_expired",
//  "zones": {zone: {"key_set_signature_expiration", "key_set_signature_due", "key_set_signature_expired"}}}}.
json::object status_json(const ClusterStatus& status);

// A zone's DNSSEC as Route 53's signing page shows it (spec 11.1): whether it
// is signed and how it denies, the DNSKEY set (the key-signing key and each
// node's zone-signing keys), the DS to give the parent, when the DNSKEY
// set's signature runs out, and the threshold key's holders.
struct DnssecKey {
  std::string role;  // "KSK" or "ZSK"
  std::uint16_t key_tag = 0;
  std::uint8_t algorithm = 0;
  std::string node{};    // a zone-signing key's node; "" for the key-signing key
  std::string dnskey{};  // the DNSKEY RDATA in presentation form
};
struct DnssecState {
  bool signing = false;
  bool nsec = false;
  std::vector<DnssecKey> keys{};
  std::vector<std::string> ds{};   // DS RDATA in presentation form, SHA-256
  std::uint32_t signed_until = 0;  // Unix seconds; 0: the DNSKEY set is not signed yet
  std::uint32_t threshold = 0;     // t of the holders; 0: no key-signing key yet
  std::vector<std::string> holders{};
};
json::object dnssec_json(const DnssecState& state);

// One change through the API (spec 9.3): who made it, when, what it did, to
// what, and, for a change batch, its id; for an update key, its name.
struct AuditEntry {
  std::string id;  // ordered by time: 20 decimal digits of wall nanoseconds, '-', 8 hex digits
  std::int64_t at_ns = 0;
  std::string who;
  std::string action;  // "zone.create", "zone.update", "zone.delete", "changes.submit", "key.create", "key.delete"
  std::string target;  // the zone
  std::string detail{};
};
json::object audit_json(const AuditEntry& entry);

// A key for signed dynamic updates to a zone (spec 8.4): {"name", "zone",
// "subtree", "lifetime", "algorithm", "update", "nodes"}, nodes being those its
// secret is sealed to; never the secret. Asked for as {"name", "subtree",
// "lifetime", "algorithm", "update"}: update false makes a key for zone
// transfers only (Decision 108), true by default; the name is the TSIG key's; the subtree, at or
// below the zone, defaults to the zone; the lifetime its records get defaults
// to 3600 seconds, from 60 to 604800; the algorithm, "hmac-sha256" (the
// default), "hmac-sha384" or "hmac-sha512", in any case.
struct UpdateKeyRequest {
  std::string name;
  std::string subtree;
  std::uint32_t lifetime = 3600;
  std::string algorithm{};  // as UpdateKey stores it
  bool update = true;
};
UpdateKeyRequest read_update_key_request(const json::value& value, const std::string& origin);
json::object update_key_json(const daemon::UpdateKey& key);
constexpr std::uint32_t least_key_lifetime = 60;
constexpr std::uint32_t most_key_lifetime = 604800;

}  // namespace manannan::admin
