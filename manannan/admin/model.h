//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin API's resources as JSON (spec 11.1 and 11.2): zones, record sets
// and change batches. Reading is strict (reader.h); writing leaves out what
// is at its default.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "manannan/admin/reader.h"
#include "manannan/daemon/zones.h"

namespace manannan::admin {

// A zone: {"name", "primary", "contact", "refresh", "retry", "expire",
// "minimum", "ttl", "ns", "dnssec", "nsec"}. On reading, each field but
// primary, contact and ns may be left out for its default; `name` is read
// only when `with_name`, since a zone's own route names it.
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

// A strong ETag from a stamp: "\"<16 hex digits>\"".
std::string etag(std::uint64_t stamp);

}  // namespace manannan::admin
