//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin API's routes (spec 11.2), as pure functions of a call and a
// backend, with no HTTP server: Dannan 0.13.0's server mounts the table.
//
// Every route is named once, here, with the role it needs. A zone and its
// record sets are merged data: a change may carry If-Held with the ETag it was
// made from, judged on what this node holds (412 not_held), and never a tag in
// If-Match, which promises a decision. A key's roll is decided: its commit and
// abort need If-Match with its ETag. Failures answer {"error":{"code","message"}}.
#pragma once
#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "dannan/admin/lists.h"
#include "manannan/admin/model.h"
#include "manannan/admin/roles.h"
#include "manannan/daemon/key_roll.h"
#include "manannan/daemon/late_inbox.h"
#include "manannan/daemon/threshold.h"

namespace manannan::admin {

// One request, as the server hands it over.
struct Call {
  std::string method;                             // "GET", "POST", "PUT", "PATCH", "DELETE"
  std::map<std::string, std::string> parameters;  // the route's {name} captures, decoded
  std::multimap<std::string, std::string> query;
  std::optional<std::string> if_match;
  std::optional<std::string> if_held;
  std::optional<json::value> body;  // none: no body
  Identity identity;
  std::int64_t now_ns = 0;  // wall nanoseconds
  // A list's page bounds: the kit's (ApiOptions page_default and page_ceiling).
  dannan::admin::Paging paging{};
};

// The answer.
struct Reply {
  int status = 200;
  json::value body{};
  std::string etag{};      // none: ""
  std::string location{};  // a created resource's path, or ""
};

// A registry record in the store, and one removed with where its deletion
// at the registry stands; each record as one line of YAML flow.
struct UpstreamRecord {
  std::string plugin;
  std::string digest;
  std::string node;
  std::string record;
};
struct UpstreamRemoval {
  std::string plugin;
  std::string digest;
  std::string node;
  std::string record;
  bool owed = true;
  std::string outcome;
  std::string evidence;
};
// A registry in the store: the settings every node shares, and the names of
// those kept secret, which each node sets for itself.
struct UpstreamRegistry {
  std::string plugin;
  json::object settings;
  std::vector<std::string> secrets;
};
struct Upstreams {
  std::vector<UpstreamRegistry> registries;
  std::vector<UpstreamRecord> records;
  std::vector<UpstreamRemoval> removed;
};
// What adding a record did: written (and whether a removal was cleared),
// kept (the node already keeps it), no registry of the plugin in the store,
// or bound to `holder`, another node.
struct AddedUpstream {
  enum class Outcome : std::uint8_t { added, kept, no_registry, bound };
  Outcome outcome = Outcome::added;
  std::string digest;
  std::string holder;
  bool cleared = false;
};

// What setting a registry's settings did, and removing a registry.
enum class PutUpstream : std::uint8_t { founded, replaced, kept };
enum class RemovedUpstream : std::uint8_t { removed, absent, has_records };

// The late writes one node asks the operator about (daemon/late_inbox.h).
struct LateData {
  std::string node;
  std::vector<daemon::LateInbox::Item> asked;
};

// What the routes read and write. The daemon's runs over Zones and the admin
// space; the tests' is in memory. Each call may block. A refusal of what was
// asked throws std::invalid_argument (400), a zone that is not there
// daemon::NoZone (404), what is there already daemon::AlreadyExists (409), and
// a store that cannot be reached std::runtime_error (503).
//
// A `read` is the stamp of the zone the route decided from: a zone that has
// another by the time of the write, or is gone, is left as it is, and
// daemon::ZoneChanged is thrown (412).
class Backend {
 public:
  virtual ~Backend() = default;
  virtual std::vector<std::string> origins() = 0;
  virtual std::optional<daemon::ZoneState> zone(const std::string& origin) = 0;
  virtual void create_zone(const std::string& origin, const daemon::ZoneSettings& zone) = 0;
  virtual void put_zone(const std::string& origin, const daemon::ZoneSettings& zone, std::uint64_t read) = 0;
  // Its update keys go with it: a zone made again under its name opens to none.
  virtual void remove_zone(const std::string& origin, std::uint64_t read) = 0;
  // Writes the resolved changes whole and records the batch, whose id and
  // time the route has set.
  virtual void submit(const Batch& batch, const Resolved& resolved, std::uint64_t read) = 0;
  virtual std::optional<Batch> batch(const std::string& origin, const std::string& id) = 0;
  // 128 random bits as 32 lowercase hex digits.
  virtual std::string new_id() = 0;
  // The nodes the roster knows, by id.
  virtual std::vector<NodeInfo> nodes() = 0;
  virtual ClusterStatus status() = 0;
  // None: no such zone.
  virtual std::optional<DnssecState> dnssec(const std::string& origin) = 0;
  // Records a change made (spec 9.3). Never throws: the change stands, and a
  // record that cannot be written is told to the node's log.
  virtual void record(const AuditEntry& entry) noexcept = 0;
  // The newest entries first, older than the id `before` when given, at most
  // `limit`.
  virtual std::vector<AuditEntry> audit(const std::optional<std::string>& before, std::size_t limit) = 0;
  // The keys for signed dynamic updates (spec 8.4), every zone's, by name;
  // their secrets only sealed. A key made or removed moves its zone's stamp.
  virtual std::map<std::string, daemon::UpdateKey> update_keys() = 0;
  virtual void create_update_key(const daemon::UpdateKey& key) = 0;
  // Removes the key `name` of the zone `origin`; nothing when it has none.
  virtual void remove_update_key(const std::string& origin, const std::string& name) = 0;
  // Each node's published sealing key, by node id: those a key is sealed to.
  virtual std::map<std::string, daemon::Sealer::Octets> sealing_keys() = 0;
  // `secret` sealed to the sealing key `to` under `context`, as an update
  // key holds it (hex); none when `to` is not a key it seals to.
  virtual std::optional<std::string> seal(std::span<const std::uint8_t> secret, std::span<const std::uint8_t> to, const std::string& context) = 0;
  // `size` random octets, for a key's secret.
  virtual std::vector<std::uint8_t> random_octets(std::size_t size) = 0;
  // An update key's explicit roll (daemon/key_roll.h, Decision 74), the key
  // checked by the route. A roll refused as asked throws daemon::RollRefused
  // (409). stage_roll returns the next secret only when `external`.
  virtual std::optional<std::vector<std::uint8_t>> stage_roll(const std::string& origin, const std::string& name, bool external) = 0;
  virtual void commit_roll(const std::string& origin, const std::string& name) = 0;
  virtual void abort_roll(const std::string& origin, const std::string& name) = 0;
  // Where the key's roll stands at `now` (unix seconds), retired nodes not
  // waited for.
  virtual daemon::RollReport roll_report(const std::string& name, std::uint64_t now) = 0;
  // The registries in the store, their records and those removed (daemon::Upstream).
  virtual Upstreams upstreams() = 0;
  // Removes a record for good, its deletion at the registry owed; false when
  // there is no such record.
  virtual bool remove_upstream_record(const std::string& plugin, const std::string& digest) = 0;
  // Sets the shared settings of the registry `plugin`, whole, given as JSON
  // text; it is founded when the store lacks it. Settings its kind's check
  // refuses throw std::invalid_argument naming why.
  virtual PutUpstream put_upstream(const std::string& plugin, const std::string& settings) = 0;
  // Removes a registry that has no records.
  virtual RemovedUpstream remove_upstream(const std::string& plugin) = 0;
  // Adds a record, given as JSON text, to the registry `plugin`, bound to the
  // node `node`; a record the node's check refuses throws
  // std::invalid_argument naming why.
  virtual AddedUpstream add_upstream_record(const std::string& plugin, const std::string& node, const std::string& record) = 0;
  // The operator's ask to retire a key holder (Decisions 132, 134), asked at
  // `now` (unix seconds) and standing for the node's retire_after; one refused
  // throws daemon::Threshold::RetireRefused (409, its code). And the asks
  // standing, with their answers.
  virtual daemon::Threshold::RetireAsk ask_retire(const std::string& node, std::uint64_t now) = 0;
  virtual std::vector<daemon::Threshold::RetireAsk> retire_asks() = 0;
  // Forgets a member from the agreed roster on this node alone, unfenced
  // (Decision 138): whether it was in the roster; one refused throws
  // daemon::Threshold::RetireRefused.
  virtual bool forget_member(const std::string& node) = 0;
  // The late writes this node asks about, no other node's; one with its
  // values, none when it is no longer asked; and the operator's answer.
  virtual LateData late_data() = 0;
  virtual std::optional<daemon::LateWrite> read_late(const daemon::LateInbox::Item& item) = 0;
  virtual daemon::LateInbox::Answered answer_late(const daemon::LateInbox::Item& item, bool keep) = 0;
};

struct Route {
  std::string method;
  std::string pattern;  // "/api/v1/zones/{zone}"
  Need need;
  std::function<Reply(const Call&, Backend&)> handle;
  bool batch = false;  // a change batch: its body bounded by MountOptions::batch_limit, not body_limit
  // A list (Decision 145): its fields and default order, which the OpenAPI
  // document names as its sort, filter[...] and q; none for other routes.
  const dannan::admin::ListSchema* list = nullptr;
};

// The table, in the order the server tries them.
const std::vector<Route>& routes();

// A call to `route`: the caller's scope checked (403), then its reach: a
// zone outside its limit is not there (404), a cluster route refused (403).
// Then the handler run, and every failure turned into its error body, its
// code the contract's (Decision 144). The kit checks the scope first on a
// served call; this checks it again for a call made directly.
Reply dispatch(const Route& route, const Call& call, Backend& backend);

// The contract's error code for one of ours at `status` (Decision 144): the
// kit's table's where it says the same thing (every 404 not_found, exists
// duplicate, precondition_failed changed, precondition_required
// if_match_required), no_majority as it is, and manannan.<code> otherwise.
std::string kit_code(int status, const std::string& code);

}  // namespace manannan::admin
