//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The daemon's backend for the admin API: zones and record sets in the store
// (daemon::Zones), and each change batch's record written in the batch's own
// commit, so a batch and its record are applied whole or not at all.
//
// A batch's record holds its comment, who and when, what each change named,
// and what it wrote: each record set put, with a digest of its stored value,
// and each removed. Its status (spec 11.1):
// - SUPERSEDED once a set it wrote holds something else, or a set it removed
//   is back: a later change, or one that won a merge over it;
// - INSYNC once every live node serving the zones has acknowledged it, each
//   from the snapshot it serves (daemon::Zones::acknowledge);
// - PENDING until then, with the live serving nodes that lack it listed as
//   behind. A node that is down holds nothing at PENDING.
//
// The change log is the admin space's (daemon::AdminLog), each entry as
// JSON. The nodes, the status and the threshold key come from the node.
#pragma once
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "dannan/crypto/ports.h"
#include "manannan/admin/routes.h"
#include "manannan/daemon/admin_log.h"
#include "manannan/daemon/majority.h"
#include "manannan/daemon/threshold.h"
#include "manannan/daemon/upstream.h"
#include "manannan/daemon/zones.h"

namespace manannan::admin {

// A zone's DNSSEC from what the stores hold: its settings, every node's
// published zone-signing keys ("dnskey/<node>": comma-separated hex DNSKEY
// RDATA, as daemon::Zones keeps them), and the threshold key with the
// zone's signed DNSKEY set where there are any. A published key that is not
// an Ed25519 DNSKEY is left out, as the zone's build leaves it out. The DS
// digests are `sha256`'s (RFC 4509).
DnssecState dnssec_state(const std::string& origin, const daemon::ZoneSettings& settings, const std::map<std::string, std::string>& published,
                         const std::optional<daemon::ThresholdKey>& key, const std::optional<daemon::SignedKeySet>& signed_set,
                         const dannan::crypto::Hash& sha256);

// A change log entry as stored, and read back; read_audit_entry throws
// std::runtime_error for a value that is not one.
std::string encode_audit_entry(const AuditEntry& entry);
AuditEntry read_audit_entry(const std::string& id, const std::string& value);

// What the node gives the backend beyond the stores.
struct NodeSources {
  // Which side of a split this node is on: an update key made or removed, and
  // a roll staged, committed or aborted, throw daemon::NoMajority (409
  // no_majority) on the minority side, with nothing written (Decision 139).
  std::function<daemon::Majority()> majority;
  // The nodes the roster knows, with their addresses; a node serves when its
  // roster record carries daemon::serves_advert.
  std::function<std::vector<NodeInfo>()> nodes;
  // The nodes as this node knows them now, for checking a batch's sets bound
  // to nodes or a service as the zone would answer them.
  std::function<daemon::Bindings()> bindings;
  // The answering node, its version and the last build's repairs; the
  // backend fills in the nodes and the number of zones.
  std::function<ClusterStatus()> status;
  // The threshold key, and a zone's signed DNSKEY set; none where there is none.
  std::function<std::optional<daemon::ThresholdKey>()> key;
  std::function<std::optional<daemon::SignedKeySet>(const std::string& origin)> signed_set;
  // Each node's published sealing key, by node id; none where there is none.
  std::function<std::map<std::string, daemon::Sealer::Octets>()> sealing_keys;
  // A secret sealed with this node's sealer, as Backend::seal says.
  std::function<std::optional<std::string>(std::span<const std::uint8_t> secret, std::span<const std::uint8_t> to, const std::string& context)> seal;
  // A roll staged with this node's sealer to the serving nodes' sealing
  // keys, as daemon::stage_roll; std::runtime_error (503) on a node that has
  // no sealer.
  std::function<std::optional<std::vector<std::uint8_t>>(const std::string& origin, const std::string& name, bool external)> stage_roll;
  // The nodes the threshold has retired, and the roll's settings.
  std::function<std::set<std::string>()> retired;
  daemon::RollSettings roll_settings{};
  // The registries, records and removals as the API shows them (upstreams_of),
  // and a record removed for good (daemon::Upstream::remove_record).
  std::function<Upstreams()> upstreams;
  std::function<bool(const std::string& plugin, const std::string& digest)> remove_upstream_record;
  // A registry's settings put, after the kind's check, and a registry removed
  // (daemon::Upstream::put_settings and remove_registry).
  std::function<PutUpstream(const std::string& plugin, const std::string& settings)> put_upstream;
  std::function<RemovedUpstream(const std::string& plugin)> remove_upstream;
  // A record added (daemon::Upstream::add_record, after the node's checks).
  std::function<AddedUpstream(const std::string& plugin, const std::string& node, const std::string& record)> add_upstream_record;
  // The operator's ask to retire a holder, asked at `now` (Backend::ask_retire),
  // and the asks standing.
  std::function<daemon::Threshold::RetireAsk(const std::string& node, std::uint64_t now)> ask_retire;
  std::function<std::vector<daemon::Threshold::RetireAsk>()> retire_asks;
  // A member forgotten on the operator's word (Backend::forget_member).
  std::function<bool(const std::string& node)> forget_member;
  // The late writes this node asks about (Backend::late_data, read_late and answer_late).
  std::function<LateData()> late_data;
  std::function<std::optional<daemon::LateWrite>(const daemon::LateInbox::Item& item)> read_late;
  std::function<daemon::LateInbox::Answered(const daemon::LateInbox::Item& item, bool keep)> answer_late;
  // Told what the backend could not do and need not fail for: a change log
  // entry not written, one not read.
  std::function<void(const std::string& line)> warn;
};

// The registries, records and removals as the API shows them.
Upstreams upstreams_of(const std::vector<daemon::Target>& targets, const std::vector<daemon::ListedRecord>& records,
                       const std::vector<daemon::Tombstone>& removals);

// A batch's record, as stored, and read back. read_batch_record throws
// std::runtime_error for a value that is not one.
struct BatchWrite {
  daemon::SetKey key;
  std::string digest;  // the stored value's SHA-256, 64 lowercase hex digits; "" for a removal
};
// `sha256` (SHA-256) digests the writes.
std::string encode_batch_record(const Batch& batch, const Resolved& resolved, const dannan::crypto::Hash& sha256);
Batch read_batch_record(const std::string& origin, const std::string& id, const std::string& value, std::vector<BatchWrite>* writes);

// The longest record a batch may have: within the store's bound on a value.
constexpr std::size_t most_batch_record = 60000;

class StoreBackend : public Backend {
 public:
  // `sha256` (SHA-256) digests the DS records the DNSSEC state shows and a
  // batch's writes; `entropy` gives the batch IDs and update-key secrets.
  // Both outlive the backend.
  StoreBackend(daemon::Zones& zones, daemon::AdminLog& log, const dannan::crypto::Hash& sha256, dannan::crypto::Entropy& entropy, NodeSources sources);

  std::vector<std::string> origins() override;
  // Throws ApiError 503 "not_built" for a zone the cluster has and this node
  // cannot build yet: it is not told as absent.
  std::optional<daemon::ZoneState> zone(const std::string& origin) override;
  void create_zone(const std::string& origin, const daemon::ZoneSettings& zone) override;
  void put_zone(const std::string& origin, const daemon::ZoneSettings& zone, std::uint64_t read) override;
  void remove_zone(const std::string& origin, std::uint64_t read) override;
  // Refuses a batch whose record would pass most_batch_record, or holding a
  // set the store cannot hold: past the YAML's bound while not every member
  // reads wire form, or past it even in wire form (400 "too_large").
  void submit(const Batch& batch, const Resolved& resolved, std::uint64_t read) override;
  std::optional<Batch> batch(const std::string& origin, const std::string& id) override;
  std::string new_id() override;
  std::vector<NodeInfo> nodes() override;
  ClusterStatus status() override;
  std::optional<DnssecState> dnssec(const std::string& origin) override;
  void record(const AuditEntry& entry) noexcept override;
  // An entry that cannot be read is left out and told to `warn`.
  std::vector<AuditEntry> audit(const std::optional<std::string>& before, std::size_t limit) override;
  std::map<std::string, daemon::UpdateKey> update_keys() override;
  void create_update_key(const daemon::UpdateKey& key) override;
  void remove_update_key(const std::string& origin, const std::string& name) override;
  std::map<std::string, daemon::Sealer::Octets> sealing_keys() override;
  std::optional<std::string> seal(std::span<const std::uint8_t> secret, std::span<const std::uint8_t> to, const std::string& context) override;
  std::vector<std::uint8_t> random_octets(std::size_t size) override;
  std::optional<std::vector<std::uint8_t>> stage_roll(const std::string& origin, const std::string& name, bool external) override;
  void commit_roll(const std::string& origin, const std::string& name) override;
  void abort_roll(const std::string& origin, const std::string& name) override;
  daemon::RollReport roll_report(const std::string& name, std::uint64_t now) override;
  Upstreams upstreams() override;
  PutUpstream put_upstream(const std::string& plugin, const std::string& settings) override;
  RemovedUpstream remove_upstream(const std::string& plugin) override;
  AddedUpstream add_upstream_record(const std::string& plugin, const std::string& node, const std::string& record) override;
  daemon::Threshold::RetireAsk ask_retire(const std::string& node, std::uint64_t now) override;
  std::vector<daemon::Threshold::RetireAsk> retire_asks() override;
  LateData late_data() override;
  std::optional<daemon::LateWrite> read_late(const daemon::LateInbox::Item& item) override;
  daemon::LateInbox::Answered answer_late(const daemon::LateInbox::Item& item, bool keep) override;
  bool forget_member(const std::string& node) override;
  bool remove_upstream_record(const std::string& plugin, const std::string& digest) override;

 private:
  // Throws daemon::ReseedPending while another caller decides a reseed of
  // the zone: the admin API's create, change and removal of it are refused
  // then, never held until the reseed is decided (Decision 114). And as
  // refuse_unbuilt.
  void refuse_unready(const std::string& origin);
  // Throws ApiError 503 "not_built", with why, when this node cannot build the zone.
  void refuse_unbuilt(const std::string& origin);

  daemon::Zones& _zones;
  daemon::AdminLog& _log;
  const dannan::crypto::Hash& _sha256;
  dannan::crypto::Entropy& _entropy;
  NodeSources _sources;
};

}  // namespace manannan::admin
