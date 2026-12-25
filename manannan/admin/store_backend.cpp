//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/store_backend.h"

#include <algorithm>
#include <array>
#include <boost/json/serialize.hpp>
#include <stdexcept>

#include "dannan/encoding/base.h"
#include "manannan/dns/dnssec.h"
#include "manannan/dns/zone_file.h"

namespace manannan::admin {
namespace {

std::string hex(const unsigned char* octets, std::size_t size) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out;
  for (std::size_t i = 0; i < size; ++i) {
    out += digits[octets[i] >> 4];
    out += digits[octets[i] & 0x0f];
  }
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

// A digest of a record set as `origin` holds it (SHA-256 of its YAML, whichever
// form it is stored in): the same on every node, whatever the members read.
std::string digest(const dannan::crypto::Hash& sha256, const std::string& origin, const daemon::RecordSet& set) {
  const std::string value = daemon::canonical_record_set(origin, set).value;
  const auto out = sha256.digest({reinterpret_cast<const std::uint8_t*>(value.data()), value.size()});
  return hex(out.data(), out.size());
}

json::object key_json(const daemon::SetKey& key) {
  json::object out{{"name", key.owner}, {"type", key.type}};
  if (!key.view.empty()) out["view"] = key.view;
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

// A set's key as a batch's record names it. A record written before its
// type had a mnemonic names it TYPEnnn: read as the mnemonic, as the zone's
// sets now carry it.
daemon::SetKey read_key(Reader& reader) {
  daemon::SetKey key{reader.string("name"), reader.string("type")};
  if (const auto type = dns::type_from_text(key.type)) key.type = dns::type_to_text(*type);
  key.view = reader.optional_string("view").value_or("");
  return key;
}

std::optional<std::vector<std::uint8_t>> from_hex(const std::string& text) {
  const auto digit = [](char c) -> int { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
  if (text.size() % 2 != 0) return std::nullopt;
  std::vector<std::uint8_t> octets;
  for (std::size_t i = 0; i < text.size(); i += 2) {
    const int high = digit(text[i]);
    const int low = digit(text[i + 1]);
    if (high < 0 || low < 0) return std::nullopt;
    octets.push_back(static_cast<std::uint8_t>(high << 4 | low));
  }
  return octets;
}

// A DNSKEY's RDATA in presentation form (RFC 4034 2.2): flags, protocol, algorithm, the key in base64.
std::string dnskey_text(const std::vector<std::uint8_t>& rdata) {
  const std::string key = dannan::encoding::base64(std::span(rdata).subspan(4));
  return std::to_string(rdata[0] << 8 | rdata[1]) + " " + std::to_string(rdata[2]) + " " + std::to_string(rdata[3]) + " " + key;
}

// A DS's RDATA in presentation form (RFC 4034 5.3): key tag, algorithm, digest type, the digest in hex,
// as a registrar takes it.
std::string ds_text(const std::vector<std::uint8_t>& rdata) {
  static constexpr char digits[] = "0123456789ABCDEF";
  std::string digest;
  for (std::size_t i = 4; i < rdata.size(); ++i) {
    digest += digits[rdata[i] >> 4];
    digest += digits[rdata[i] & 0x0f];
  }
  return std::to_string(rdata[0] << 8 | rdata[1]) + " " + std::to_string(rdata[2]) + " " + std::to_string(rdata[3]) + " " + digest;
}

}  // namespace

std::string encode_batch_record(const Batch& batch, const Resolved& resolved, const dannan::crypto::Hash& sha256) {
  json::array changes;
  for (const auto& change : batch.changes) {
    auto one = key_json({change.set.owner, change.set.type, change.set.view});
    one["action"] = action_name(change.action);
    changes.emplace_back(std::move(one));
  }
  json::array writes;
  for (const auto& set : resolved.puts) {
    auto one = key_json({set.owner, set.type, set.view});
    one["digest"] = digest(sha256, batch.zone, set);
    writes.emplace_back(std::move(one));
  }
  for (const auto& key : resolved.removes) writes.emplace_back(key_json(key));
  json::object out{{"submitted_by", batch.submitted_by}, {"submitted_ns", batch.submitted_ns}, {"changes", std::move(changes)}, {"writes", std::move(writes)}};
  if (!batch.comment.empty()) out["comment"] = batch.comment;
  return boost::json::serialize(out);
}

Batch read_batch_record(const std::string& origin, const std::string& id, const std::string& value, std::vector<BatchWrite>* writes) {
  try {
    const auto parsed = json::parse(value);
    if (!parsed) throw std::runtime_error("it is not JSON");
    Reader reader(*parsed, "the change batch's record");
    Batch batch;
    batch.id = id;
    batch.zone = origin;
    batch.comment = reader.optional_string("comment").value_or("");
    batch.submitted_by = reader.string("submitted_by");
    const auto& when = reader.value("submitted_ns");
    if (!when.is_int64()) throw std::runtime_error("submitted_ns is not a whole number");
    batch.submitted_ns = when.get_int64();
    const auto& changes = reader.value("changes");
    const auto& written = reader.value("writes");
    if (!changes.is_array() || !written.is_array()) throw std::runtime_error("changes or writes is not an array");
    for (const auto& item : changes.get_array()) {
      Reader change(item, "a change");
      const auto key = read_key(change);
      const std::string action = change.string("action");
      change.done();
      Change read;
      read.set.owner = key.owner;
      read.set.type = key.type;
      read.set.view = key.view;
      if (action == "CREATE")
        read.action = Action::create;
      else if (action == "DELETE")
        read.action = Action::remove;
      else if (action != "UPSERT")
        throw std::runtime_error("not an action: " + action);
      batch.changes.push_back(std::move(read));
    }
    for (const auto& item : written.get_array()) {
      Reader write(item, "a write");
      BatchWrite one{read_key(write), write.optional_string("digest").value_or("")};
      write.done();
      if (writes) writes->push_back(std::move(one));
    }
    reader.done();
    return batch;
  } catch (const std::exception& error) {
    // The reader's ApiError, the parser's or the shape's: either way the record is not one.
    throw std::runtime_error("the change batch " + id + " in " + origin + " cannot be read: " + error.what());
  }
}

DnssecState dnssec_state(const std::string& origin, const daemon::ZoneSettings& settings, const std::map<std::string, std::string>& published,
                         const std::optional<daemon::ThresholdKey>& key, const std::optional<daemon::SignedKeySet>& signed_set,
                         const dannan::crypto::Hash& sha256) {
  const auto owner = dns::Name::from_text(daemon::key_name(origin));
  DnssecState state{settings.dnssec, settings.nsec};
  if (key) {
    const auto dnskey = key->dnskey();
    state.keys.push_back({"KSK", dns::key_tag(dnskey), dnskey[3], "", dnskey_text(dnskey)});
    state.ds.push_back(ds_text(dns::ds_rdata(*owner, dnskey, sha256)));
    state.threshold = key->t;
    state.holders = key->holders;
  }
  for (const auto& [register_key, value] : published) {
    const std::string node = register_key.substr(register_key.find('/') + 1);
    std::size_t start = 0;
    while (start <= value.size()) {
      const auto comma = value.find(',', start);
      const auto rdata = from_hex(value.substr(start, comma == std::string::npos ? std::string::npos : comma - start));
      if (rdata && rdata->size() == 4 + 32 && (*rdata)[3] == dns::algorithm_ed25519)
        state.keys.push_back({"ZSK", dns::key_tag(*rdata), (*rdata)[3], node, dnskey_text(*rdata)});
      if (comma == std::string::npos) break;
      start = comma + 1;
    }
  }
  if (signed_set) state.signed_until = signed_set->expiration;
  return state;
}

std::string encode_audit_entry(const AuditEntry& entry) {
  json::object out{{"at_ns", entry.at_ns}, {"who", entry.who}, {"action", entry.action}, {"target", entry.target}};
  if (!entry.detail.empty()) out["detail"] = entry.detail;
  return boost::json::serialize(out);
}

AuditEntry read_audit_entry(const std::string& id, const std::string& value) {
  try {
    const auto parsed = json::parse(value);
    if (!parsed) throw std::runtime_error("it is not JSON");
    Reader reader(*parsed, "the change log entry");
    AuditEntry entry;
    entry.id = id;
    const auto& at = reader.value("at_ns");
    if (!at.is_int64()) throw std::runtime_error("at_ns is not a whole number");
    entry.at_ns = at.get_int64();
    entry.who = reader.string("who");
    entry.action = reader.string("action");
    entry.target = reader.string("target");
    entry.detail = reader.optional_string("detail").value_or("");
    reader.done();
    return entry;
  } catch (const std::exception& error) {
    throw std::runtime_error("the change log entry " + id + " cannot be read: " + error.what());
  }
}

StoreBackend::StoreBackend(daemon::Zones& zones, daemon::AdminLog& log, const dannan::crypto::Hash& sha256, dannan::crypto::Entropy& entropy,
                           NodeSources sources)
    : _zones(zones), _log(log), _sha256(sha256), _entropy(entropy), _sources(std::move(sources)) {
  if (!_sources.bindings) throw std::invalid_argument("the admin backend is given no bindings source");
}

std::vector<std::string> StoreBackend::origins() { return _zones.origins(); }

std::optional<daemon::ZoneState> StoreBackend::zone(const std::string& origin) { return _zones.zone(origin); }

void StoreBackend::refuse_while_reseeding(const std::string& origin) {
  if (const auto pending = _zones.reseed_pending(origin)) throw daemon::ReseedPending(daemon::key_name(origin), *pending);
}

void StoreBackend::create_zone(const std::string& origin, const daemon::ZoneSettings& zone) {
  refuse_while_reseeding(origin);
  _zones.create_zone(origin, zone);
}

void StoreBackend::put_zone(const std::string& origin, const daemon::ZoneSettings& zone, std::uint64_t read) {
  refuse_while_reseeding(origin);
  _zones.put_zone(origin, zone, read);
}

void StoreBackend::remove_zone(const std::string& origin, std::uint64_t read) {
  refuse_while_reseeding(origin);
  _zones.remove_zone(origin, read, [&](const daemon::Zones::Bound& bound) { return daemon::update_key_removals(_zones, origin, bound); });
}

void StoreBackend::submit(const Batch& batch, const Resolved& resolved, std::uint64_t read) {
  refuse_while_reseeding(batch.zone);
  std::string record = encode_batch_record(batch, resolved, _sha256);
  if (record.size() > most_batch_record)
    throw ApiError(400, "too_large",
                   "the change batch's record would be " + std::to_string(record.size()) + " bytes, past " + std::to_string(most_batch_record) + ": split it");
  try {
    _zones.apply_batch(batch.zone, resolved.puts, resolved.removes, _sources.bindings(), daemon::BatchRecord{batch.id, std::move(record)}, batch.submitted_ns,
                       read);
  } catch (const daemon::RecordSetTooLarge& error) {
    throw ApiError(400, "too_large", error.what());
  }
}

std::optional<Batch> StoreBackend::batch(const std::string& origin, const std::string& id) {
  std::string key;
  try {
    key = daemon::batch_key(origin, id);
  } catch (const std::invalid_argument&) {
    return std::nullopt;  // not an id this API gives
  }
  // The status is the cluster's: what the other nodes have acknowledged, read at the newest head.
  _zones.converge();
  const auto held = _zones.batch(origin, id);
  const auto record = held.find(key);
  if (record == held.end()) return std::nullopt;
  const auto zone = _zones.zone(origin);
  // A zone's removal takes its batches in the same commit, so a record outlives it in no replica.
  if (!zone) return std::nullopt;  // LCOV_EXCL_LINE
  // Its sets are not shown while a reseed is pending, so whether the batch stands is not told (Decision 114).
  if (zone->reseed_pending) throw daemon::ReseedPending(daemon::key_name(origin), *zone->reseed_pending);
  std::vector<BatchWrite> writes;
  Batch batch = read_batch_record(daemon::key_name(origin), id, record->second, &writes);

  // Superseded: a set it wrote holds something else now, or a set it removed is back.
  for (const auto& write : writes) {
    const auto now = std::find_if(zone->sets.begin(), zone->sets.end(), [&](const daemon::ZoneState::Stored& stored) {
      return stored.set.owner == write.key.owner && stored.set.type == write.key.type && stored.set.view == write.key.view;
    });
    bool same = false;
    if (write.digest.empty()) {
      same = now == zone->sets.end();
    } else if (now != zone->sets.end()) {
      try {
        same = digest(_sha256, batch.zone, now->set) == write.digest;
        // The sets a zone reads back are those it could store: none fails here, but one that did would not be the batch's.
      } catch (const std::invalid_argument&) {  // LCOV_EXCL_LINE
        same = false;                           // LCOV_EXCL_LINE
      }  // LCOV_EXCL_LINE
    }
    if (!same) {
      batch.status = BatchStatus::superseded;
      return batch;
    }
  }

  // In sync once every live serving node has acknowledged it.
  const std::string ack = key + "/ack/";
  for (const auto& node : _sources.nodes())
    if (node.active && node.serves && !held.count(ack + node.id)) batch.behind.push_back(node.id);
  std::sort(batch.behind.begin(), batch.behind.end());
  batch.status = batch.behind.empty() ? BatchStatus::insync : BatchStatus::pending;
  return batch;
}

std::string StoreBackend::new_id() {
  std::array<unsigned char, 16> octets{};
  _entropy.fill(octets);
  return hex(octets.data(), octets.size());
}

std::vector<NodeInfo> StoreBackend::nodes() { return _sources.nodes(); }

ClusterStatus StoreBackend::status() {
  ClusterStatus status = _sources.status();
  status.nodes = _sources.nodes();
  status.zones = _zones.origins().size();
  return status;
}

std::optional<DnssecState> StoreBackend::dnssec(const std::string& origin) {
  const auto zone = _zones.zone(origin);
  if (!zone) return std::nullopt;
  // A zone with a reseed pending has no settings to tell (Decision 114).
  if (zone->reseed_pending) throw daemon::ReseedPending(daemon::key_name(origin), *zone->reseed_pending);
  return dnssec_state(origin, zone->settings, _zones.values("dnskey/", daemon::Zones::Bound{}), _sources.key(), _sources.signed_set(daemon::key_name(origin)),
                      _sha256);
}

void StoreBackend::record(const AuditEntry& entry) noexcept {
  try {
    _log.append(entry.id, encode_audit_entry(entry), entry.at_ns);
  } catch (const std::exception& error) {
    // The change stands; the log says what its record would have been.
    try {
      _sources.warn("a change was not recorded (" + entry.action + " of " + entry.target + " by " + entry.who + "): " + error.what());
    } catch (...) {  // LCOV_EXCL_LINE
    }  // LCOV_EXCL_LINE
  }
}

std::vector<AuditEntry> StoreBackend::audit(const std::optional<std::string>& before, std::size_t limit) {
  std::vector<AuditEntry> entries;
  for (const auto& [id, value] : _log.entries(before, limit)) {
    try {
      entries.push_back(read_audit_entry(id, value));
    } catch (const std::runtime_error& error) {
      _sources.warn(error.what());
    }
  }
  return entries;
}

std::map<std::string, daemon::UpdateKey> StoreBackend::update_keys() { return daemon::read_update_keys(_zones, daemon::Zones::Bound{}); }

void StoreBackend::create_update_key(const daemon::UpdateKey& key) {
  daemon::require_majority(_sources.majority(), "the update key " + key.name);
  daemon::create_update_key(_zones, key);
}

void StoreBackend::remove_update_key(const std::string& origin, const std::string& name) {
  daemon::require_majority(_sources.majority(), "the removal of the update key " + name);
  daemon::remove_update_key(_zones, origin, name);
}

std::map<std::string, daemon::Sealer::Octets> StoreBackend::sealing_keys() { return _sources.sealing_keys(); }

std::optional<std::string> StoreBackend::seal(std::span<const std::uint8_t> secret, std::span<const std::uint8_t> to, const std::string& context) {
  return _sources.seal(secret, to, context);
}

std::vector<std::uint8_t> StoreBackend::random_octets(std::size_t size) {
  std::vector<std::uint8_t> octets(size);
  _entropy.fill(octets);
  return octets;
}  // LCOV_EXCL_LINE: nothing after the vector is made can throw

std::optional<std::vector<std::uint8_t>> StoreBackend::stage_roll(const std::string& origin, const std::string& name, bool external) {
  daemon::require_majority(_sources.majority(), "the roll of the update key " + name);
  return _sources.stage_roll(origin, name, external);
}

void StoreBackend::commit_roll(const std::string& origin, const std::string& name) {
  daemon::require_majority(_sources.majority(), "the commit of the roll of the update key " + name);
  daemon::commit_roll(_zones, origin, name);
}

void StoreBackend::abort_roll(const std::string& origin, const std::string& name) {
  daemon::require_majority(_sources.majority(), "the abort of the roll of the update key " + name);
  daemon::abort_roll(_zones, origin, name);
}

daemon::RollReport StoreBackend::roll_report(const std::string& name, std::uint64_t now) {
  return daemon::roll_report(_zones, name, _sources.retired(), now, _sources.roll_settings);
}

namespace {
// A setting as JSON: a plain number or boolean as one, any other scalar as text.
json::value json_of(const YAML::Node& node) {
  if (node.IsMap()) {
    json::object out;
    for (const auto& entry : node) out[entry.first.as<std::string>()] = json_of(entry.second);
    return out;
  }
  if (node.IsSequence()) {
    json::array out;
    for (const auto& item : node) out.push_back(json_of(item));
    return out;
  }
  if (!node.IsScalar()) return nullptr;
  const auto& scalar = node.Scalar();
  if (scalar == "true" || scalar == "false") return scalar == "true";
  std::int64_t number = 0;
  if (YAML::convert<std::int64_t>::decode(node, number) && std::to_string(number) == scalar) return number;
  return json::string(scalar);
}
}  // namespace

Upstreams upstreams_of(const std::vector<daemon::Target>& targets, const std::vector<daemon::ListedRecord>& records,
                       const std::vector<daemon::Tombstone>& removals) {
  const auto flow = [](const YAML::Node& node) {
    YAML::Emitter out;
    out << YAML::Flow << node;
    return std::string(out.c_str());
  };
  Upstreams shown;
  for (const auto& target : targets) shown.registries.push_back({target.plugin, json_of(target.settings).as_object(), target.secrets});
  for (const auto& record : records) shown.records.push_back({record.plugin, record.digest, record.bound.node, flow(record.bound.record)});
  for (const auto& removal : removals)
    shown.removed.push_back({removal.plugin, removal.digest, removal.node, flow(removal.record), removal.owed, removal.outcome, removal.evidence});
  return shown;
}

Upstreams StoreBackend::upstreams() { return _sources.upstreams(); }

bool StoreBackend::remove_upstream_record(const std::string& plugin, const std::string& digest) { return _sources.remove_upstream_record(plugin, digest); }

PutUpstream StoreBackend::put_upstream(const std::string& plugin, const std::string& settings) { return _sources.put_upstream(plugin, settings); }

RemovedUpstream StoreBackend::remove_upstream(const std::string& plugin) { return _sources.remove_upstream(plugin); }

AddedUpstream StoreBackend::add_upstream_record(const std::string& plugin, const std::string& node, const std::string& record) {
  return _sources.add_upstream_record(plugin, node, record);
}

daemon::Threshold::RetireAsk StoreBackend::ask_retire(const std::string& node, std::uint64_t now) { return _sources.ask_retire(node, now); }

std::vector<daemon::Threshold::RetireAsk> StoreBackend::retire_asks() { return _sources.retire_asks(); }

bool StoreBackend::forget_member(const std::string& node) { return _sources.forget_member(node); }

void StoreBackend::found_journal() {
  if (!_sources.found_journal) throw daemon::SerialsFounding::Refused("no_agreement", "this node keeps no space of zone serials to found; its status says why");
  _sources.found_journal();
}

daemon::SerialsFounding::State StoreBackend::journal_founding() {
  return _sources.journal_founding ? _sources.journal_founding() : daemon::SerialsFounding::State{};
}

}  // namespace manannan::admin
