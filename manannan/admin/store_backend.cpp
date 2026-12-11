//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/store_backend.h"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <boost/json/serialize.hpp>
#include <stdexcept>

#include "manannan/dns/dnssec.h"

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

// A digest of a record set as `origin` stores it: the same on every node.
std::string digest(const std::string& origin, const daemon::RecordSet& set) {
  const std::string value = daemon::stored_record_set(origin, set).value;
  std::array<unsigned char, 16> out{};
  crypto_generichash(out.data(), out.size(), reinterpret_cast<const unsigned char*>(value.data()), value.size(), nullptr, 0);
  return hex(out.data(), out.size());
}

json::object key_json(const daemon::SetKey& key) {
  json::object out{{"name", key.owner}, {"type", key.type}};
  if (!key.view.empty()) out["view"] = key.view;
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

daemon::SetKey read_key(Reader& reader) {
  daemon::SetKey key{reader.string("name"), reader.string("type")};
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
  std::string key(sodium_base64_ENCODED_LEN(rdata.size() - 4, sodium_base64_VARIANT_ORIGINAL), '\0');
  sodium_bin2base64(key.data(), key.size(), rdata.data() + 4, rdata.size() - 4, sodium_base64_VARIANT_ORIGINAL);
  key.resize(std::char_traits<char>::length(key.c_str()));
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

std::string encode_batch_record(const Batch& batch, const Resolved& resolved) {
  json::array changes;
  for (const auto& change : batch.changes) {
    auto one = key_json({change.set.owner, change.set.type, change.set.view});
    one["action"] = action_name(change.action);
    changes.emplace_back(std::move(one));
  }
  json::array writes;
  for (const auto& set : resolved.puts) {
    auto one = key_json({set.owner, set.type, set.view});
    one["digest"] = digest(batch.zone, set);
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
                         const daemon::KeyRecord& record, const std::optional<daemon::SignedKeySet>& signed_set) {
  const auto owner = dns::Name::from_text(daemon::key_name(origin));
  DnssecState state{settings.dnssec, settings.nsec};
  if (record.state == daemon::KeyRecord::State::unreadable) state.key_state = "unreadable: " + record.why;
  if (const auto& key = record.key) {
    state.key_state = "readable";
    const auto dnskey = key->dnskey();
    state.keys.push_back({"KSK", dns::key_tag(dnskey), dnskey[3], "", dnskey_text(dnskey)});
    state.ds.push_back(ds_text(dns::ds_rdata(*owner, dnskey)));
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

StoreBackend::StoreBackend(daemon::Zones& zones, daemon::AdminLog& log, NodeSources sources) : _zones(zones), _log(log), _sources(std::move(sources)) {
  if (sodium_init() < 0) throw std::runtime_error("libsodium cannot start");  // LCOV_EXCL_LINE
}

std::vector<std::string> StoreBackend::origins() { return _zones.origins(); }

std::optional<daemon::ZoneState> StoreBackend::zone(const std::string& origin) { return _zones.zone(origin); }

void StoreBackend::create_zone(const std::string& origin, const daemon::ZoneSettings& zone) { _zones.create_zone(origin, zone); }

void StoreBackend::put_zone(const std::string& origin, const daemon::ZoneSettings& zone, std::uint64_t read) { _zones.put_zone(origin, zone, read); }

void StoreBackend::remove_zone(const std::string& origin, std::uint64_t read) {
  _zones.remove_zone(origin, read, [&] { return daemon::update_key_removals(_zones, origin); });
}

void StoreBackend::submit(const Batch& batch, const Resolved& resolved, std::uint64_t read) {
  std::string record = encode_batch_record(batch, resolved);
  if (record.size() > most_batch_record)
    throw ApiError(400, "too_large",
                   "the change batch's record would be " + std::to_string(record.size()) + " bytes, past " + std::to_string(most_batch_record) + ": split it");
  _zones.apply_batch(batch.zone, resolved.puts, resolved.removes, daemon::BatchRecord{batch.id, std::move(record)}, batch.submitted_ns, read);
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
        same = digest(batch.zone, now->set) == write.digest;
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
  randombytes_buf(octets.data(), octets.size());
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
  return dnssec_state(origin, zone->settings, _zones.values("dnskey/"), _sources.key(), _sources.signed_set(daemon::key_name(origin)));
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

std::map<std::string, daemon::UpdateKey> StoreBackend::update_keys() { return daemon::read_update_keys(_zones); }

void StoreBackend::create_update_key(const daemon::UpdateKey& key) { daemon::create_update_key(_zones, key); }

void StoreBackend::remove_update_key(const std::string& origin, const std::string& name) { daemon::remove_update_key(_zones, origin, name); }

std::map<std::string, std::array<std::uint8_t, 32>> StoreBackend::sealing_keys() { return _sources.sealing_keys(); }

std::vector<std::uint8_t> StoreBackend::random_octets(std::size_t size) {
  std::vector<std::uint8_t> octets(size);
  randombytes_buf(octets.data(), octets.size());
  return octets;
}  // LCOV_EXCL_LINE: nothing after the vector is made can throw

}  // namespace manannan::admin
