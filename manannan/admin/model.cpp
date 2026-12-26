//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/model.h"

#include <algorithm>
#include <cstdio>
#include <map>
#include <optional>
#include <tuple>

#include "manannan/daemon/dns_server.h"
#include "manannan/dns/dnssec.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/zone_file.h"

namespace manannan::admin {
namespace {

json::array strings_json(const std::vector<std::string>& strings) {
  json::array out;
  for (const auto& s : strings) out.emplace_back(s);
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

// A name as the store keys it, or a 400.
std::string stored_name(const std::string& text, const char* what) {
  try {
    return daemon::key_name(text);
  } catch (const std::invalid_argument&) {
    throw ApiError(400, "invalid_name", std::string(what) + " is not a name: " + text);
  }
}

std::string stored_type(const std::string& text) {
  const auto type = dns::type_from_text(text);
  if (!type) throw ApiError(400, "invalid_type", "not a record type: " + text);
  return dns::type_to_text(*type);
}

}  // namespace

daemon::RecordSet keyed(daemon::RecordSet set) {
  set.owner = stored_name(set.owner, "the record set's name");
  set.type = stored_type(set.type);
  return set;
}

namespace {

using Key = std::tuple<std::string, std::string, std::string>;
Key key_of(const daemon::RecordSet& set) { return {set.owner, set.type, set.view}; }

std::string describe(const daemon::RecordSet& set) { return set.owner + " " + set.type + (set.view.empty() ? "" : " in the view " + set.view); }

}  // namespace

namespace {

// A NOTIFY target's address as stored: ADDRESS:PORT, [ADDRESS]:PORT for
// IPv6, port 53 when none is given; or a 400.
std::string notify_address(std::string text) {
  const std::string given = text;
  const auto colons = std::count(text.begin(), text.end(), ':');
  if (text.starts_with('[') ? text.find("]:") == std::string::npos : colons == 0)
    text += ":53";
  else if (!text.starts_with('[') && colons > 1)
    text = "[" + text + "]:53";
  try {
    const auto [host, port] = daemon::parse_listen(text);
    if (port != 0) return (host.find(':') != std::string::npos ? "[" + host + "]" : host) + ":" + std::to_string(port);
  } catch (const std::invalid_argument&) {
  }
  throw ApiError(400, "invalid_address", "a notify target's address is not ADDRESS or ADDRESS:PORT: " + given);
}

json::array acl_json(const std::vector<daemon::AclRule>& acl) {
  json::array out;
  for (const auto& rule : acl)
    out.emplace_back(json::object{{"action", rule.action}, {"networks", strings_json(rule.networks)}, {"keys", strings_json(rule.keys)}, {"deny", rule.deny}});
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

json::array notify_json(const std::vector<daemon::NotifyTarget>& notify) {
  json::array out;
  for (const auto& target : notify) {
    json::object entry{{"address", target.address}};
    if (!target.key.empty()) entry["key"] = target.key;
    out.emplace_back(std::move(entry));
  }
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

std::vector<daemon::AclRule> read_acl(const json::value& value) {
  if (!value.is_array()) throw ApiError(400, "wrong_type", "the zone's acl is not an array");
  std::vector<daemon::AclRule> acl;
  for (const auto& entry : value.as_array()) {
    Reader reader(entry, "an acl rule");
    daemon::AclRule rule;
    rule.action = reader.string("action");
    if (rule.action != "transfer") throw ApiError(400, "invalid_action", "an acl rule's action is not transfer: " + rule.action);
    rule.networks = reader.optional_strings("networks").value_or(std::vector<std::string>{});
    for (const auto& network : rule.networks) {
      try {
        daemon::parse_network(network);
      } catch (const std::invalid_argument&) {
        throw ApiError(400, "invalid_network", "an acl rule's network is not ADDRESS/PREFIX: " + network);
      }
    }
    for (const auto& key : reader.optional_strings("keys").value_or(std::vector<std::string>{})) rule.keys.push_back(stored_name(key, "an acl rule's key"));
    rule.deny = reader.optional_boolean("deny").value_or(false);
    reader.done();
    acl.push_back(std::move(rule));
  }
  return acl;
}

std::vector<daemon::NotifyTarget> read_notify(const json::value& value) {
  if (!value.is_array()) throw ApiError(400, "wrong_type", "the zone's notify is not an array");
  std::vector<daemon::NotifyTarget> notify;
  for (const auto& entry : value.as_array()) {
    Reader reader(entry, "a notify target");
    daemon::NotifyTarget target{notify_address(reader.string("address")), {}};
    if (auto key = reader.optional_string("key")) target.key = stored_name(*key, "a notify target's key");
    reader.done();
    notify.push_back(std::move(target));
  }
  return notify;
}

}  // namespace

json::object zone_json(const std::string& origin, const daemon::ZoneSettings& zone) {
  json::object out{{"name", origin},        {"primary", zone.primary}, {"contact", zone.contact}, {"refresh", zone.refresh},     {"retry", zone.retry},
                   {"expire", zone.expire}, {"minimum", zone.minimum}, {"ttl", zone.ttl},         {"ns", strings_json(zone.ns)}, {"dnssec", zone.dnssec},
                   {"nsec", zone.nsec}};
  out["acl"] = acl_json(zone.acl);
  out["transfer_from_notify"] = zone.transfer_from_notify;
  out["notify"] = notify_json(zone.notify);
  out["notify_ns"] = zone.notify_ns;
  out["provide_ixfr"] = zone.provide_ixfr;
  return out;
}

namespace {

void read_zone_fields(Reader& reader, daemon::ZoneSettings& zone, bool required) {
  const auto text = [&](const char* name, std::string& into) {
    if (required)
      into = reader.string(name);
    else if (auto read = reader.optional_string(name))
      into = *read;
  };
  text("primary", zone.primary);
  text("contact", zone.contact);
  if (required)
    zone.ns = reader.optional_strings("ns").value_or(std::vector<std::string>{});
  else if (auto ns = reader.optional_strings("ns"))
    zone.ns = *ns;
  if (required && zone.ns.empty()) throw ApiError(400, "missing_field", "the zone names no name servers (ns)");
  const std::pair<const char*, std::uint32_t*> numbers[] = {
      {"refresh", &zone.refresh}, {"retry", &zone.retry}, {"expire", &zone.expire}, {"minimum", &zone.minimum}, {"ttl", &zone.ttl}};
  for (const auto& [name, into] : numbers)
    if (auto read = reader.optional_uint32(name)) *into = *read;
  if (auto read = reader.optional_boolean("dnssec")) zone.dnssec = *read;
  if (auto read = reader.optional_boolean("nsec")) zone.nsec = *read;
  if (const auto* acl = reader.optional_value("acl")) zone.acl = read_acl(*acl);
  if (auto read = reader.optional_boolean("transfer_from_notify")) zone.transfer_from_notify = *read;
  if (const auto* notify = reader.optional_value("notify")) zone.notify = read_notify(*notify);
  if (auto read = reader.optional_boolean("notify_ns")) zone.notify_ns = *read;
  if (auto read = reader.optional_boolean("provide_ixfr")) zone.provide_ixfr = *read;
}

}  // namespace

daemon::ZoneSettings read_zone(const json::value& value, bool with_name, std::string* name) {
  Reader reader(value, "the zone");
  daemon::ZoneSettings zone;
  if (with_name) {
    const std::string read = stored_name(reader.string("name"), "the zone's name");
    if (name) *name = read;
  }
  read_zone_fields(reader, zone, true);
  reader.done();
  return zone;
}

daemon::ZoneSettings patch_zone(const json::value& value, daemon::ZoneSettings zone) {
  Reader reader(value, "the zone");
  read_zone_fields(reader, zone, false);
  reader.done();
  return zone;
}

json::object record_set_json(const daemon::RecordSet& set) {
  json::object out{{"name", set.owner}, {"type", set.type}, {"ttl", set.ttl}};
  if (!set.records.empty() || (set.nodes.empty() && !set.service)) out["records"] = strings_json(set.records);
  if (!set.nodes.empty()) out["nodes"] = strings_json(set.nodes);
  if (set.internal) out["internal"] = true;
  if (!set.view.empty()) out["view"] = set.view;
  if (set.service)
    out["service"] = json::object{{"advert", set.service->advert},
                                  {"follow_health", set.service->follow_health},
                                  {"port", set.service->port},
                                  {"priority", set.service->priority},
                                  {"weight", set.service->weight}};
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

daemon::RecordSet read_record_set(const json::value& value) {
  Reader reader(value, "the record set");
  daemon::RecordSet set;
  set.owner = reader.string("name");
  set.type = reader.string("type");
  if (auto ttl = reader.optional_uint32("ttl")) set.ttl = *ttl;
  set.records = reader.optional_strings("records").value_or(std::vector<std::string>{});
  set.nodes = reader.optional_strings("nodes").value_or(std::vector<std::string>{});
  set.internal = reader.optional_boolean("internal").value_or(false);
  set.view = reader.optional_string("view").value_or("");
  if (const auto* service = reader.optional_value("service")) {
    Reader inner(*service, "the record set's service");
    daemon::ServiceBinding binding;
    binding.advert = inner.string("advert");
    binding.follow_health = inner.optional_boolean("follow_health").value_or(true);
    binding.port = inner.optional_uint16("port").value_or(0);
    binding.priority = inner.optional_uint16("priority").value_or(0);
    binding.weight = inner.optional_uint16("weight").value_or(0);
    inner.done();
    set.service = binding;
  }
  reader.done();
  return set;
}

const char* action_name(Action action) {
  switch (action) {
    case Action::create:
      return "CREATE";
    case Action::upsert:
      return "UPSERT";
    case Action::remove:
      return "DELETE";
  }
  return "";  // LCOV_EXCL_LINE
}

const char* status_name(BatchStatus status) {
  switch (status) {
    case BatchStatus::pending:
      return "PENDING";
    case BatchStatus::insync:
      return "INSYNC";
    case BatchStatus::superseded:
      return "SUPERSEDED";
  }
  return "";  // LCOV_EXCL_LINE
}

ChangeRequest read_change_request(const json::value& value, std::size_t most_changes) {
  Reader reader(value, "the change batch");
  ChangeRequest request;
  request.comment = reader.optional_string("comment").value_or("");
  const auto& changes = reader.value("changes");
  if (!changes.is_array()) throw ApiError(400, "wrong_type", "the change batch: changes is not an array");
  if (changes.get_array().empty()) throw ApiError(400, "no_changes", "the change batch holds no changes");
  if (changes.get_array().size() > most_changes)
    throw ApiError(400, "too_many_changes", "the change batch holds more than " + std::to_string(most_changes) + " changes");
  for (const auto& item : changes.get_array()) {
    Reader change(item, "a change");
    const std::string action = change.string("action");
    Change read;
    if (action == "CREATE")
      read.action = Action::create;
    else if (action == "UPSERT")
      read.action = Action::upsert;
    else if (action == "DELETE")
      read.action = Action::remove;
    else
      throw ApiError(400, "invalid_action", "not an action: " + action + " (CREATE, UPSERT or DELETE)");
    read.set = read_record_set(change.value("record_set"));
    change.done();
    request.changes.push_back(std::move(read));
  }
  reader.done();
  return request;
}

json::object batch_json(const Batch& batch) {
  json::array changes;
  for (const auto& change : batch.changes) {
    json::object one{{"action", action_name(change.action)}, {"name", change.set.owner}, {"type", change.set.type}};
    if (!change.set.view.empty()) one["view"] = change.set.view;
    changes.emplace_back(std::move(one));
  }
  json::object out{{"id", batch.id},
                   {"zone", batch.zone},
                   {"status", status_name(batch.status)},
                   {"submitted_by", batch.submitted_by},
                   {"submitted_ns", batch.submitted_ns},
                   {"changes", std::move(changes)}};
  if (!batch.comment.empty()) out["comment"] = batch.comment;
  if (!batch.behind.empty()) {
    json::array behind;
    for (const auto& node : batch.behind) behind.emplace_back(node);
    out["behind"] = std::move(behind);
  }
  return out;
}

Resolved resolve(const std::vector<daemon::ZoneState::Stored>& sets, const std::vector<Change>& changes) {
  std::map<Key, std::optional<daemon::RecordSet>> held;
  for (const auto& stored : sets) held[key_of(stored.set)] = stored.set;
  const auto before = held;
  for (const auto& change : changes) {
    const auto set = keyed(change.set);
    auto& slot = held[key_of(set)];
    switch (change.action) {
      case Action::create:
        if (slot) throw ApiError(400, "conflict", "CREATE of a record set that exists: " + describe(set));
        slot = set;
        break;
      case Action::upsert:
        slot = set;
        break;
      case Action::remove:
        if (!slot) throw ApiError(400, "conflict", "DELETE of a record set that does not exist: " + describe(set));
        if (!(*slot == set)) throw ApiError(400, "conflict", "DELETE of a record set that differs from the one held: " + describe(set));
        slot.reset();
        break;
    }
  }
  Resolved resolved;
  for (const auto& [key, now] : held) {
    const auto was = before.find(key);
    const bool existed = was != before.end() && was->second;
    if (now && (!existed || !(*was->second == *now))) resolved.puts.push_back(*now);
    if (!now && existed) resolved.removes.push_back({std::get<0>(key), std::get<1>(key), std::get<2>(key)});
  }
  return resolved;
}

void refuse_signer_types(const std::vector<Change>& changes) {
  for (const auto& change : changes) {
    if (change.action == Action::remove) continue;
    const auto set = keyed(change.set);
    const auto name = dns::signer_type_name(*dns::type_from_text(set.type));
    if (!name) continue;
    const std::string type(*name);
    throw ApiError(400, "signed_type",
                   type + " at " + set.owner + ": in a zone with dnssec on, the server signs the zone and makes its " + type + " records itself");
  }
}

json::object node_json(const NodeInfo& node) {
  json::object out{{"id", node.id}, {"active", node.active}, {"public", node.public_path}, {"serves", node.serves}, {"health", node.health}};
  if (!node.ipv4.empty()) out["ipv4"] = node.ipv4;
  if (!node.ipv6.empty()) out["ipv6"] = node.ipv6;
  if (node.observed_ns != 0) out["observed_ns"] = node.observed_ns;
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

json::object status_json(const ClusterStatus& status) {
  json::object unbuilt;
  for (const auto& [zone, why] : status.unbuilt) unbuilt[zone] = why;
  json::object damaged;
  for (const auto& [zone, keys] : status.damaged) damaged[zone] = strings_json(keys);
  json::object dangling;
  for (const auto& [zone, keys] : status.dangling) dangling[zone] = strings_json(keys);
  json::object key_set_zones;
  for (const auto& [zone, signature] : status.key_set_signatures)
    key_set_zones[zone] = json::object{
        {"key_set_signature_expiration", signature.expiration}, {"key_set_signature_due", signature.due}, {"key_set_signature_expired", signature.expired}};
  json::object founding{{"standing", status.standing}};
  if (!status.found_command.empty()) founding["command"] = status.found_command;
  std::size_t active = 0;
  std::size_t serving = 0;
  for (const auto& node : status.nodes) {
    active += node.active ? 1 : 0;
    serving += node.active && node.serves ? 1 : 0;
  }
  json::object waiting;
  for (const auto& [zone, count] : status.waiting) waiting[zone] = count;
  json::object journal{{"journalled", status.journal_off.empty()}, {"waiting", std::move(waiting)}, {"reseed_waits_refused", status.reseed_waits_refused}};
  if (!status.journal_off.empty()) journal["why"] = status.journal_off;
  return {{"node", status.node},
          {"version", status.version},
          {"founding", std::move(founding)},
          {"nodes", json::object{{"known", status.nodes.size()}, {"active", active}, {"serving", serving}}},
          {"zones", status.zones},
          {"repairs", strings_json(status.repairs)},
          {"sealed_older", json::object{{"custody_v1", status.sealed_custody_v1}, {"box", status.sealed_box}}},
          {"journal", std::move(journal)},
          {"unbuilt", std::move(unbuilt)},
          {"damaged", std::move(damaged)},
          {"dns", json::object{{"tcp_refused", status.tcp_refused}}},
          {"materialise", json::object{{"writes", status.materialised_writes},
                                       {"restores", status.materialised_restores},
                                       {"expired_removed", status.expired_removed},
                                       {"unresolved_left_out", status.unresolved_left_out},
                                       {"unknown", status.materialised_unknown},
                                       {"absent", status.materialised_absent},
                                       {"keeps_absent", status.keeps_absent},
                                       {"failures", status.materialise_failures},
                                       {"stored_build_failures", status.stored_build_failures}}},
          {"refresh", json::object{{"entries", status.refreshed_entries}, {"signatures", status.refreshed_signatures}}},
          {"dangling", std::move(dangling)},
          {"dnssec", json::object{{"key_set_signatures_due", status.key_set_signatures_due},
                                  {"key_set_signatures_expired", status.key_set_signatures_expired},
                                  {"zones", std::move(key_set_zones)}}}};
}

json::object dnssec_json(const DnssecState& state) {
  json::array keys;
  for (const auto& key : state.keys) {
    json::object one{{"role", key.role}, {"key_tag", key.key_tag}, {"algorithm", key.algorithm}, {"dnskey", key.dnskey}};
    if (!key.node.empty()) one["node"] = key.node;
    keys.emplace_back(std::move(one));
  }
  json::object out{{"signing", state.signing}, {"nsec", state.nsec}, {"keys", std::move(keys)}, {"ds", strings_json(state.ds)}};
  if (state.signed_until != 0) out["signed_until"] = state.signed_until;
  if (state.threshold != 0) out["threshold"] = json::object{{"t", state.threshold}, {"holders", strings_json(state.holders)}};
  return out;
}

json::object audit_json(const AuditEntry& entry) {
  json::object out{{"id", entry.id}, {"at_ns", entry.at_ns}, {"who", entry.who}, {"action", entry.action}, {"target", entry.target}};
  if (!entry.detail.empty()) out["detail"] = entry.detail;
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

std::string etag(std::uint64_t stamp) {
  char text[19];
  std::snprintf(text, sizeof text, "%016llx", static_cast<unsigned long long>(stamp));
  return "\"" + std::string(text) + "\"";
}

UpdateKeyRequest read_update_key_request(const json::value& value, const std::string& origin) {
  Reader reader(value, "the key");
  UpdateKeyRequest request;
  request.name = stored_name(reader.string("name"), "the key's name");
  request.subtree = origin;
  if (auto subtree = reader.optional_string("subtree")) request.subtree = stored_name(*subtree, "the key's subtree");
  if (auto lifetime = reader.optional_uint32("lifetime")) request.lifetime = *lifetime;
  if (auto algorithm = reader.optional_string("algorithm")) {
    const auto named = dns::tsig_algorithm(*algorithm);
    if (!named) throw ApiError(400, "invalid_algorithm", "the key's algorithm is not hmac-sha256, hmac-sha384 or hmac-sha512");
    request.algorithm = daemon::stored_algorithm(*named);
  }
  if (auto update = reader.optional_boolean("update")) request.update = *update;
  reader.done();
  if (request.subtree != origin && origin != "." && !request.subtree.ends_with("." + origin))
    throw ApiError(400, "invalid_subtree", "the key's subtree " + request.subtree + " is not in the zone " + origin);
  if (request.lifetime < least_key_lifetime || request.lifetime > most_key_lifetime)
    throw ApiError(400, "invalid_lifetime",
                   "the key's lifetime is not from " + std::to_string(least_key_lifetime) + " to " + std::to_string(most_key_lifetime) + " seconds");
  return request;
}

json::object update_key_json(const daemon::UpdateKey& key) {
  json::array nodes;
  for (const auto& [node, sealed] : key.sealed) nodes.emplace_back(node);
  const auto algorithm = daemon::update_key_algorithm(key).to_text();
  return {{"name", key.name},
          {"zone", key.zone},
          {"subtree", key.subtree},
          {"lifetime", key.lifetime},
          {"algorithm", algorithm.substr(0, algorithm.size() - 1)},
          {"update", key.update},
          {"secrets", 1 + key.others.size()},
          {"nodes", std::move(nodes)}};
}

}  // namespace manannan::admin
