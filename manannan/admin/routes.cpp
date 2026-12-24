//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/routes.h"

#include <algorithm>
#include <cstdio>
#include <initializer_list>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>

#include "dannan/encoding/base.h"
#include "dannan/identity/crypto.h"
#include "manannan/daemon/majority.h"
#include "manannan/daemon/store.h"
#include "manannan/dns/zone_file.h"

namespace manannan::admin {
namespace {

const std::string root = "/api/v1";
const std::string base = root + "/zones";

// Records a change made (spec 9.3), under an id that orders by time.
void note(const Call& call, Backend& backend, const char* action, const std::string& target, std::string detail = {}) {
  char stamp[24];
  std::snprintf(stamp, sizeof stamp, "%020lld", static_cast<long long>(call.now_ns));
  backend.record({std::string(stamp) + "-" + backend.new_id().substr(0, 8), call.now_ns, call.identity.subject, action, target, std::move(detail)});
}

// Refuses a query parameter the route does not know (spec 11.2).
void check_query(const Call& call, std::initializer_list<const char*> known) {
  for (const auto& [name, value] : call.query)
    if (std::none_of(known.begin(), known.end(), [&](const char* k) { return name == k; }))
      throw ApiError(400, "unknown_parameter", "a query parameter this route does not know: " + name);
}

std::optional<std::string> query_value(const Call& call, const char* name) {
  const auto [first, last] = call.query.equal_range(name);
  if (first == last) return std::nullopt;
  if (std::next(first) != last) throw ApiError(400, "repeated_parameter", std::string("the query parameter ") + name + " is given more than once");
  return first->second;
}

std::size_t page_limit(const Call& call) {
  const auto text = query_value(call, "limit");
  if (!text) return default_page;
  std::size_t limit = 0;
  if (text->empty() || text->size() > 4 || text->find_first_not_of("0123456789") != std::string::npos || (limit = std::stoul(*text)) < 1 || limit > most_page)
    throw ApiError(400, "invalid_parameter", "limit is not a whole number from 1 to " + std::to_string(most_page));
  return limit;
}

const json::value& body_of(const Call& call) {
  if (!call.body) throw ApiError(400, "missing_body", "this route takes a JSON body");
  return *call.body;
}

// The route's {zone} as the store keys it.
std::string zone_parameter(const Call& call) {
  try {
    return daemon::key_name(call.parameters.at("zone"));
  } catch (const std::invalid_argument&) {
    throw ApiError(404, "no_zone", "no zone " + call.parameters.at("zone"));
  }
}

// A zone with a reseed pending (Decision 114): nothing of it is read or
// written until the reseed is decided.
ApiError reseed_pending(const std::string& origin, std::uint64_t serial) {
  return ApiError(409, "reseed_pending", daemon::ReseedPending(origin, serial).what());
}

// The zone with its content: 404 when there is none, 409 while a reseed of it is pending.
daemon::ZoneState zone_or_404(Backend& backend, const std::string& origin) {
  auto zone = backend.zone(origin);
  if (!zone) throw ApiError(404, "no_zone", "no zone " + origin);
  if (zone->reseed_pending) throw reseed_pending(origin, *zone->reseed_pending);
  return std::move(*zone);
}

// If-Match against the zone's ETag: 428 without it, 412 when stale.
void check_match(const Call& call, const daemon::ZoneState& zone) {
  if (!call.if_match) throw ApiError(428, "precondition_required", "a change needs If-Match with the zone's ETag");
  if (*call.if_match != etag(zone.stamp)) throw ApiError(412, "precondition_failed", "the zone has changed since its ETag was read");
}

// A zone with a reseed pending is its name and the serial pending alone.
json::object zone_summary(const std::string& origin, const daemon::ZoneState& zone) {
  if (zone.reseed_pending) return json::object{{"name", origin}, {"reseed_pending", *zone.reseed_pending}};
  auto out = zone_json(origin, zone.settings);
  out["record_sets"] = zone.sets.size();
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

std::string hex(const std::string& text) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out;
  for (const unsigned char c : text) {
    out += digits[c >> 4];
    out += digits[c & 0x0f];
  }
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

std::string unhex(const std::string& text) {
  const auto digit = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
  std::string out;
  for (std::size_t i = 0; i + 1 < text.size(); i += 2) {
    const int high = digit(text[i]);
    const int low = digit(text[i + 1]);
    if (high < 0 || low < 0) throw ApiError(400, "invalid_parameter", "cursor is not one this API gave");
    out += static_cast<char>(high << 4 | low);
  }
  if (text.size() % 2 != 0) throw ApiError(400, "invalid_parameter", "cursor is not one this API gave");
  return out;
}

// A record set's place in a listing: its owner, type and view.
std::string place(const daemon::RecordSet& set) { return set.owner + '\t' + set.type + '\t' + set.view; }

Reply list_zones(const Call& call, Backend& backend) {
  check_query(call, {"limit", "cursor"});
  const auto limit = page_limit(call);
  const auto after = query_value(call, "cursor");
  json::array zones;
  std::string last;
  bool more = false;
  for (const auto& origin : backend.origins()) {
    if (after && origin <= *after) continue;
    if (!may_read(call.identity, origin)) continue;
    if (zones.size() == limit) {
      more = true;
      break;
    }
    const auto zone = backend.zone(origin);
    if (!zone) continue;  // removed since it was listed
    zones.emplace_back(zone_summary(origin, *zone));
    last = origin;
  }
  json::object out{{"zones", std::move(zones)}};
  if (more) out["next_cursor"] = last;
  return {200, std::move(out)};
}

// Every key a zone's acl rules and notify targets name is a key of the zone,
// or a 400: a key is made for a zone after the zone, so a new zone names none.
void check_zone_keys(Backend& backend, const std::string& origin, const daemon::ZoneSettings& settings) {
  const auto keys = backend.update_keys();
  for (const auto& name : daemon::named_keys(settings)) {
    const auto key = keys.find(name);
    if (key == keys.end() || key->second.zone != origin) throw ApiError(400, "unknown_key", "the zone has no key " + name);
  }
}

Reply create_zone(const Call& call, Backend& backend) {
  check_query(call, {});
  std::string origin;
  const auto settings = read_zone(body_of(call), true, &origin);
  if (const auto held = backend.zone(origin)) {
    // Never a second zone beside one whose reseed is pending.
    if (held->reseed_pending) throw reseed_pending(origin, *held->reseed_pending);
    throw ApiError(409, "exists", "the zone " + origin + " exists");
  }
  check_zone_keys(backend, origin, settings);
  backend.create_zone(origin, settings);
  note(call, backend, "zone.create", origin);
  const auto zone = zone_or_404(backend, origin);
  return {201, zone_summary(origin, zone), etag(zone.stamp), base + "/" + origin};
}

Reply get_zone(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  const auto zone = backend.zone(origin);
  if (!zone) throw ApiError(404, "no_zone", "no zone " + origin);
  // A zone with a reseed pending has no ETag: nothing may be changed from it.
  if (zone->reseed_pending) return {200, zone_summary(origin, *zone)};
  return {200, zone_summary(origin, *zone), etag(zone->stamp)};
}

Reply patch_zone_route(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  const auto zone = zone_or_404(backend, origin);
  check_match(call, zone);
  const auto settings = patch_zone(body_of(call), zone.settings);
  check_zone_keys(backend, origin, settings);
  backend.put_zone(origin, settings, zone.stamp);
  note(call, backend, "zone.update", origin);
  const auto changed = zone_or_404(backend, origin);
  return {200, zone_summary(origin, changed), etag(changed.stamp)};
}

Reply delete_zone(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  const auto zone = zone_or_404(backend, origin);
  check_match(call, zone);
  backend.remove_zone(origin, zone.stamp);
  note(call, backend, "zone.delete", origin);
  return {204, nullptr};
}

Reply list_record_sets(const Call& call, Backend& backend) {
  check_query(call, {"limit", "cursor", "name", "type"});
  const auto origin = zone_parameter(call);
  const auto zone = zone_or_404(backend, origin);
  const auto limit = page_limit(call);
  const auto after = query_value(call, "cursor");
  const auto after_place = after ? std::optional(unhex(*after)) : std::nullopt;
  std::optional<std::string> name;
  if (auto wanted = query_value(call, "name")) {
    try {
      name = daemon::key_name(*wanted);
    } catch (const std::invalid_argument&) {
      throw ApiError(400, "invalid_parameter", "name is not a name: " + *wanted);
    }
  }
  std::optional<std::string> type;
  if (auto wanted = query_value(call, "type")) {
    const auto read = dns::type_from_text(*wanted);
    if (!read) throw ApiError(400, "invalid_parameter", "type is not a record type: " + *wanted);
    type = dns::type_to_text(*read);
  }
  json::array sets;
  std::string last;
  bool more = false;
  for (const auto& stored : zone.sets) {
    if (after_place && place(stored.set) <= *after_place) continue;
    if ((name && stored.set.owner != *name) || (type && stored.set.type != *type)) continue;
    if (sets.size() == limit) {
      more = true;
      break;
    }
    sets.emplace_back(record_set_json(stored.set));
    last = place(stored.set);
  }
  json::object out{{"record_sets", std::move(sets)}};
  if (more) out["next_cursor"] = hex(last);
  return {200, std::move(out), etag(zone.stamp)};
}

Reply get_record_set(const Call& call, Backend& backend) {
  check_query(call, {"view"});
  const auto origin = zone_parameter(call);
  const auto zone = zone_or_404(backend, origin);
  const auto view = query_value(call, "view").value_or("");
  std::string owner;
  try {
    owner = daemon::key_name(call.parameters.at("name"));
  } catch (const std::invalid_argument&) {
    throw ApiError(404, "no_record_set", "no record set " + call.parameters.at("name"));
  }
  const auto type = dns::type_from_text(call.parameters.at("type"));
  for (const auto& stored : zone.sets)
    if (type && stored.set.owner == owner && stored.set.type == dns::type_to_text(*type) && stored.set.view == view)
      return {200, record_set_json(stored.set), etag(stored.stamp)};
  throw ApiError(404, "no_record_set", "no record set " + call.parameters.at("name") + " " + call.parameters.at("type"));
}

Reply submit_changes(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  const auto zone = zone_or_404(backend, origin);
  check_match(call, zone);
  auto request = read_change_request(body_of(call));
  if (zone.settings.dnssec) refuse_signer_types(request.changes);
  const auto resolved = resolve(zone.sets, request.changes);
  for (auto& change : request.changes) change.set = keyed(std::move(change.set));
  Batch batch{backend.new_id(), origin, std::move(request.comment), std::move(request.changes), call.identity.subject, call.now_ns, BatchStatus::pending};
  backend.submit(batch, resolved, zone.stamp);
  note(call, backend, "changes.submit", origin, batch.id);
  const auto changed = zone_or_404(backend, origin);
  // As the store holds it now, with the nodes still behind.
  const auto held = backend.batch(origin, batch.id);
  return {201, batch_json(held ? *held : batch), etag(changed.stamp), base + "/" + origin + "/changes/" + batch.id};
}

Reply get_batch(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  const auto batch = backend.batch(origin, call.parameters.at("id"));
  if (!batch) throw ApiError(404, "no_change", "no change batch " + call.parameters.at("id") + " in the zone " + origin);
  return {200, batch_json(*batch)};
}

Reply get_dnssec(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  const auto state = backend.dnssec(origin);
  if (!state) throw ApiError(404, "no_zone", "no zone " + origin);
  return {200, dnssec_json(*state)};
}

Reply list_nodes(const Call& call, Backend& backend) {
  check_query(call, {});
  json::array nodes;
  for (const auto& node : backend.nodes()) nodes.emplace_back(node_json(node));
  return {200, json::object{{"nodes", std::move(nodes)}}};
}

std::uint64_t now_seconds(const Call& call) { return call.now_ns < 0 ? 0 : static_cast<std::uint64_t>(call.now_ns / 1000000000); }

// {"node", "id", "expires", "answered", "waiting", "needed"}: the holders
// that said yes, those that have not, and how many yes answers it takes.
json::object retire_json(const daemon::Threshold::RetireAsk& ask) {
  json::array answered, waiting;
  for (const auto& n : ask.answered) answered.emplace_back(n);
  for (const auto& n : ask.waiting) waiting.emplace_back(n);
  return json::object{{"node", ask.node},
                      {"id", ask.id},
                      {"expires", static_cast<std::int64_t>(ask.expires)},
                      {"answered", std::move(answered)},
                      {"waiting", std::move(waiting)},
                      {"needed", static_cast<std::int64_t>(ask.needed)}};
}

std::string node_parameter(const Call& call) { return call.parameters.at("node"); }

// The ask standing for a holder: 404 when there is none.
Reply get_retire(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto node = node_parameter(call);
  for (const auto& ask : backend.retire_asks())
    if (ask.node == node) return {200, retire_json(ask)};
  throw ApiError(404, "no_ask", "no ask to retire " + node + " stands");
}

// Asked (202): the holder is retired only once more than half of the key's
// holders answer yes, each for itself (Decisions 132, 134).
Reply ask_retire(const Call& call, Backend& backend) {
  check_query(call, {});
  if (call.body) throw ApiError(400, "unexpected_body", "this route takes no body");
  const auto node = node_parameter(call);
  const auto ask = backend.ask_retire(node, now_seconds(call));
  note(call, backend, "node.retire", node, ask.id);
  return {202, retire_json(ask)};
}

// Forgotten here alone, unfenced (Decision 138): allowed only when no ask to
// retire the node can pass and it has been unheard past dnssec.retire_after.
Reply forget_member(const Call& call, Backend& backend) {
  check_query(call, {});
  if (call.body) throw ApiError(400, "unexpected_body", "this route takes no body");
  const auto node = node_parameter(call);
  const bool forgotten = backend.forget_member(node);
  note(call, backend, "node.forget", node, "unfenced");
  return {200,
          json::object{{"node", node},
                       {"forgotten", forgotten},
                       {"warning", "unfenced: this node forgot " + node +
                                       " alone; in a split, a node on the other side may forget this one. Forget only a node known to be gone for good."}}};
}

Reply get_status(const Call& call, Backend& backend) {
  check_query(call, {});
  return {200, status_json(backend.status())};
}

Reply list_audit(const Call& call, Backend& backend) {
  check_query(call, {"limit", "cursor"});
  const auto limit = page_limit(call);
  auto entries = backend.audit(query_value(call, "cursor"), limit + 1);
  const bool more = entries.size() > limit;
  if (more) entries.resize(limit);
  json::array out;
  for (const auto& entry : entries) out.emplace_back(audit_json(entry));
  json::object body{{"entries", std::move(out)}};
  if (more) body["next_cursor"] = entries.back().id;
  return {200, std::move(body)};
}

json::object registry_json(const UpstreamRegistry& registry) {
  json::array secrets;
  for (const auto& key : registry.secrets) secrets.emplace_back(key);
  return {{"plugin", registry.plugin}, {"settings", registry.settings}, {"secrets", std::move(secrets)}};
}

// The registries in the store, their records and those removed, with where each
// removal's deletion at the registry stands (F4).
Reply list_upstreams(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto held = backend.upstreams();
  json::array registries;
  for (const auto& registry : held.registries) registries.emplace_back(registry_json(registry));
  json::array records;
  for (const auto& record : held.records)
    records.emplace_back(json::object{{"plugin", record.plugin}, {"digest", record.digest}, {"node", record.node}, {"record", record.record}});
  json::array removed;
  for (const auto& one : held.removed)
    removed.emplace_back(json::object{{"plugin", one.plugin},
                                      {"digest", one.digest},
                                      {"node", one.node},
                                      {"record", one.record},
                                      {"owed", one.owed},
                                      {"outcome", one.outcome},
                                      {"evidence", one.evidence}});
  return {200, json::object{{"registries", std::move(registries)}, {"records", std::move(records)}, {"removed", std::move(removed)}}};
}

// The route's {plugin}: 400 for what cannot name a registry.
const std::string& registry_name(const Call& call) {
  const auto& plugin = call.parameters.at("plugin");
  const auto plugin_char = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'; };
  if (plugin.empty() || plugin.size() > 64 || !std::all_of(plugin.begin(), plugin.end(), plugin_char))
    throw ApiError(400, "invalid_registry", "a registry is named by lowercase letters, digits and underscores");
  return plugin;
}

ApiError no_registry(const std::string& plugin) { return {404, "no_registry", "no registry " + plugin + " in the store"}; }

// One registry: its shared settings and the names of its secrets.
Reply get_upstream(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto& plugin = registry_name(call);
  for (const auto& registry : backend.upstreams().registries)
    if (registry.plugin == plugin) return {200, registry_json(registry)};
  throw no_registry(plugin);
}

// A registry's shared settings, whole: 201 when it is new to the store, 200
// when they replace those there or are the same. Its records stay.
Reply put_upstream(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto& plugin = registry_name(call);
  const auto* body = body_of(call).if_object();
  const auto refuse = [](const std::string& why) { return ApiError(400, "invalid_settings", why); };
  if (!body || body->size() != 1 || !body->contains("settings") || !body->at("settings").is_object()) throw refuse("the body is {\"settings\": {...}}");
  const auto settings = boost::json::serialize(body->at("settings"));
  PutUpstream put;
  try {
    put = backend.put_upstream(plugin, settings);
  } catch (const std::invalid_argument& refused) {
    throw refuse(refused.what());
  }
  if (put != PutUpstream::kept) note(call, backend, "upstreams.settings", plugin, settings);
  return {put == PutUpstream::founded ? 201 : 200, json::object{{"plugin", plugin}, {"settings", body->at("settings")}}};
}

// A registry removed from the store: 409 while it has records.
Reply remove_upstream(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto& plugin = registry_name(call);
  switch (backend.remove_upstream(plugin)) {
    case RemovedUpstream::absent:
      throw no_registry(plugin);
    case RemovedUpstream::has_records:
      throw ApiError(409, "has_records", "the registry " + plugin + " has records: remove each of them first");
    case RemovedUpstream::removed:
      break;
  }
  note(call, backend, "upstreams.forget", plugin, "");
  return {204, nullptr};
}

// A record removed for good: gone from every node's registry, its deletion
// at the registry owed until a node settles it.
Reply remove_upstream_record(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto& plugin = call.parameters.at("plugin");
  const auto& digest = call.parameters.at("digest");
  const auto plugin_char = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'; };
  const auto hex_char = [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); };
  if (plugin.empty() || plugin.size() > 64 || !std::all_of(plugin.begin(), plugin.end(), plugin_char) || digest.size() != 64 ||
      !std::all_of(digest.begin(), digest.end(), hex_char))
    throw ApiError(400, "invalid_record", "a record is named by its registry (lowercase letters, digits, underscores) and its 64-digit lowercase hex digest");
  const auto held = backend.upstreams();
  const auto found = std::find_if(held.records.begin(), held.records.end(), [&](const auto& r) { return r.plugin == plugin && r.digest == digest; });
  if (found == held.records.end() || !backend.remove_upstream_record(plugin, digest)) throw ApiError(404, "no_record", "no record " + plugin + "/" + digest);
  note(call, backend, "upstreams.remove", plugin + "/" + digest, found->record);
  return {204, nullptr};
}

// A record added to a registry in the store, bound to a node: 201 when
// written (a removal of it cleared), 200 when that node keeps it already.
Reply add_upstream_record(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto& plugin = call.parameters.at("plugin");
  const auto plugin_char = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'; };
  if (plugin.empty() || plugin.size() > 64 || !std::all_of(plugin.begin(), plugin.end(), plugin_char))
    throw ApiError(400, "invalid_record", "a registry is named by lowercase letters, digits and underscores");
  const auto* body = body_of(call).if_object();
  const auto refuse = [](const std::string& why) { return ApiError(400, "invalid_record", why); };
  if (!body || body->size() != 2 || !body->contains("node") || !body->contains("record")) throw refuse("the body is {\"node\": id, \"record\": {...}}");
  const auto* node = body->at("node").if_string();
  const auto hex_char = [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); };
  if (!node || node->size() != 32 || !std::all_of(node->begin(), node->end(), hex_char)) throw refuse("node is a 32-digit lowercase hex id");
  if (!body->at("record").is_object()) throw refuse("record must be an object");
  const auto record = boost::json::serialize(body->at("record"));
  AddedUpstream added;
  try {
    added = backend.add_upstream_record(plugin, std::string(*node), record);
  } catch (const std::invalid_argument& refused) {
    throw refuse(refused.what());
  }
  switch (added.outcome) {
    case AddedUpstream::Outcome::no_registry:
      throw no_registry(plugin);
    case AddedUpstream::Outcome::bound:
      throw ApiError(409, "record_bound", "the record is bound to the node " + added.holder);
    case AddedUpstream::Outcome::kept:
      return {200, json::object{{"digest", added.digest}}};
    case AddedUpstream::Outcome::added:
      break;
  }
  note(call, backend, "upstreams.add", plugin + "/" + added.digest, record);
  return {201, json::object{{"digest", added.digest}, {"cleared", added.cleared}}};
}

// The route's {name}, a key of the zone `origin`: 404 for any other.
daemon::UpdateKey update_key_or_404(const Call& call, Backend& backend, const std::string& origin) {
  const auto& asked = call.parameters.at("name");
  std::string name;
  try {
    name = daemon::key_name(asked);
  } catch (const std::invalid_argument&) {
    throw ApiError(404, "no_key", "no key " + asked + " in the zone " + origin);
  }
  const auto keys = backend.update_keys();
  const auto found = keys.find(name);
  if (found == keys.end() || found->second.zone != origin) throw ApiError(404, "no_key", "no key " + asked + " in the zone " + origin);
  return found->second;
}

Reply list_update_keys(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  zone_or_404(backend, origin);
  json::array keys;
  for (const auto& [name, key] : backend.update_keys())
    if (key.zone == origin) keys.emplace_back(update_key_json(key));
  return {200, json::object{{"keys", std::move(keys)}}};
}

// A key made: its secret sealed to every node that has published a sealing
// key, and given here once, never again.
Reply create_update_key(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  zone_or_404(backend, origin);
  const auto request = read_update_key_request(body_of(call), origin);
  const auto keys = backend.update_keys();
  if (const auto held = keys.find(request.name); held != keys.end())
    throw ApiError(409, "exists", "the key " + request.name + " exists, for the zone " + held->second.zone);
  const auto sealers = backend.sealing_keys();
  if (sealers.empty()) throw ApiError(503, "no_sealing_key", "no node has published a sealing key yet: one with key custody serving the zones does");
  daemon::UpdateKey key{request.name, origin, request.subtree, request.lifetime, {}};
  key.algorithm = request.algorithm;
  key.update = request.update;
  auto secret = backend.random_octets(daemon::update_key_secret_size(key));
  key.id = dannan::encoding::base64(backend.random_octets(16));
  for (const auto& [node, public_key] : sealers)
    if (auto sealed = backend.seal(secret, public_key, daemon::update_key_context(key.name, node))) key.sealed[node] = std::move(*sealed);
  if (key.sealed.empty()) {
    dannan::identity::cleanse(secret);
    throw ApiError(503, "no_sealing_key", "no node has published a sealing key this node can seal to");
  }
  try {
    backend.create_update_key(key);
  } catch (...) {
    dannan::identity::cleanse(secret);
    throw;
  }
  note(call, backend, "key.create", origin, key.name);
  auto out = update_key_json(key);
  out["secret"] = dannan::encoding::base64(secret);
  dannan::identity::cleanse(secret);
  return {201, std::move(out), {}, base + "/" + origin + "/keys/" + key.name};
}

Reply get_update_key(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  zone_or_404(backend, origin);
  return {200, update_key_json(update_key_or_404(call, backend, origin))};
}

Reply delete_update_key(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  zone_or_404(backend, origin);
  const auto key = update_key_or_404(call, backend, origin);
  backend.remove_update_key(origin, key.name);
  note(call, backend, "key.delete", origin, key.name);
  return {204, nullptr};
}

// An update key's explicit roll (Decision 74): staged, reported, committed
// when external, aborted. A roll's ETag is its next id, so a commit or an
// abort acts on the roll that was read and on no later one.
const char* roll_state_name(daemon::RollReport::State state) {
  static constexpr const char* names[] = {"none", "waiting", "stopped", "aborting"};
  return names[static_cast<std::size_t>(state)];
}

std::string roll_etag(const daemon::RollReport& report) { return report.next_id.empty() ? "" : "\"roll-" + report.next_id + "\""; }

// {"key", "zone", "state", "next_id", "outstanding": {node: why}}: never a
// secret.
Reply roll_reply(int status, const daemon::UpdateKey& key, const daemon::RollReport& report) {
  json::object outstanding;
  for (const auto& [node, why] : report.outstanding) outstanding[node] = why;
  json::object out{{"key", key.name}, {"zone", key.zone}, {"state", roll_state_name(report.state)}, {"outstanding", std::move(outstanding)}};
  if (!report.next_id.empty()) out["next_id"] = report.next_id;
  return {status, std::move(out), roll_etag(report)};
}

void no_body(const Call& call) {
  if (call.body) throw ApiError(400, "unexpected_body", "this route takes no body");
}

Reply get_roll(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  zone_or_404(backend, origin);
  const auto key = update_key_or_404(call, backend, origin);
  return roll_reply(200, key, backend.roll_report(key.name, now_seconds(call)));
}

// Staged; {"external": true} for a key no node keeps an ini for, whose next
// secret is then given here once, never again.
Reply stage_roll(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  zone_or_404(backend, origin);
  const auto key = update_key_or_404(call, backend, origin);
  bool external = false;
  if (call.body) {
    Reader reader(*call.body, "the roll");
    external = reader.optional_boolean("external").value_or(false);
    reader.done();
  }
  auto secret = backend.stage_roll(origin, key.name, external);
  try {
    note(call, backend, "key.roll", origin, key.name + (external ? " (external)" : ""));
    auto reply = roll_reply(202, key, backend.roll_report(key.name, now_seconds(call)));
    if (secret) reply.body.as_object()["secret"] = dannan::encoding::base64(*secret);
    if (secret) dannan::identity::cleanse(*secret);
    return reply;
  } catch (...) {
    if (secret) dannan::identity::cleanse(*secret);
    throw;
  }
}

// If-Match against the roll's ETag: 428 without it, 412 when another roll
// stands, or none.
daemon::UpdateKey matched_roll(const Call& call, Backend& backend, const std::string& origin) {
  check_query(call, {});
  no_body(call);
  zone_or_404(backend, origin);
  auto key = update_key_or_404(call, backend, origin);
  if (!call.if_match) throw ApiError(428, "precondition_required", "a roll's commit or abort needs If-Match with the roll's ETag");
  if (*call.if_match != roll_etag(backend.roll_report(key.name, now_seconds(call))))
    throw ApiError(412, "precondition_failed", "the key's roll has changed since its ETag was read");
  return key;
}

// An external roll made final: the next secret the only one.
Reply commit_roll(const Call& call, Backend& backend) {
  const auto origin = zone_parameter(call);
  const auto key = matched_roll(call, backend, origin);
  backend.commit_roll(origin, key.name);
  note(call, backend, "key.roll.commit", origin, key.name);
  return roll_reply(200, key, backend.roll_report(key.name, now_seconds(call)));
}

// The inis written back by the nodes that took the next secret; the next is
// dropped once they all have (202: the report says who is outstanding).
Reply abort_roll(const Call& call, Backend& backend) {
  const auto origin = zone_parameter(call);
  const auto key = matched_roll(call, backend, origin);
  backend.abort_roll(origin, key.name);
  note(call, backend, "key.roll.abort", origin, key.name);
  return roll_reply(202, key, backend.roll_report(key.name, now_seconds(call)));
}

// Every key's roll staged, as after a node is retired; never external, so no
// secret is given: a key refused (one staged already, or no node keeps its
// ini) is named with why, and the others are staged. A zone with a reseed
// pending is passed over, its keys unstaged, and named under "skipped" with
// the serial pending, so the call never stops halfway (Decision 114).
Reply roll_every_key(const Call& call, Backend& backend) {
  check_query(call, {});
  no_body(call);
  json::array keys;
  json::array skipped;
  std::map<std::string, std::optional<std::uint64_t>> pending;  // zone to its reseed's serial, read once each
  // Once a key is staged, a failure no longer means nothing was written: it
  // is answered as an outcome unknown (Decision 140), and the keys read again.
  std::size_t staged = 0;
  try {
    for (const auto& [name, key] : backend.update_keys()) {
      auto found = pending.find(key.zone);
      if (found == pending.end()) {
        const auto zone = backend.zone(key.zone);
        found = pending.emplace(key.zone, zone ? zone->reseed_pending : std::nullopt).first;
        if (found->second) skipped.emplace_back(json::object{{"zone", key.zone}, {"reason", "reseed pending"}, {"reseed_pending", *found->second}});
      }
      if (found->second) continue;
      json::object one{{"key", name}, {"zone", key.zone}};
      try {
        backend.stage_roll(key.zone, name, false);
        ++staged;
        note(call, backend, "key.roll", key.zone, name);
        one["outcome"] = "staged";
      } catch (const daemon::RollRefused& refused) {
        one["outcome"] = "refused";
        one["why"] = refused.what();
      }
      keys.emplace_back(std::move(one));
    }
  } catch (const daemon::OutcomeUnknown&) {
    throw;
  } catch (const std::exception& error) {
    if (staged == 0) throw;
    throw daemon::OutcomeUnknown("the roll of every key stopped with " + std::to_string(staged) + " staged: " + error.what());
  }
  return {200, json::object{{"keys", std::move(keys)}, {"skipped", std::move(skipped)}}};
}

std::vector<Route> make_routes() {
  const Need read_zone_need{Role::read_only, Scope::zone};
  const Need read_cluster_need{Role::read_only, Scope::cluster};
  return {
      {"GET", base, {Role::read_only, Scope::some_zone}, list_zones},  // LCOV_EXCL_LINE: the list's unwinding, only by bad_alloc
      {"POST", base, {Role::administrator, Scope::cluster}, create_zone},
      {"GET", base + "/{zone}", read_zone_need, get_zone},
      {"PATCH", base + "/{zone}", {Role::administrator, Scope::zone}, patch_zone_route},
      {"DELETE", base + "/{zone}", {Role::administrator, Scope::zone}, delete_zone},
      {"GET", base + "/{zone}/recordsets", read_zone_need, list_record_sets},
      {"GET", base + "/{zone}/recordsets/{name}/{type}", read_zone_need, get_record_set},
      // A batch of up to 1000 changes, its body bounded apart.
      {"POST", base + "/{zone}/changes", {Role::editor, Scope::zone}, submit_changes, true},
      {"GET", base + "/{zone}/changes/{id}", read_zone_need, get_batch},
      {"GET", base + "/{zone}/dnssec", read_zone_need, get_dnssec},
      // A key's secret opens the zone to whoever holds it: an administrator's.
      {"GET", base + "/{zone}/keys", {Role::administrator, Scope::zone}, list_update_keys},
      {"POST", base + "/{zone}/keys", {Role::administrator, Scope::zone}, create_update_key},
      {"GET", base + "/{zone}/keys/{name}", {Role::administrator, Scope::zone}, get_update_key},
      {"DELETE", base + "/{zone}/keys/{name}", {Role::administrator, Scope::zone}, delete_update_key},
      {"GET", base + "/{zone}/keys/{name}/roll", {Role::administrator, Scope::zone}, get_roll},
      {"POST", base + "/{zone}/keys/{name}/roll", {Role::administrator, Scope::zone}, stage_roll},
      {"POST", base + "/{zone}/keys/{name}/roll/commit", {Role::administrator, Scope::zone}, commit_roll},
      {"POST", base + "/{zone}/keys/{name}/roll/abort", {Role::administrator, Scope::zone}, abort_roll},
      {"POST", root + "/keys/roll", {Role::administrator, Scope::cluster}, roll_every_key},
      {"GET", root + "/nodes", read_cluster_need, list_nodes},
      {"GET", root + "/nodes/{node}/retire", read_cluster_need, get_retire},
      {"POST", root + "/nodes/{node}/retire", {Role::administrator, Scope::cluster}, ask_retire},
      {"POST", root + "/nodes/{node}/forget", {Role::administrator, Scope::cluster}, forget_member},
      {"GET", root + "/status", read_cluster_need, get_status},
      {"GET", root + "/audit", read_cluster_need, list_audit},
      {"GET", root + "/upstreams", read_cluster_need, list_upstreams},
      {"GET", root + "/upstreams/{plugin}", read_cluster_need, get_upstream},
      {"PUT", root + "/upstreams/{plugin}", {Role::administrator, Scope::cluster}, put_upstream},
      {"DELETE", root + "/upstreams/{plugin}", {Role::administrator, Scope::cluster}, remove_upstream},
      {"DELETE", root + "/upstreams/{plugin}/records/{digest}", {Role::administrator, Scope::cluster}, remove_upstream_record},
      {"POST", root + "/upstreams/{plugin}/records", {Role::administrator, Scope::cluster}, add_upstream_record},
  };
}

}  // namespace

const std::vector<Route>& routes() {
  static const std::vector<Route> table = make_routes();
  return table;
}

Reply dispatch(const Route& route, const Call& call, Backend& backend) {
  const auto failed = [](int status, const std::string& code, const std::string& message) { return Reply{status, error_body(code, message)}; };
  try {
    const auto zone = call.parameters.find("zone");
    if (!allowed(call.identity, route.need, zone == call.parameters.end() ? "" : zone->second))
      return failed(403, "forbidden", std::string("this needs the ") + role_name(route.need.role) + " role");
    if (call.body && (call.method == "GET" || call.method == "DELETE")) throw ApiError(400, "unexpected_body", "this route takes no body");
    return route.handle(call, backend);
  } catch (const ApiError& error) {
    return failed(error.status(), error.code(), error.what());
  } catch (const daemon::NoMajority& error) {
    // A shared code, never prefixed (Decision 139), with the side's evidence.
    auto body = error_body("no_majority", error.what());
    const auto& seen = error.evidence();
    body.as_object()["error"].as_object()["evidence"] = json::object{{"reachable", seen.reachable}, {"needed", seen.needed}, {"members", seen.members}};
    return {409, std::move(body)};
  } catch (const daemon::NoZone& error) {
    return failed(404, "no_zone", error.what());
  } catch (const daemon::ZoneChanged& error) {
    return failed(412, "precondition_failed", error.what());
  } catch (const daemon::AlreadyExists& error) {
    return failed(409, "exists", error.what());
  } catch (const daemon::ReseedPending& error) {
    return failed(409, "reseed_pending", error.what());
  } catch (const daemon::Threshold::RetireRefused& error) {
    return failed(409, error.code, error.what());
  } catch (const daemon::RollRefused& error) {
    return failed(409, "roll_refused", error.what());
  } catch (const daemon::OutcomeUnknown& error) {
    // Written or not, nobody can say yet (Decision 140): read before trying again.
    return failed(503, "timed_out", error.what());
  } catch (const std::invalid_argument& error) {
    return failed(400, "invalid", error.what());
  } catch (const std::exception& error) {
    return failed(503, "unavailable", error.what());
  }
}

}  // namespace manannan::admin
