//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/routes.h"

#include <sodium.h>

#include <algorithm>
#include <cstdio>
#include <initializer_list>
#include <span>
#include <stdexcept>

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

daemon::ZoneState zone_or_404(Backend& backend, const std::string& origin) {
  auto zone = backend.zone(origin);
  if (!zone) throw ApiError(404, "no_zone", "no zone " + origin);
  return std::move(*zone);
}

// If-Match against the zone's ETag: 428 without it, 412 when stale.
void check_match(const Call& call, const daemon::ZoneState& zone) {
  if (!call.if_match) throw ApiError(428, "precondition_required", "a change needs If-Match with the zone's ETag");
  if (*call.if_match != etag(zone.stamp)) throw ApiError(412, "precondition_failed", "the zone has changed since its ETag was read");
}

json::object zone_summary(const std::string& origin, const daemon::ZoneState& zone) {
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

Reply create_zone(const Call& call, Backend& backend) {
  check_query(call, {});
  std::string origin;
  const auto settings = read_zone(body_of(call), true, &origin);
  if (backend.zone(origin)) throw ApiError(409, "exists", "the zone " + origin + " exists");
  backend.create_zone(origin, settings);
  note(call, backend, "zone.create", origin);
  const auto zone = zone_or_404(backend, origin);
  return {201, zone_summary(origin, zone), etag(zone.stamp), base + "/" + origin};
}

Reply get_zone(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  const auto zone = zone_or_404(backend, origin);
  return {200, zone_summary(origin, zone), etag(zone.stamp)};
}

Reply patch_zone_route(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  const auto zone = zone_or_404(backend, origin);
  check_match(call, zone);
  backend.put_zone(origin, patch_zone(body_of(call), zone.settings), zone.stamp);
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

std::string base64(std::span<const std::uint8_t> octets) {
  std::string out(sodium_base64_ENCODED_LEN(octets.size(), sodium_base64_VARIANT_ORIGINAL), '\0');
  sodium_bin2base64(out.data(), out.size(), octets.data(), octets.size(), sodium_base64_VARIANT_ORIGINAL);
  out.resize(out.size() - 1);  // its terminating NUL
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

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
  auto secret = backend.random_octets(32);
  daemon::UpdateKey key{request.name, origin, request.subtree, request.lifetime, {}};
  for (const auto& [node, public_key] : sealers) key.sealed[node] = daemon::seal_secret(secret, public_key);
  try {
    backend.create_update_key(key);
  } catch (...) {
    sodium_memzero(secret.data(), secret.size());
    throw;
  }
  note(call, backend, "key.create", origin, key.name);
  auto out = update_key_json(key);
  out["secret"] = base64(secret);
  sodium_memzero(secret.data(), secret.size());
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
      // A batch of up to 1000 changes.
      {"POST", base + "/{zone}/changes", {Role::editor, Scope::zone}, submit_changes, 1024 * 1024},
      {"GET", base + "/{zone}/changes/{id}", read_zone_need, get_batch},
      {"GET", base + "/{zone}/dnssec", read_zone_need, get_dnssec},
      // A key's secret opens the zone to whoever holds it: an administrator's.
      {"GET", base + "/{zone}/keys", {Role::administrator, Scope::zone}, list_update_keys},
      {"POST", base + "/{zone}/keys", {Role::administrator, Scope::zone}, create_update_key},
      {"GET", base + "/{zone}/keys/{name}", {Role::administrator, Scope::zone}, get_update_key},
      {"DELETE", base + "/{zone}/keys/{name}", {Role::administrator, Scope::zone}, delete_update_key},
      {"GET", root + "/nodes", read_cluster_need, list_nodes},
      {"GET", root + "/status", read_cluster_need, get_status},
      {"GET", root + "/audit", read_cluster_need, list_audit},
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
  } catch (const daemon::NoZone& error) {
    return failed(404, "no_zone", error.what());
  } catch (const daemon::ZoneChanged& error) {
    return failed(412, "precondition_failed", error.what());
  } catch (const daemon::AlreadyExists& error) {
    return failed(409, "exists", error.what());
  } catch (const std::invalid_argument& error) {
    return failed(400, "invalid", error.what());
  } catch (const std::exception& error) {
    return failed(503, "unavailable", error.what());
  }
}

}  // namespace manannan::admin
