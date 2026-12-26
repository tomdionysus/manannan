//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/routes.h"

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <initializer_list>
#include <limits>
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

namespace kit = dannan::admin;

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

// A change to merged data, made by `write` from the zone as this node holds
// it. With If-Held, only while that is still the zone the caller saw; without
// it, a write another overtook on this node is made again from what now stands.
void change_zone(const Call& call, Backend& backend, const std::string& origin, const std::function<void(const daemon::ZoneState&)>& write) {
  // "*" asks only that the zone is there, which every change does.
  if (call.if_match && *call.if_match != "*")
    throw ApiError(400, "invalid", "a zone is merged between the nodes, so no change to it is decided against a version: send If-Held, not If-Match");
  constexpr int most_tries = 8;
  for (int tries = 1;; ++tries) {
    const auto zone = zone_or_404(backend, origin);
    if (call.if_held && *call.if_held != etag(zone.stamp)) throw daemon::ZoneChanged(origin);
    try {
      return write(zone);
    } catch (const daemon::ZoneChanged&) {
      if (call.if_held) throw;
      if (tries == most_tries) throw ApiError(503, "busy", "the zone " + origin + " kept changing under this change: try again shortly");
    }
  }
}

// A zone with a reseed pending is its name and the serial pending alone.
json::object zone_summary(const std::string& origin, const daemon::ZoneState& zone) {
  if (zone.reseed_pending) return json::object{{"name", origin}, {"reseed_pending", *zone.reseed_pending}};
  auto out = zone_json(origin, zone.settings);
  out["record_sets"] = zone.sets.size();
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

// A record set's place in a listing: its owner, type and view.
std::string place(const daemon::RecordSet& set) { return set.owner + '\t' + set.type + '\t' + set.view; }

// The lists (Decision 145): the contract's {items, next}, with sort,
// filter[f], filter[f][gt|gte|lt|lte] and q on every one, read by the kit's
// list_query. A field that is not there is null, which passes no filter.
kit::FieldValue text_or_null(const std::string& text) { return text.empty() ? kit::FieldValue{} : kit::FieldValue{text}; }

// Zones sort and filter by name alone, so that a page loads its own zones
// and no others.
const kit::ListSpec<std::string> zone_list(
    {{kit::ListField("name", kit::FieldKind::string, {}, true), [](const std::string& origin) -> kit::FieldValue { return origin; }}},
    [](const std::string& origin) { return origin; }, [](const std::string& origin) -> json::value { return json::string(origin); });

const kit::ListSpec<daemon::RecordSet> record_set_list(
    {{kit::ListField("name", kit::FieldKind::string, {}, true), [](const daemon::RecordSet& set) -> kit::FieldValue { return set.owner; }},
     {kit::ListField("type"), [](const daemon::RecordSet& set) -> kit::FieldValue { return set.type; }},
     {kit::ListField("ttl", kit::FieldKind::number), [](const daemon::RecordSet& set) -> kit::FieldValue { return std::uint64_t{set.ttl}; }},
     {kit::ListField("view"), [](const daemon::RecordSet& set) { return text_or_null(set.view); }}},
    place, [](const daemon::RecordSet& set) -> json::value { return record_set_json(set); });

const kit::ListSpec<NodeInfo> node_list(
    {{kit::ListField("id"), [](const NodeInfo& node) -> kit::FieldValue { return node.id; }},
     {kit::ListField("ipv4", kit::FieldKind::string, {}, true), [](const NodeInfo& node) { return text_or_null(node.ipv4); }},
     {kit::ListField("ipv6", kit::FieldKind::string, {}, true), [](const NodeInfo& node) { return text_or_null(node.ipv6); }},
     {kit::ListField("active", kit::FieldKind::boolean), [](const NodeInfo& node) -> kit::FieldValue { return node.active; }},
     {kit::ListField("public", kit::FieldKind::boolean), [](const NodeInfo& node) -> kit::FieldValue { return node.public_path; }},
     {kit::ListField("serves", kit::FieldKind::boolean), [](const NodeInfo& node) -> kit::FieldValue { return node.serves; }},
     {kit::ListField("health", kit::FieldKind::number), [](const NodeInfo& node) -> kit::FieldValue { return std::uint64_t{node.health}; }},
     {kit::ListField("observed_ns", kit::FieldKind::number),
      [](const NodeInfo& node) { return node.observed_ns == 0 ? kit::FieldValue{} : kit::FieldValue{std::int64_t{node.observed_ns}}; }}},
    [](const NodeInfo& node) { return node.id; }, [](const NodeInfo& node) -> json::value { return node_json(node); });

// Newest first, as the log has always listed.
const kit::ListSpec<AuditEntry> audit_list(
    {{kit::ListField("id"), [](const AuditEntry& entry) -> kit::FieldValue { return entry.id; }},
     {kit::ListField("at_ns", kit::FieldKind::number), [](const AuditEntry& entry) -> kit::FieldValue { return entry.at_ns; }},
     {kit::ListField("who", kit::FieldKind::string, {}, true), [](const AuditEntry& entry) -> kit::FieldValue { return entry.who; }},
     {kit::ListField("action"), [](const AuditEntry& entry) -> kit::FieldValue { return entry.action; }},
     {kit::ListField("target", kit::FieldKind::string, {}, true), [](const AuditEntry& entry) -> kit::FieldValue { return entry.target; }}},
    [](const AuditEntry& entry) { return entry.id; }, [](const AuditEntry& entry) -> json::value { return audit_json(entry); }, "-id");

// A key's TSIG algorithm as the API names it, without the name's final dot.
std::string algorithm_text(const daemon::UpdateKey& key) {
  const auto text = daemon::update_key_algorithm(key).to_text();
  return text.substr(0, text.size() - 1);
}

const kit::ListSpec<daemon::UpdateKey> update_key_list(
    {{kit::ListField("name", kit::FieldKind::string, {}, true), [](const daemon::UpdateKey& key) -> kit::FieldValue { return key.name; }},
     {kit::ListField("subtree", kit::FieldKind::string, {}, true), [](const daemon::UpdateKey& key) -> kit::FieldValue { return key.subtree; }},
     {kit::ListField("algorithm"), [](const daemon::UpdateKey& key) -> kit::FieldValue { return algorithm_text(key); }},
     {kit::ListField("lifetime", kit::FieldKind::number), [](const daemon::UpdateKey& key) -> kit::FieldValue { return std::uint64_t{key.lifetime}; }},
     {kit::ListField("update", kit::FieldKind::boolean), [](const daemon::UpdateKey& key) -> kit::FieldValue { return key.update; }}},
    [](const daemon::UpdateKey& key) { return key.name; }, [](const daemon::UpdateKey& key) -> json::value { return update_key_json(key); });

// A registry record, kept in the store or removed; a removal's owed,
// outcome and evidence are null for a kept record. Adding a record clears
// its removal, so no id is both.
struct UpstreamItem {
  UpstreamRemoval record;
  bool removed = false;
};

json::value upstream_json(const UpstreamItem& item) {
  json::object out{{"plugin", item.record.plugin},
                   {"digest", item.record.digest},
                   {"node", item.record.node},
                   {"record", item.record.record},
                   {"state", item.removed ? "removed" : "kept"}};
  if (item.removed) {
    out["owed"] = item.record.owed;
    out["outcome"] = item.record.outcome;
    out["evidence"] = item.record.evidence;
  }
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

const kit::ListSpec<UpstreamItem> upstream_list(
    {{kit::ListField("plugin"), [](const UpstreamItem& item) -> kit::FieldValue { return item.record.plugin; }},
     {kit::ListField("digest"), [](const UpstreamItem& item) -> kit::FieldValue { return item.record.digest; }},
     {kit::ListField("node"), [](const UpstreamItem& item) -> kit::FieldValue { return item.record.node; }},
     {kit::ListField("record", kit::FieldKind::string, {}, true), [](const UpstreamItem& item) -> kit::FieldValue { return item.record.record; }},
     {kit::ListField("state", kit::FieldKind::enumeration, {"kept", "removed"}),
      [](const UpstreamItem& item) -> kit::FieldValue { return std::string(item.removed ? "removed" : "kept"); }},
     {kit::ListField("owed", kit::FieldKind::boolean),
      [](const UpstreamItem& item) { return item.removed ? kit::FieldValue{item.record.owed} : kit::FieldValue{}; }}},
    [](const UpstreamItem& item) { return item.record.plugin + "/" + item.record.digest; }, upstream_json);

json::value registry_json(const UpstreamRegistry& registry) {
  json::array secrets;
  for (const auto& key : registry.secrets) secrets.emplace_back(key);
  return json::object{{"plugin", registry.plugin}, {"settings", registry.settings}, {"secrets", std::move(secrets)}};
}

const kit::ListSpec<UpstreamRegistry> registry_list(
    {{kit::ListField("plugin", kit::FieldKind::string, {}, true), [](const UpstreamRegistry& registry) -> kit::FieldValue { return registry.plugin; }}},
    [](const UpstreamRegistry& registry) { return registry.plugin; }, registry_json);

// A late write asked about, its values read for the page alone.
struct LateItem {
  std::string node;
  daemon::LateInbox::Item item;
  daemon::LateWrite write{};
};

std::string late_id(const LateItem& late) {
  const auto token = std::to_string(late.item.token);  // 20 digits at most
  return std::string(20 - token.size(), '0') + token + " " + late.item.space + " " + late.item.key;
}

// The token is text, since a JSON number holds only 53 bits of it. A value is
// left out where it is a secret's, or no text.
json::value late_json(const LateItem& late) {
  const auto plain = [](const std::optional<std::string>& value) {
    return !value || std::ranges::all_of(*value, [](char c) { return static_cast<unsigned char>(c) < 0x80; });
  };
  const auto& write = late.write;
  const bool shown = daemon::late_value_shown(write) && plain(write.held) && plain(write.brought);
  const auto value = [&](const std::optional<std::string>& text) { return shown && text ? json::value(json::string(*text)) : json::value(nullptr); };
  const char* standing = write.standing == daemon::LateStanding::unseen             ? "unseen"
                         : write.standing == daemon::LateStanding::seen_and_removed ? "seen_and_removed"
                                                                                    : "below_frontier";
  return json::object{{"node", late.node},
                      {"token", std::to_string(late.item.token)},
                      {"space", late.item.space},
                      {"key", late.item.key},
                      {"standing", standing},
                      {"removal", write.removal},
                      {"held_here", write.held.has_value()},
                      {"values_shown", shown},
                      {"held", value(write.held)},
                      {"brought", value(write.brought)}};
}

const kit::ListSpec<LateItem> late_list({{kit::ListField("space"), [](const LateItem& late) -> kit::FieldValue { return late.item.space; }},
                                         {kit::ListField("key", kit::FieldKind::string, {}, true),
                                          [](const LateItem& late) -> kit::FieldValue { return late.item.key; }}},
                                        late_id, late_json);

template <class T>
struct Page {
  std::vector<T> items;
  json::value next = nullptr;  // the next page's cursor, or null
};

// One page of `items`: those that pass the query, in its order, strictly
// after its cursor. Any query parameter but the contract's is refused, as
// on every route (spec 11.2).
template <class T>
Page<T> page_of(const Call& call, const kit::ListSpec<T>& spec, std::vector<T> items) {
  for (const auto& [name, value] : call.query)
    if (name != "sort" && name != "q" && name != "limit" && name != "cursor" && !name.starts_with("filter["))
      throw ApiError(400, "unknown_parameter", "a query parameter this route does not know: " + name);
  std::string why;
  const auto query = kit::list_query(spec.schema(), call.query, call.paging, &why);
  if (!query) throw ApiError(400, "invalid", why);
  std::erase_if(items, [&](const T& item) { return !spec.passes(*query, item) || !spec.after(*query, item); });
  std::sort(items.begin(), items.end(), [&](const T& a, const T& b) { return spec.before(*query, a, b); });
  Page<T> page{std::move(items)};
  if (page.items.size() > query->limit) {
    page.items.erase(page.items.begin() + static_cast<std::ptrdiff_t>(query->limit), page.items.end());
    page.next = json::string(kit::cursor_of(*query, spec.key(*query, page.items.back()), spec.id(page.items.back())));
  }
  return page;
}

json::object page_body(json::array items, json::value next) { return json::object{{"items", std::move(items)}, {"next", std::move(next)}}; }

template <class T>
Reply list_reply(const Call& call, const kit::ListSpec<T>& spec, std::vector<T> items, std::string tag = {}) {
  auto page = page_of(call, spec, std::move(items));
  json::array out;
  for (const auto& item : page.items) out.emplace_back(spec.json(item));
  return {200, page_body(std::move(out), std::move(page.next)), std::move(tag)};
}

Reply list_zones(const Call& call, Backend& backend) {
  std::vector<std::string> origins;
  for (auto& origin : backend.origins())
    if (may_reach(call.identity, origin)) origins.push_back(std::move(origin));
  auto page = page_of(call, zone_list, std::move(origins));
  json::array zones;
  for (const auto& origin : page.items)
    if (const auto zone = backend.zone(origin)) zones.emplace_back(zone_summary(origin, *zone));  // none: removed since it was listed
  return {200, page_body(std::move(zones), std::move(page.next))};
}

// Every key a zone's acl rules and notify targets name is a key of the zone,
// or a 400: a key is made for a zone after the zone, so a new zone names none.
void check_zone_keys(Backend& backend, const std::string& origin, const daemon::ZoneSettings& settings) {
  const auto keys = backend.update_keys();
  for (const auto& name : daemon::named_keys(settings)) {
    const auto key = keys.find(name);
    if (key == keys.end() || !daemon::key_of_zone(key->second, origin)) throw ApiError(400, "unknown_key", "the zone has no key " + name);
  }
}

Reply create_zone(const Call& call, Backend& backend) {
  check_query(call, {});
  std::string origin;
  const auto settings = read_zone(body_of(call), true, &origin);
  // Outside a limit, refused before the store is read: never told it exists (Decision 143).
  if (!may_reach(call.identity, origin)) throw ApiError(403, "forbidden", "the zone " + origin + " is outside the zones this caller may reach");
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
  change_zone(call, backend, origin, [&](const daemon::ZoneState& zone) {
    const auto settings = patch_zone(body_of(call), zone.settings);
    check_zone_keys(backend, origin, settings);
    backend.put_zone(origin, settings, zone.stamp);
  });
  note(call, backend, "zone.update", origin);
  const auto changed = zone_or_404(backend, origin);
  return {200, zone_summary(origin, changed), etag(changed.stamp)};
}

Reply delete_zone(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto origin = zone_parameter(call);
  change_zone(call, backend, origin, [&](const daemon::ZoneState& zone) { backend.remove_zone(origin, zone.stamp); });
  note(call, backend, "zone.delete", origin);
  return {204, nullptr};
}

// The call with filter[name] and filter[type] as the store keys them, each
// of a filter's values (comma-separated), as a name and a type are read
// anywhere else: filter[type]=mx is MX, filter[name]=WWW.example.com is
// www.example.com.
Call stored_filters(const Call& call) {
  Call out = call;
  for (auto& [name, value] : out.query) {
    const bool names = name == "filter[name]";
    if (!names && name != "filter[type]") continue;
    std::string stored;
    for (std::size_t from = 0, comma = 0; comma != std::string::npos; from = comma + 1) {
      comma = value.find(',', from);
      const auto one = value.substr(from, comma == std::string::npos ? std::string::npos : comma - from);
      if (!stored.empty()) stored += ',';
      if (names) {
        try {
          stored += daemon::key_name(one);
        } catch (const std::invalid_argument&) {
          throw ApiError(400, "invalid", "filter[name] holds what is not a name: " + one);
        }
      } else {
        const auto type = dns::type_from_text(one);
        if (!type) throw ApiError(400, "invalid", "filter[type] holds what is not a record type: " + one);
        stored += dns::type_to_text(*type);
      }
    }
    value = std::move(stored);
  }
  return out;
}

Reply list_record_sets(const Call& call, Backend& backend) {
  const auto origin = zone_parameter(call);
  const auto zone = zone_or_404(backend, origin);
  std::vector<daemon::RecordSet> sets;
  sets.reserve(zone.sets.size());
  for (const auto& stored : zone.sets) sets.push_back(stored.set);
  return list_reply(stored_filters(call), record_set_list, std::move(sets), etag(zone.stamp));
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
  Batch batch;
  change_zone(call, backend, origin, [&](const daemon::ZoneState& zone) {
    auto request = read_change_request(body_of(call));
    if (zone.settings.dnssec) refuse_signer_types(request.changes);
    const auto resolved = resolve(zone.sets, request.changes);
    for (auto& change : request.changes) change.set = keyed(std::move(change.set));
    batch = {backend.new_id(), origin, std::move(request.comment), std::move(request.changes), call.identity.subject, call.now_ns, BatchStatus::pending};
    backend.submit(batch, resolved, zone.stamp);
  });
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

Reply list_nodes(const Call& call, Backend& backend) { return list_reply(call, node_list, backend.nodes()); }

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

// The late writes the answering node asks about, and no other node's.
Reply list_late(const Call& call, Backend& backend) {
  auto held = backend.late_data();
  std::vector<LateItem> items;
  for (auto& item : held.asked) items.push_back({held.node, std::move(item)});
  auto page = page_of(call, late_list, std::move(items));
  json::array out;
  for (auto& late : page.items) {
    auto write = backend.read_late(late.item);
    if (!write) continue;  // answered since it was listed
    late.write = std::move(*write);
    out.emplace_back(late_json(late));
  }
  return {200, page_body(std::move(out), std::move(page.next))};
}

// The operator's answer to one of them. Another node's is refused, for its
// token names a batch on that node alone.
Reply answer_late(const Call& call, Backend& backend) {
  check_query(call, {});
  const auto refuse = [] {
    return ApiError(400, "invalid", R"(the body is {"node": id, "token": digits, "space": name, "key": key, "answer": "keep" or "drop"})");
  };
  const auto* body = body_of(call).if_object();
  if (!body || body->size() != 5) throw refuse();
  const auto field = [&](const char* name) {
    const auto* found = body->if_contains(name);
    if (!found || !found->is_string()) throw refuse();
    return std::string(found->get_string());
  };
  daemon::LateInbox::Item item{0, field("space"), field("key")};
  const auto token = field("token");
  const auto [end, error] = std::from_chars(token.data(), token.data() + token.size(), item.token);
  if (error != std::errc{} || end != token.data() + token.size()) throw refuse();
  const auto wanted = field("answer");
  if (wanted != "keep" && wanted != "drop") throw refuse();
  const auto here = backend.late_data().node;
  if (field("node") != here) throw ApiError(409, "other_node", "this node is " + here + ": a late write is answered on the node that brought it");
  const char* outcome = "kept";
  switch (backend.answer_late(item, wanted == "keep")) {
    case daemon::LateInbox::Answered::not_asked:
      throw ApiError(404, "not_asked", "nothing is asked of that late write, or no longer");
    case daemon::LateInbox::Answered::superseded:
      outcome = "superseded";
      break;
    case daemon::LateInbox::Answered::dropped:
      outcome = "dropped";
      break;
    case daemon::LateInbox::Answered::kept:
      break;
  }
  note(call, backend, "late.answer", item.space + "/" + item.key, outcome);
  return {200, json::object{{"outcome", outcome}}};
}

Reply get_status(const Call& call, Backend& backend) {
  check_query(call, {});
  return {200, status_json(backend.status())};
}

// Whether a limited caller sees an audit entry: one of a zone it reaches.
bool entry_visible(const Identity& identity, const AuditEntry& entry) {
  const bool of_zone = entry.action.starts_with("zone.") || entry.action.starts_with("changes.") || entry.action.starts_with("key.");
  return of_zone && may_reach(identity, entry.target);
}

Reply list_audit(const Call& call, Backend& backend) {
  // Read whole for any order or filter: the log keeps API changes alone, each
  // for audit_retention (daemon/admin_log.h). A limited caller sees its
  // zones' entries alone (Decision 143).
  auto entries = backend.audit(std::nullopt, std::numeric_limits<std::size_t>::max());
  if (!reaches_cluster(call.identity)) std::erase_if(entries, [&](const AuditEntry& entry) { return !entry_visible(call.identity, entry); });
  return list_reply(call, audit_list, std::move(entries));
}

// The registry records in the store and those removed, with where each
// removal's deletion at the registry stands (F4).
Reply list_upstreams(const Call& call, Backend& backend) {
  auto held = backend.upstreams();
  std::vector<UpstreamItem> items;
  for (auto& record : held.records)
    items.push_back({{std::move(record.plugin), std::move(record.digest), std::move(record.node), std::move(record.record), false, {}, {}}, false});
  for (auto& removal : held.removed) items.push_back({std::move(removal), true});
  return list_reply(call, upstream_list, std::move(items));
}

// The registries in the store, each with its shared settings.
Reply list_registries(const Call& call, Backend& backend) { return list_reply(call, registry_list, backend.upstreams().registries); }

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
  auto key = found == keys.end() ? std::nullopt : daemon::key_of_zone(found->second, origin);
  if (!key) throw ApiError(404, "no_key", "no key " + asked + " in the zone " + origin);
  return std::move(*key);
}

Reply list_update_keys(const Call& call, Backend& backend) {
  const auto origin = zone_parameter(call);
  zone_or_404(backend, origin);
  std::vector<daemon::UpdateKey> keys;
  for (const auto& [name, key] : backend.update_keys())
    if (auto here = daemon::key_of_zone(key, origin)) keys.push_back(std::move(*here));
  return list_reply(call, update_key_list, std::move(keys));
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
  key.id = backend.new_id();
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
// ini) is named with why, and the others are staged. A key change touches no
// serial, so a zone with a reseed pending is rolled as any other (Decision 172).
Reply roll_every_key(const Call& call, Backend& backend) {
  check_query(call, {});
  no_body(call);
  json::array keys;
  // Once a key is staged, a failure no longer means nothing was written: it
  // is answered as an outcome unknown (Decision 140), and the keys read again.
  std::size_t staged = 0;
  try {
    for (const auto& [name, key] : backend.update_keys()) {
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
  return {200, json::object{{"keys", std::move(keys)}}};
}

std::vector<Route> make_routes() {
  const Need read_zone{scopes::read, Reach::zone};
  const Need read_cluster{scopes::read, Reach::cluster};
  const Need keys{scopes::keys_write, Reach::zone};
  const Need admin_zone{scopes::admin, Reach::zone};
  const Need admin_cluster{scopes::admin, Reach::cluster};
  return {
      {"GET", base, {scopes::read, Reach::some_zone}, list_zones, false, &zone_list.schema()},  // LCOV_EXCL_LINE: the list's unwinding, only by bad_alloc
      // Its zone is in the body: the handler checks the reach.
      {"POST", base, {scopes::admin, Reach::some_zone}, create_zone},
      {"GET", base + "/{zone}", read_zone, get_zone},
      {"PATCH", base + "/{zone}", admin_zone, patch_zone_route},
      {"DELETE", base + "/{zone}", admin_zone, delete_zone},
      {"GET", base + "/{zone}/recordsets", read_zone, list_record_sets, false, &record_set_list.schema()},
      {"GET", base + "/{zone}/recordsets/{name}/{type}", read_zone, get_record_set},
      // A batch of up to 1000 changes, its body bounded apart.
      {"POST", base + "/{zone}/changes", {scopes::records_write, Reach::zone}, submit_changes, true},
      {"GET", base + "/{zone}/changes/{id}", read_zone, get_batch},
      {"GET", base + "/{zone}/dnssec", read_zone, get_dnssec},
      // A key's secret opens the zone to whoever holds it: keys.write, read or changed.
      {"GET", base + "/{zone}/keys", keys, list_update_keys, false, &update_key_list.schema()},
      {"POST", base + "/{zone}/keys", keys, create_update_key},
      {"GET", base + "/{zone}/keys/{name}", keys, get_update_key},
      {"DELETE", base + "/{zone}/keys/{name}", keys, delete_update_key},
      {"GET", base + "/{zone}/keys/{name}/roll", keys, get_roll},
      {"POST", base + "/{zone}/keys/{name}/roll", keys, stage_roll},
      {"POST", base + "/{zone}/keys/{name}/roll/commit", keys, commit_roll},
      {"POST", base + "/{zone}/keys/{name}/roll/abort", keys, abort_roll},
      {"POST", root + "/keys/roll", admin_cluster, roll_every_key},
      {"GET", root + "/nodes", read_cluster, list_nodes, false, &node_list.schema()},
      {"GET", root + "/nodes/{node}/retire", read_cluster, get_retire},
      {"POST", root + "/nodes/{node}/retire", admin_cluster, ask_retire},
      {"POST", root + "/nodes/{node}/forget", admin_cluster, forget_member},
      {"GET", root + "/late-data", read_cluster, list_late, false, &late_list.schema()},
      {"POST", root + "/late-data/answers", admin_cluster, answer_late},
      {"GET", root + "/status", read_cluster, get_status},
      // Narrowed to a limited caller's zones.
      {"GET", root + "/audit", {scopes::read, Reach::some_zone}, list_audit, false, &audit_list.schema()},
      {"GET", root + "/upstreams", read_cluster, list_upstreams, false, &upstream_list.schema()},
      {"GET", root + "/registries", read_cluster, list_registries, false, &registry_list.schema()},
      {"GET", root + "/upstreams/{plugin}", read_cluster, get_upstream},
      {"PUT", root + "/upstreams/{plugin}", admin_cluster, put_upstream},
      {"DELETE", root + "/upstreams/{plugin}", admin_cluster, remove_upstream},
      {"DELETE", root + "/upstreams/{plugin}/records/{digest}", admin_cluster, remove_upstream_record},
      {"POST", root + "/upstreams/{plugin}/records", admin_cluster, add_upstream_record},
  };
}

}  // namespace

const std::vector<Route>& routes() {
  static const std::vector<Route> table = make_routes();
  return table;
}

// The contract's code for one of ours (Decision 144): the table's where it
// says the same thing, no_majority as it is (Decision 139), and
// manannan.<code> for the rest.
std::string kit_code(int status, const std::string& code) {
  if (status == 404) return "not_found";
  if (code == "exists") return "duplicate";
  if (code == "precondition_failed") return "changed";
  if (code == "precondition_required") return "if_match_required";
  for (const char* same : {"forbidden", "invalid", "timed_out", "unavailable", "busy", "no_majority"})
    if (code == same) return code;
  return "manannan." + code;
}

Reply dispatch(const Route& route, const Call& call, Backend& backend) {
  const auto failed = [](int status, const std::string& code, const std::string& message) {
    return Reply{status, error_body(kit_code(status, code), message)};
  };
  try {
    if (!holds(call.identity, route.need.scope)) return failed(403, "forbidden", "this needs the scope " + route.need.scope);
    if (route.need.reach == Reach::cluster && !reaches_cluster(call.identity))
      return failed(403, "forbidden", "a caller limited to some zones reaches no cluster route");
    if (route.need.reach == Reach::zone && !may_reach(call.identity, call.parameters.at("zone")))
      return failed(404, "no_zone", "no zone " + call.parameters.at("zone"));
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
    return failed(412, "not_held", error.what());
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
