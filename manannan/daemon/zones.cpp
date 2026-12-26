//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/zones.h"

#include <dagda/heads/register_map.h>
#include <dannan/contract/time_wait.h>
#include <dannan/identity/node_id.h>
#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <limits>
#include <map>
#include <set>
#include <span>
#include <stdexcept>
#include <string_view>
#include <tuple>
#include <utility>

#include "manannan/dns/zone_file.h"

namespace manannan::daemon {
namespace {

constexpr const char* zone_prefix = "zone/";
constexpr const char* set_prefix = "rrset/";
constexpr const char* key_prefix = "dnskey/";
constexpr const char* view_prefix = "view/";
constexpr const char* batch_prefix = "batch/";
constexpr const char* serial_prefix = "serial/";
// A signed zone's key records as the threshold key signed them (Decision 127).
constexpr const char* keystate_prefix = "keystate/";
constexpr const char* ack_part = "/ack/";
constexpr const char* journal_prefix = "journal/";
constexpr const char* applied_prefix = "applied/";
constexpr const char* agreed_prefix = "zone-serial/";
constexpr const char* snapshot_prefix = "snapshot/";
// A zone with an entry in the journal: the zones a node builds at start.
constexpr const char* journalled_prefix = "journalled/";
// Each snapshot's serial, written with it: what a build looks for snapshots at.
constexpr const char* snapshot_index_prefix = "snapshot-index/";
// An entry found damaged, by serial: a node that built through it snapshots
// its state, so the zone builds without it.
constexpr const char* damage_prefix = "damage/";
constexpr const char* snapshot_magic = "manannan-snapshot 1";
// A journal entry's parts are each well within the store's bound on a value.
constexpr std::size_t entry_part_octets = 60000;
constexpr const char* entry_magic = "manannan-journal 1";
// S3: a signed journalled zone's stored signatures, each in a register of
// its own, written in the entry of the change that signed it:
// sig/<origin>/<view>/<owner>/<TYPE>, and denial/<origin>/<view>/<owner> for
// the NSEC or NSEC3 record at an owner.
constexpr const char* sig_prefix = "sig/";
constexpr const char* denial_prefix = "denial/";
// A plain change accepted and not yet numbered (Decision 168):
// pending/<origin>/<id>, "<made ms>\n" and its text as an entry's. Outside the
// zone's own registers, since it is on no serial.
constexpr const char* pending_prefix = "pending/";
// The mark an entry puts for each accepted change it numbers (Decision 169):
// numbered/<origin>/<id>, "<made ms>\n" and each register it wrote, one a line.
constexpr const char* numbered_prefix = "numbered/";
constexpr std::chrono::hours numbered_retention{24 * 30};

std::string to_hex(std::span<const std::uint8_t> octets) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string text;
  for (const auto octet : octets) {
    text += digits[octet >> 4];
    text += digits[octet & 0x0f];
  }
  return text;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

std::optional<std::vector<std::uint8_t>> from_hex(const std::string& text) {
  if (text.size() % 2 != 0) return std::nullopt;
  std::vector<std::uint8_t> octets;
  for (std::size_t i = 0; i < text.size(); i += 2) {
    const auto digit = [](char c) -> int { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
    const int high = digit(text[i]);
    const int low = digit(text[i + 1]);
    if (high < 0 || low < 0) return std::nullopt;
    octets.push_back(static_cast<std::uint8_t>(high << 4 | low));
  }
  return octets;
}
constexpr std::size_t page_operations = 256;
// How long a load waits for the cluster's newest head before it reads its own.
constexpr std::chrono::milliseconds converge_deadline{5000};

dagda::store::Bytes bytes(const std::string& text) { return dagda::store::Bytes(text.begin(), text.end()); }
std::string text(const dagda::store::Bytes& bytes) { return std::string(bytes.begin(), bytes.end()); }

YAML::Node parse(const std::string& what, const std::string& text) {
  try {
    const YAML::Node node = YAML::Load(text);
    if (!node.IsMap()) throw std::runtime_error(what + " is not a map");
    return node;
  } catch (const YAML::Exception& error) {
    throw std::runtime_error(what + " is not YAML: " + error.what());
  }
}

template <typename T>
T field(const YAML::Node& node, const char* key, const std::string& what) {
  if (!node[key]) throw std::runtime_error(what + " has no " + key);
  try {
    return node[key].as<T>();
  } catch (const YAML::Exception&) {
    throw std::runtime_error(what + ": " + key + " is not what it should be");
  }
}

// The key of a record set, as names are keyed: "rrset/<origin>/<owner>/<TYPE>",
// and "@<view>" after the type for a view's own.
std::string set_key(const std::string& origin, const std::string& owner, const std::string& type, const std::string& view = "") {
  return set_prefix + origin + "/" + owner + "/" + type + (view.empty() ? "" : "@" + view);
}

// The type in a key's last part, without its view.
std::string type_part(const std::string& last) { return last.substr(0, last.find('@')); }

// A type as the space keys it: the mnemonic for the ten types named from the
// start, TYPEnnn for every other, though it has a mnemonic now; so a set
// stored before its type was named keeps its key, and nodes of either age
// write the same key for it. Its text everywhere else is the mnemonic.
std::string store_type(std::uint16_t type) {
  switch (type) {
    case dns::rr_type::a:
    case dns::rr_type::ns:
    case dns::rr_type::cname:
    case dns::rr_type::soa:
    case dns::rr_type::ptr:
    case dns::rr_type::mx:
    case dns::rr_type::txt:
    case dns::rr_type::aaaa:
    case dns::rr_type::srv:
    case dns::rr_type::caa:
      return dns::type_to_text(type);
    default:
      return "TYPE" + std::to_string(type);
  }
}

std::string key_type(const std::string& text) {
  const auto type = dns::type_from_text(text);
  if (!type) throw std::invalid_argument("not a record type: " + text);
  return store_type(*type);
}

// A type's text as a set carries it: its mnemonic, or TYPEnnn; text that
// names no type is left as it is, for the set's reading to refuse.
std::string canonical_type(const std::string& text) {
  const auto type = dns::type_from_text(text);
  return type ? dns::type_to_text(*type) : text;
}

// A register's place in the order: by stamp, then by writer.
bool later(const StoredRegister& a, const StoredRegister& b) { return a.stamp != b.stamp ? a.stamp > b.stamp : a.node > b.node; }

// The apex records a zone's settings make, with the serial given.
std::vector<dns::Record> apex_records(const dns::Name& origin, const ZoneSettings& zone, std::uint32_t serial) {
  const std::string apex = origin.to_text();
  std::string text = apex + " " + std::to_string(zone.ttl) + " IN SOA " + zone.primary + " " + zone.contact + " " + std::to_string(serial) + " " +
                     std::to_string(zone.refresh) + " " + std::to_string(zone.retry) + " " + std::to_string(zone.expire) + " " + std::to_string(zone.minimum) +
                     "\n";
  for (const auto& ns : zone.ns) text += apex + " " + std::to_string(zone.ttl) + " IN NS " + ns + "\n";
  for (const auto& part : {zone.primary, zone.contact})
    if (part.find_first_of("\n\r;()") != std::string::npos) throw std::invalid_argument("not a name: " + part);
  for (const auto& ns : zone.ns)
    if (ns.find_first_of("\n\r;()") != std::string::npos) throw std::invalid_argument("not a name: " + ns);
  return dns::parse_zone_file(text, origin);
}

// A record set's records: each RDATA read on a line of its own, which must
// give exactly one record of the set's owner and type.
std::vector<dns::Record> set_records(const dns::Name& origin, const RecordSet& set) {
  std::vector<dns::Record> records;
  const auto owner = dns::Name::from_text(set.owner);
  const auto type = dns::type_from_text(set.type);
  if (!owner || !type) throw std::invalid_argument("not an owner and type: " + set.owner + " " + set.type);
  if (set.records.empty()) throw std::invalid_argument("no records");
  for (const auto& rdata : set.records) {
    if (rdata.find_first_of("\n\r") != std::string::npos) throw std::invalid_argument("a record of more than one line");
    const auto read = dns::parse_zone_file(owner->to_text() + " " + std::to_string(set.ttl) + " IN " + set.type + " " + rdata, origin);
    if (read.size() != 1 || !(read.front().name == *owner) || read.front().type != *type) throw std::invalid_argument("not one record: " + rdata);
    records.push_back(read.front());
  }
  return records;
}

// Validation on write: a zone must hold with its apex alone. Throws std::invalid_argument when it does not.
void check_settings(const std::string& origin, const ZoneSettings& settings) {
  const auto name = dns::Name::from_text(origin);
  const dns::Zone check(*name, apex_records(*name, settings, 1), nullptr);
}

// Throws ZoneChanged unless the zone `held` is the one whose stamp was `read`, when one was.
void check_read(const std::string& zone, const std::optional<StoredRegister>& held, const std::optional<std::uint64_t>& read) {
  if (read && (!held || held->stamp != *read)) throw ZoneChanged(zone);
}

// A bound record set's shape: A or AAAA, no records of its own, and node ids.
void check_binding(const RecordSet& set) {
  if (set.nodes.empty()) return;
  const auto type = dns::type_from_text(set.type);
  if (!type || (*type != dns::rr_type::a && *type != dns::rr_type::aaaa)) throw std::invalid_argument("only an A or AAAA record set can be bound to nodes");
  if (!set.records.empty()) throw std::invalid_argument("a record set bound to nodes holds no records of its own");
  for (const auto& node : set.nodes)
    if (node.size() != 32 || node.find_first_not_of("0123456789abcdef") != std::string::npos) throw std::invalid_argument("not a node id: " + node);
}

// A service record set's shape: A, AAAA or SRV, nothing of its own, an advert named.
void check_service(const RecordSet& set) {
  if (!set.service) return;
  const auto type = dns::type_from_text(set.type);
  if (!type || (*type != dns::rr_type::a && *type != dns::rr_type::aaaa && *type != dns::rr_type::srv))
    throw std::invalid_argument("only an A, AAAA or SRV record set can be a service's");
  if (!set.records.empty() || !set.nodes.empty()) throw std::invalid_argument("a service's record set holds no records or nodes of its own");
  if (set.service->advert.empty()) throw std::invalid_argument("a service names the advert that marks its members");
}

// The nodes offering a service, in id order (spec 8.4): those active whose
// record carries the advert; following health, the ready and degraded, or
// when none is, the not-ready; the draining never.
std::vector<std::pair<std::string, const NodeView*>> service_members(const ServiceBinding& service, const Bindings& bindings) {
  std::vector<std::pair<std::string, const NodeView*>> all;
  for (const auto& [id, view] : bindings.nodes)
    if (view.active && view.adverts.count(service.advert)) all.emplace_back(id, &view);
  if (!service.follow_health) return all;
  std::vector<std::pair<std::string, const NodeView*>> healthy;
  std::vector<std::pair<std::string, const NodeView*>> not_ready;
  for (const auto& member : all) {
    if (member.second->health <= 1) healthy.push_back(member);
    if (member.second->health == 3) not_ready.push_back(member);
  }
  return healthy.empty() ? not_ready : healthy;
}

// A service host as the materialiser stores it, "<name> <A|AAAA> <rdata>":
// its owner, type and RDATA text.
struct HostRecord {
  std::string owner;
  std::string type;
  std::string rdata;
};
HostRecord host_record(const std::string& text) {
  const auto first = text.find(' ');
  const auto second = first == std::string::npos ? std::string::npos : text.find(' ', first + 1);
  if (second == std::string::npos) throw std::invalid_argument("not a service host: " + text);
  HostRecord host{text.substr(0, first), text.substr(first + 1, second - first - 1), text.substr(second + 1)};
  if (host.type != "A" && host.type != "AAAA") throw std::invalid_argument("not a service host: " + text);
  return host;
}

// What a service record set answers with, as record text: the members'
// addresses, or for SRV each member's port and own host name; and beside an
// SRV set, each such name's addresses, "<name> <A|AAAA> <address>".
struct ServiceAnswer {
  std::vector<std::string> records;
  std::vector<std::string> hosts;
};
ServiceAnswer service_answer(const RecordSet& set, const Bindings& bindings) {
  const auto members = service_members(*set.service, bindings);
  if (members.empty()) throw std::invalid_argument("no node offers the service");
  const auto type = *dns::type_from_text(set.type);
  ServiceAnswer answer;
  for (const auto& [id, view] : members) {
    if (type == dns::rr_type::a && !view->ipv4.empty()) answer.records.push_back(view->ipv4);
    if (type == dns::rr_type::aaaa && !view->ipv6.empty()) answer.records.push_back(view->ipv6);
    if (type != dns::rr_type::srv) continue;
    std::uint32_t port = set.service->port;
    if (port == 0) {
      const std::string& text = view->adverts.at(set.service->advert);
      if (text.empty() || text.size() > 5 || text.find_first_not_of("0123456789") != std::string::npos || std::stoul(text) > 65535) continue;
      port = static_cast<std::uint32_t>(std::stoul(text));
    }
    const std::string host = id.substr(0, 12) + "." + dns::Name::from_text(set.owner)->lowered().to_text();
    answer.records.push_back(std::to_string(set.service->priority) + " " + std::to_string(set.service->weight) + " " + std::to_string(port) + " " + host);
    if (!view->ipv4.empty()) answer.hosts.push_back(host + " A " + view->ipv4);
    if (!view->ipv6.empty()) answer.hosts.push_back(host + " AAAA " + view->ipv6);
  }
  std::sort(answer.records.begin(), answer.records.end());
  answer.records.erase(std::unique(answer.records.begin(), answer.records.end()), answer.records.end());
  if (answer.records.empty()) throw std::invalid_argument("no node offering the service has what this record set answers");
  return answer;
}

// The records of a dynamic set answering with `records`, and its service hosts beside them.
std::vector<dns::Record> answered_records(const dns::Name& origin, const RecordSet& set, const std::vector<std::string>& records,
                                          const std::vector<std::string>& hosts) {
  RecordSet answered = set;
  answered.service.reset();
  answered.records = records;
  auto all = set_records(origin, answered);
  for (const auto& text : hosts) {
    const auto host = host_record(text);
    const auto beside = set_records(origin, RecordSet{host.owner, host.type, set.ttl, {host.rdata}});
    all.insert(all.end(), beside.begin(), beside.end());
  }
  return all;
}

std::vector<dns::Record> service_records(const dns::Name& origin, const RecordSet& set, const Bindings& bindings) {
  const auto answer = service_answer(set, bindings);
  return answered_records(origin, set, answer.records, answer.hosts);
}

// The addresses a bound record set answers with, and the bindings dropped.
std::vector<std::string> bound_addresses(const RecordSet& set, const Bindings& bindings, std::vector<std::string>& dangling) {
  const bool ipv4 = dns::type_from_text(set.type) == dns::rr_type::a;
  std::set<std::string> fresh;
  std::set<std::string> known;
  for (const auto& id : set.nodes) {
    const auto found = bindings.nodes.find(id);
    const std::string address = found == bindings.nodes.end() ? std::string() : (ipv4 ? found->second.ipv4 : found->second.ipv6);
    if (address.empty()) {
      dangling.push_back(id);
      continue;
    }
    known.insert(address);
    const NodeView& view = found->second;
    if (view.active && view.public_path && bindings.now_ns - view.observed_ns <= bindings.stale_after.count()) fresh.insert(address);
  }
  const auto& chosen = fresh.empty() ? known : fresh;
  return {chosen.begin(), chosen.end()};
}

struct Candidate {
  StoredRegister stored;
  RecordSet set;
  std::vector<dns::Record> records;
};

struct ZoneParts {
  std::optional<StoredRegister> settings;
  std::vector<StoredRegister> sets;
};

}  // namespace

std::string key_name(const std::string& text) {
  const auto name = dns::Name::from_text(text);
  if (!name) throw std::invalid_argument("not a name: " + text);
  // '/' separates the parts of a key, so a name's own is escaped.
  std::string out;
  for (const char c : name->lowered().to_text()) out += c == '/' ? std::string("\\047") : std::string(1, c);
  return out;
}

std::vector<std::string> named_keys(const ZoneSettings& zone) {
  std::set<std::string> keys;
  for (const auto& rule : zone.acl) keys.insert(rule.keys.begin(), rule.keys.end());
  for (const auto& target : zone.notify)
    if (!target.key.empty()) keys.insert(target.key);
  return {keys.begin(), keys.end()};
}

std::string encode_zone(const ZoneSettings& zone) {
  YAML::Emitter out;
  out << YAML::BeginMap << YAML::Key << "primary" << YAML::Value << zone.primary << YAML::Key << "contact" << YAML::Value << zone.contact << YAML::Key
      << "refresh" << YAML::Value << zone.refresh << YAML::Key << "retry" << YAML::Value << zone.retry << YAML::Key << "expire" << YAML::Value << zone.expire
      << YAML::Key << "minimum" << YAML::Value << zone.minimum << YAML::Key << "ttl" << YAML::Value << zone.ttl << YAML::Key << "ns" << YAML::Value
      << YAML::Flow << zone.ns;
  if (zone.dnssec) out << YAML::Key << "dnssec" << YAML::Value << true;
  if (zone.nsec) out << YAML::Key << "nsec" << YAML::Value << true;
  if (!zone.acl.empty()) {
    out << YAML::Key << "acl" << YAML::Value << YAML::BeginSeq;
    for (const auto& rule : zone.acl) {
      out << YAML::Flow << YAML::BeginMap << YAML::Key << "action" << YAML::Value << rule.action;
      if (!rule.networks.empty()) out << YAML::Key << "networks" << YAML::Value << YAML::Flow << rule.networks;
      if (!rule.keys.empty()) out << YAML::Key << "keys" << YAML::Value << YAML::Flow << rule.keys;
      if (rule.deny) out << YAML::Key << "deny" << YAML::Value << true;
      out << YAML::EndMap;
    }
    out << YAML::EndSeq;
  }
  if (zone.transfer_from_notify) out << YAML::Key << "transfer_from_notify" << YAML::Value << true;
  if (!zone.notify.empty()) {
    out << YAML::Key << "notify" << YAML::Value << YAML::BeginSeq;
    for (const auto& target : zone.notify) {
      out << YAML::Flow << YAML::BeginMap << YAML::Key << "address" << YAML::Value << target.address;
      if (!target.key.empty()) out << YAML::Key << "key" << YAML::Value << target.key;
      out << YAML::EndMap;
    }
    out << YAML::EndSeq;
  }
  if (zone.notify_ns) out << YAML::Key << "notify_ns" << YAML::Value << true;
  if (!zone.provide_ixfr) out << YAML::Key << "provide_ixfr" << YAML::Value << false;
  out << YAML::EndMap;
  return out.c_str();
}

ZoneSettings decode_zone(const std::string& value) {
  const std::string what = "a zone's settings";
  const YAML::Node node = parse(what, value);
  ZoneSettings zone;
  zone.primary = field<std::string>(node, "primary", what);
  zone.contact = field<std::string>(node, "contact", what);
  zone.refresh = field<std::uint32_t>(node, "refresh", what);
  zone.retry = field<std::uint32_t>(node, "retry", what);
  zone.expire = field<std::uint32_t>(node, "expire", what);
  zone.minimum = field<std::uint32_t>(node, "minimum", what);
  zone.ttl = field<std::uint32_t>(node, "ttl", what);
  zone.ns = field<std::vector<std::string>>(node, "ns", what);
  if (node["dnssec"]) zone.dnssec = field<bool>(node, "dnssec", what);
  if (node["nsec"]) zone.nsec = field<bool>(node, "nsec", what);
  if (node["acl"]) {
    if (!node["acl"].IsSequence()) throw std::runtime_error(what + ": acl is not a list");
    for (const auto& entry : node["acl"]) {
      if (!entry.IsMap()) throw std::runtime_error(what + ": an acl rule is not a map");
      AclRule rule;
      rule.action = field<std::string>(entry, "action", what);
      if (entry["networks"]) rule.networks = field<std::vector<std::string>>(entry, "networks", what);
      if (entry["keys"]) rule.keys = field<std::vector<std::string>>(entry, "keys", what);
      if (entry["deny"]) rule.deny = field<bool>(entry, "deny", what);
      zone.acl.push_back(std::move(rule));
    }
  }
  if (node["transfer_from_notify"]) zone.transfer_from_notify = field<bool>(node, "transfer_from_notify", what);
  if (node["notify"]) {
    if (!node["notify"].IsSequence()) throw std::runtime_error(what + ": notify is not a list");
    for (const auto& entry : node["notify"]) {
      if (!entry.IsMap()) throw std::runtime_error(what + ": a notify target is not a map");
      NotifyTarget target{field<std::string>(entry, "address", what), {}};
      if (entry["key"]) target.key = field<std::string>(entry, "key", what);
      zone.notify.push_back(std::move(target));
    }
  }
  if (node["notify_ns"]) zone.notify_ns = field<bool>(node, "notify_ns", what);
  if (node["provide_ixfr"]) zone.provide_ixfr = field<bool>(node, "provide_ixfr", what);
  return zone;
}

std::uint64_t zone_serial(std::uint64_t newest_stamp, const std::optional<std::string>& counted) {
  const std::uint64_t seconds = (newest_stamp >> 16) / 1000;
  if (!counted) return seconds;
  std::uint64_t count = 0;
  const char* const end = counted->data() + counted->size();
  const auto read = std::from_chars(counted->data(), end, count);
  if (read.ec != std::errc() || read.ptr != end) throw std::runtime_error("not a serial: " + *counted);
  return std::max(seconds, count);
}

namespace {

// An entry's name, "<serial> <digest>": the digest 64 lowercase hex digits.
struct EntryName {
  std::uint64_t serial = 0;
  std::string digest;
  std::string text() const { return std::to_string(serial) + " " + digest; }
};

std::optional<EntryName> parse_entry_name(const std::string& text) {
  const auto space = text.find(' ');
  if (space == std::string::npos || space == 0) return std::nullopt;
  EntryName name;
  const char* const end = text.data() + space;
  const auto read = std::from_chars(text.data(), end, name.serial);
  if (read.ec != std::errc() || read.ptr != end) return std::nullopt;
  name.digest = text.substr(space + 1);
  if (name.digest.size() != 64 || name.digest.find_first_not_of("0123456789abcdef") != std::string::npos) return std::nullopt;
  return name;
}

// A number as the journal's keys hold it, zero-padded so key order is number order.
std::string padded(std::uint64_t number, std::size_t width = 20) {
  std::string digits = std::to_string(number);
  return std::string(width - std::min(width, digits.size()), '0') + digits;
}

std::string agreed_name(const std::string& zone) { return agreed_prefix + zone; }
std::string journal_of(const std::string& zone) { return journal_prefix + zone + "/"; }
// The keys of one entry's parts: journal/<zone>/<serial>/<digest>/<part>.
std::string entry_prefix(const std::string& zone, const EntryName& name) { return journal_of(zone) + padded(name.serial) + "/" + name.digest + "/"; }

// The entry a key under journal/<zone>/ is a part of; none for any other key.
std::optional<EntryName> entry_of_key(const std::string& zone, const std::string& key) {
  const std::string prefix = journal_of(zone);
  if (!key.starts_with(prefix)) return std::nullopt;
  const std::string rest = key.substr(prefix.size());
  if (rest.size() < 20 + 1 + 64 + 1 || rest[20] != '/' || rest[85] != '/') return std::nullopt;
  return parse_entry_name(rest.substr(0, 20) + " " + rest.substr(21, 64));
}

std::string snapshot_of(const std::string& zone) { return snapshot_prefix + zone + "/"; }
// The keys of one snapshot's parts: snapshot/<zone>/<serial>/<digest>/<part>.
std::string snapshot_key_prefix(const std::string& zone, const EntryName& name) { return snapshot_of(zone) + padded(name.serial) + "/" + name.digest + "/"; }
std::optional<EntryName> snapshot_of_key(const std::string& zone, const std::string& key) {
  const std::string prefix = snapshot_of(zone);
  if (!key.starts_with(prefix)) return std::nullopt;
  const std::string rest = key.substr(prefix.size());
  if (rest.size() < 20 + 1 + 64 + 1 || rest[20] != '/' || rest[85] != '/') return std::nullopt;
  return parse_entry_name(rest.substr(0, 20) + " " + rest.substr(21, 64));
}

}  // namespace

std::string snapshot_body(const std::map<std::string, dagda::heads::Register>& registers, const std::optional<std::string>& after) {
  std::string body = std::string(snapshot_magic) + (after ? " after " + *after : std::string(" seed")) + "\n";
  for (const auto& [key, held] : registers)
    body += "put " + to_hex(bytes(key)) + " " + (held.expires_ns ? std::to_string(*held.expires_ns) : std::string("-")) + " " + std::to_string(held.stamp) +
            " " + to_hex(held.value) + "\n";
  return body;
}

namespace {

// An entry or snapshot whose parts do not hash to its name.
struct Damaged : std::runtime_error {
  using std::runtime_error::runtime_error;
};

}  // namespace

SnapshotBody parse_snapshot(const std::string& body) {
  const auto bad = [](const std::string& why) { return std::runtime_error("a snapshot cannot be read: " + why); };
  SnapshotBody parsed;
  auto& registers = parsed.registers;
  std::size_t at = body.find('\n');
  const std::string first = at == std::string::npos ? std::string() : body.substr(0, at);
  const std::string after_tag = std::string(snapshot_magic) + " after ";
  if (first.starts_with(after_tag))
    parsed.after = first.substr(after_tag.size());
  else if (first != std::string(snapshot_magic) + " seed")
    throw bad("not one");
  for (++at; at < body.size();) {
    const auto end = body.find('\n', at);
    if (end == std::string::npos) throw bad("its last line is not ended");
    const std::string line = body.substr(at, end - at);
    at = end + 1;
    std::vector<std::string> fields;
    for (std::size_t from = 0;;) {
      const auto space = line.find(' ', from);
      fields.push_back(line.substr(from, space == std::string::npos ? std::string::npos : space - from));
      if (space == std::string::npos) break;
      from = space + 1;
    }
    const auto key = fields.size() == 5 ? from_hex(fields[1]) : std::nullopt;
    const auto value = fields.size() == 5 ? from_hex(fields[4]) : std::nullopt;
    if (fields.size() != 5 || fields[0] != "put" || !key || !value) throw bad("not a register");
    dagda::heads::Register held;
    held.value = *value;
    const auto number = [&](const std::string& text, auto& out) {
      const auto read = std::from_chars(text.data(), text.data() + text.size(), out);
      if (read.ec != std::errc() || read.ptr != text.data() + text.size()) throw bad("not a number: " + text);
    };
    if (fields[2] != "-") {
      std::int64_t expires = 0;
      number(fields[2], expires);
      held.expires_ns = expires;
    }
    number(fields[3], held.stamp);
    registers[std::string(key->begin(), key->end())] = std::move(held);
  }
  return parsed;
}

std::string entry_body(const std::optional<std::string>& prev, const ZoneChange& change) {
  using dagda::heads::RegisterOp;
  std::string body = std::string(entry_magic) + "\n";
  body += "prev " + (prev ? *prev : std::string("none")) + "\n";
  if (change.remove)
    body += "zone remove\n";
  else if (change.settings)
    body += "zone put " + to_hex(bytes(encode_zone(*change.settings))) + "\n";
  else
    body += "zone keep\n";
  for (const auto& op : change.ops) {
    if (!op.refs.empty() || op.expect.kind != dagda::heads::RegisterExpect::Kind::any)
      throw std::invalid_argument("a journalled change names no objects and no condition: " + op.key);
    if (op.kind == RegisterOp::Kind::put)
      body += (change.keep_stamp.contains(op.key) ? "keep " : "put ") + to_hex(bytes(op.key)) + " " +
              (op.expires_ns ? std::to_string(*op.expires_ns) : std::string("-")) + " " + to_hex(op.value) + "\n";
    else
      body += "remove " + to_hex(bytes(op.key)) + "\n";
  }
  return body;
}

JournalEntry parse_entry(const std::string& body) {
  using dagda::heads::RegisterOp;
  const auto bad = [](const std::string& why) { return std::runtime_error("a journal entry cannot be read: " + why); };
  std::vector<std::string> lines;
  for (std::size_t at = 0; at < body.size();) {
    const auto end = body.find('\n', at);
    if (end == std::string::npos) throw bad("its last line is not ended");
    lines.push_back(body.substr(at, end - at));
    at = end + 1;
  }
  if (lines.size() < 3 || lines[0] != entry_magic) throw bad("not one");
  JournalEntry entry;
  if (!lines[1].starts_with("prev ")) throw bad("no prev");
  if (lines[1] != "prev none") entry.prev = lines[1].substr(5);
  const auto hex_text = [&](const std::string& hex) {
    const auto octets = from_hex(hex);
    if (!octets) throw bad("not hex");
    return std::string(octets->begin(), octets->end());
  };
  if (lines[2] == "zone keep")
    entry.zone = JournalEntry::Zone::keep;
  else if (lines[2] == "zone remove")
    entry.zone = JournalEntry::Zone::remove;
  else if (lines[2].starts_with("zone put ")) {
    entry.zone = JournalEntry::Zone::put;
    entry.settings = hex_text(lines[2].substr(9));
  } else
    throw bad(lines[2]);
  for (std::size_t i = 3; i < lines.size(); ++i) {
    std::vector<std::string> fields;
    for (std::size_t at = 0;;) {
      const auto space = lines[i].find(' ', at);
      fields.push_back(lines[i].substr(at, space == std::string::npos ? std::string::npos : space - at));
      if (space == std::string::npos) break;
      at = space + 1;
    }
    if (fields[0] != "remove" && fields[0] != "put" && fields[0] != "keep") throw std::runtime_error("unknown journal op " + fields[0]);
    if (fields.size() == 2 && fields[0] == "remove") {
      entry.ops.push_back(RegisterOp::remove(hex_text(fields[1])));
    } else if (fields.size() == 4 && fields[0] != "remove") {
      std::optional<std::int64_t> expires;
      if (fields[2] != "-") {
        std::int64_t at = 0;
        const char* const end = fields[2].data() + fields[2].size();
        const auto read = std::from_chars(fields[2].data(), end, at);
        if (read.ec != std::errc() || read.ptr != end) throw bad("not an expiry: " + fields[2]);
        expires = at;
      }
      entry.ops.push_back(RegisterOp::put(hex_text(fields[1]), bytes(hex_text(fields[3])), {}, expires));
      if (fields[0] == "keep") entry.keep.insert(entry.ops.back().key);
    } else {
      throw bad("not a write");
    }
  }
  return entry;
}

namespace {

// A record change as one line, in a waiting change and in the mark of one
// numbered: "+" or "-", the TTL, the expiry, the RDATA in hex, and the set's
// key, last since an owner may hold a space. A mark's other lines are keys,
// which begin with neither.
std::string record_line(const RecordChange& item) {
  return std::string(item.add ? "+" : "-") + " " + std::to_string(item.ttl) + " " + std::to_string(item.expires_ns) + " " + to_hex(item.rdata) + " " +
         item.key + "\n";
}

// None for a line that is not one.
std::optional<RecordChange> read_record_line(std::string_view line) {
  if (!line.starts_with("+ ") && !line.starts_with("- ")) return std::nullopt;
  RecordChange item{.key = {}, .add = line.front() == '+'};
  line.remove_prefix(2);
  const auto take = [&]() -> std::optional<std::string_view> {
    const auto space = line.find(' ');
    if (space == std::string_view::npos) return std::nullopt;
    const auto part = line.substr(0, space);
    line.remove_prefix(space + 1);
    return part;
  };
  const auto number = [](const std::optional<std::string_view>& part, auto& out) {
    if (!part) return false;
    const auto read = std::from_chars(part->data(), part->data() + part->size(), out);
    return read.ec == std::errc() && read.ptr == part->data() + part->size();
  };
  if (!number(take(), item.ttl) || !number(take(), item.expires_ns)) return std::nullopt;
  const auto hex = take();
  const auto rdata = hex ? from_hex(std::string(*hex)) : std::nullopt;
  if (!rdata || line.empty()) return std::nullopt;
  item.rdata.assign(rdata->begin(), rdata->end());
  item.key = std::string(line);
  return item;
}

}  // namespace

std::string signature_key(const std::string& origin, const std::string& view, const std::string& owner, const std::string& type) {
  return sig_prefix + origin + "/" + view + "/" + owner + "/" + type;
}

std::string encode_stored_signature(const StoredSignature& signature) {
  return std::to_string(signature.key_tag) + " " + signature.digest + " " + to_hex(signature.rrsig);
}

StoredSignature decode_stored_signature(const std::string& text) {
  const auto first = text.find(' ');
  const auto second = first == std::string::npos ? std::string::npos : text.find(' ', first + 1);
  if (second == std::string::npos) throw std::runtime_error("not a stored signature: " + text);
  StoredSignature signature;
  const std::string tag = text.substr(0, first);
  unsigned long value = 0;
  const auto parsed = std::from_chars(tag.data(), tag.data() + tag.size(), value);
  if (parsed.ec != std::errc() || parsed.ptr != tag.data() + tag.size() || value > 0xffff) throw std::runtime_error("not a stored signature's key tag: " + tag);
  signature.key_tag = static_cast<std::uint16_t>(value);
  signature.digest = text.substr(first + 1, second - first - 1);
  const auto rrsig = from_hex(text.substr(second + 1));
  if (signature.digest.size() != 64 || !from_hex(signature.digest) || !rrsig || rrsig->empty()) throw std::runtime_error("not a stored signature: " + text);
  signature.rrsig = *rrsig;
  return signature;
}

std::string rrset_digest(const dns::RRset& rrset, const dannan::crypto::Hash& sha256) {
  // As the set is signed (RFC 4034 6.2, 6.3): the owner lowered, each RDATA
  // in canonical form, sorted, once; with the type, class and TTL.
  std::vector<std::uint8_t> data = rrset.owner.lowered().wire();
  const auto put = [&](std::uint32_t value, int octets) {
    for (int shift = (octets - 1) * 8; shift >= 0; shift -= 8) data.push_back(static_cast<std::uint8_t>(value >> shift));
  };
  put(rrset.type, 2);
  put(rrset.klass, 2);
  put(rrset.ttl, 4);
  std::set<std::vector<std::uint8_t>> canonical;
  for (const auto& rdata : rrset.rdatas) canonical.insert(dns::canonical_rdata(rrset.type, rdata));
  for (const auto& rdata : canonical) {
    put(static_cast<std::uint32_t>(rdata.size()), 2);
    data.insert(data.end(), rdata.begin(), rdata.end());
  }
  return to_hex(sha256.digest(data));
}

std::vector<std::uint8_t> zone_signing_dnskey(const dns::Ed25519Key& key) {
  return dns::dnskey_rdata(dns::dnskey_zone_key, dns::algorithm_ed25519, key.public_key());
}

std::vector<std::uint8_t> key_signing_dnskey(const dns::Ed25519Key& key) {
  return dns::dnskey_rdata(dns::dnskey_zone_key | dns::dnskey_sep, dns::algorithm_ed25519, key.public_key());
}

std::string encode_record_set(const RecordSet& set) {
  YAML::Emitter out;
  out << YAML::BeginMap << YAML::Key << "ttl" << YAML::Value << set.ttl << YAML::Key << "records" << YAML::Value << YAML::Flow << set.records;
  if (!set.nodes.empty()) out << YAML::Key << "nodes" << YAML::Value << YAML::Flow << set.nodes;
  if (set.internal) out << YAML::Key << "internal" << YAML::Value << true;
  if (!set.view.empty()) out << YAML::Key << "view" << YAML::Value << set.view;
  if (set.service)
    out << YAML::Key << "service" << YAML::Value << YAML::Flow << YAML::BeginMap << YAML::Key << "advert" << YAML::Value << set.service->advert << YAML::Key
        << "health" << YAML::Value << set.service->follow_health << YAML::Key << "port" << YAML::Value << set.service->port << YAML::Key << "priority"
        << YAML::Value << set.service->priority << YAML::Key << "weight" << YAML::Value << set.service->weight << YAML::EndMap;
  if (set.resolved) out << YAML::Key << "resolved" << YAML::Value << YAML::Flow << *set.resolved;
  if (!set.hosts.empty()) out << YAML::Key << "hosts" << YAML::Value << YAML::Flow << set.hosts;
  out << YAML::EndMap;
  return out.c_str();
}

namespace {

// Version 2 adds what the materialiser stored (Decision 121); a set without
// it is written as version 1, as before.
constexpr char wire_version = 1;
constexpr char wire_version_resolved = 2;

void put8(std::string& out, std::size_t value) { out += static_cast<char>(value & 0xff); }
void put16(std::string& out, std::size_t value) {
  put8(out, value >> 8);
  put8(out, value);
}
// A field's text after its one-octet length.
void put_text(std::string& out, const std::string& text, const char* what) {
  if (text.size() > 255) throw std::invalid_argument(std::string(what) + " is longer than 255 octets");
  put8(out, text.size());
  out += text;
}

// Reads a wire form front to back; past its end, std::runtime_error.
class WireReader {
 public:
  WireReader(const std::string& value, std::string what) : _value(value), _what(std::move(what)) {}
  std::size_t get8() { return static_cast<std::uint8_t>(take(1)[0]); }
  std::size_t get16() {
    const std::size_t high = get8();
    return high << 8 | get8();
  }
  std::uint32_t get32() {
    const std::size_t high = get16();
    return static_cast<std::uint32_t>(high << 16 | get16());
  }
  std::string_view take(std::size_t length) {
    if (_value.size() - _at < length) throw std::runtime_error(_what + " is cut short");
    const std::string_view part = std::string_view(_value).substr(_at, length);
    _at += length;
    return part;
  }
  std::string text() { return std::string(take(get8())); }
  void finish() const {
    if (_at != _value.size()) throw std::runtime_error(_what + " runs on past its end");
  }

 private:
  const std::string& _value;
  const std::string _what;
  std::size_t _at = 0;
};

// RDATA as the text of a record set: the zone-file line after owner, TTL, class and type.
std::string rdata_text_of(const dns::Name& owner, std::uint16_t type, std::uint32_t ttl, const std::vector<std::uint8_t>& rdata) {
  const std::string line = dns::to_zone_text(dns::Record{owner, type, dns::rr_class::in, ttl, rdata});
  std::size_t at = 0;
  for (int field = 0; field < 4 && at != std::string::npos; ++field) at = line.find_first_not_of(" \t", line.find_first_of(" \t", at));
  return at == std::string::npos ? std::string() : line.substr(at);
}

RecordSet decode_wire(const std::string& owner, const std::string& type, const std::string& value) {
  const std::string what = "the record set " + owner + " " + type;
  WireReader in(value, what);
  in.take(2);  // "\0W"
  const std::size_t version = in.get8();
  if (version != static_cast<std::size_t>(wire_version) && version != static_cast<std::size_t>(wire_version_resolved))
    throw std::runtime_error(what + " is of a later wire form");
  RecordSet set{owner, canonical_type(type), in.get32(), {}};
  set.internal = (in.get8() & 1) != 0;
  set.view = in.text();
  for (std::size_t n = in.get16(); n > 0; --n) {
    const auto id = in.take(16);
    set.nodes.push_back(to_hex(std::span(reinterpret_cast<const std::uint8_t*>(id.data()), id.size())));
  }
  if (in.get8() != 0) {
    ServiceBinding service;
    service.advert = in.text();
    service.follow_health = in.get8() != 0;
    service.port = static_cast<std::uint16_t>(in.get16());
    service.priority = static_cast<std::uint16_t>(in.get16());
    service.weight = static_cast<std::uint16_t>(in.get16());
    set.service = std::move(service);
  }
  const auto name = dns::Name::from_text(owner);
  const auto code = dns::type_from_text(type);
  const auto rdata_texts = [&](std::vector<std::string>& into) {
    const std::size_t count = in.get16();
    if (count > 0 && (!name || !code)) throw std::runtime_error(what + ": not an owner and type");
    for (std::size_t n = count; n > 0; --n) {
      const auto rdata = in.take(in.get16());
      into.push_back(rdata_text_of(*name, *code, set.ttl, std::vector<std::uint8_t>(rdata.begin(), rdata.end())));
    }
  };
  rdata_texts(set.records);
  if (version == static_cast<std::size_t>(wire_version_resolved)) {
    if (in.get8() != 0) rdata_texts(set.resolved.emplace());
    for (std::size_t n = in.get16(); n > 0; --n) {
      const std::string host = in.text();
      const auto host_type = static_cast<std::uint16_t>(in.get16());
      const auto rdata = in.take(in.get16());
      const auto host_name = dns::Name::from_text(host);
      const auto type_text = dns::type_to_text(host_type);
      if (!host_name || (host_type != dns::rr_type::a && host_type != dns::rr_type::aaaa)) throw std::runtime_error(what + ": not a service host");
      set.hosts.push_back(host + " " + type_text + " " + rdata_text_of(*host_name, host_type, set.ttl, std::vector<std::uint8_t>(rdata.begin(), rdata.end())));
    }
  }
  in.finish();
  return set;
}

}  // namespace

std::string encode_record_set_wire(const std::string& origin, const RecordSet& set) {
  std::string out("\0W", 2);
  const bool resolved = set.resolved || !set.hosts.empty();
  put8(out, resolved ? wire_version_resolved : wire_version);
  for (int shift = 24; shift >= 0; shift -= 8) put8(out, set.ttl >> shift);
  put8(out, set.internal ? 1 : 0);
  put_text(out, set.view, "a view's name");
  put16(out, set.nodes.size());
  for (const auto& node : set.nodes) {
    const auto id = from_hex(node);
    if (!id || id->size() != 16) throw std::invalid_argument("not a node id: " + node);
    out.append(id->begin(), id->end());
  }
  put8(out, set.service ? 1 : 0);
  if (set.service) {
    put_text(out, set.service->advert, "a service's advert");
    put8(out, set.service->follow_health ? 1 : 0);
    put16(out, set.service->port);
    put16(out, set.service->priority);
    put16(out, set.service->weight);
  }
  const auto name = dns::Name::from_text(origin);
  const auto put_rdata = [&](const std::vector<std::string>& texts) {
    if (texts.size() > 0xffff) throw std::invalid_argument("more than 65535 records");
    put16(out, texts.size());
    if (texts.empty()) return;
    if (!name) throw std::invalid_argument("not a zone: " + origin);
    RecordSet written = set;
    written.records = texts;
    for (const auto& record : set_records(*name, written)) {
      put16(out, record.rdata.size());
      out.append(record.rdata.begin(), record.rdata.end());
    }
  };
  put_rdata(set.records);
  if (!resolved) return out;
  put8(out, set.resolved ? 1 : 0);
  if (set.resolved) put_rdata(*set.resolved);
  if (set.hosts.size() > 0xffff) throw std::invalid_argument("more than 65535 service hosts");
  put16(out, set.hosts.size());
  for (const auto& host : set.hosts) {
    const auto [owner, type, rdata] = host_record(host);
    if (!name) throw std::invalid_argument("not a zone: " + origin);
    const auto records = set_records(*name, RecordSet{owner, type, set.ttl, {rdata}});
    put_text(out, owner, "a service host's name");
    put16(out, records.front().type);
    put16(out, records.front().rdata.size());
    out.append(records.front().rdata.begin(), records.front().rdata.end());
  }
  return out;
}

std::string stored_value(const std::string& origin, const RecordSet& set, bool wire) {
  const std::size_t bound = dagda::heads::RegisterMap::value_max_bytes;
  std::string value = encode_record_set(set);
  if (value.size() <= bound) return value;
  if (!wire)
    throw RecordSetTooLarge(set.owner + " " + set.type + " would be stored as " + std::to_string(value.size()) + " bytes, past the store's bound of " +
                            std::to_string(bound) + ", and not every member of the cluster reads the wire form that would hold it");
  value = encode_record_set_wire(origin, set);
  if (value.size() > bound)
    throw RecordSetTooLarge(set.owner + " " + set.type + " would be stored as " + std::to_string(value.size()) + " bytes, past the store's bound of " +
                            std::to_string(bound));
  return value;
}

RecordSet decode_record_set(const std::string& owner, const std::string& type, const std::string& value) {
  if (!value.empty() && value.front() == '\0') return decode_wire(owner, type, value);
  const std::string what = "the record set " + owner + " " + type;
  const YAML::Node node = parse(what, value);
  RecordSet set{owner, canonical_type(type), field<std::uint32_t>(node, "ttl", what), field<std::vector<std::string>>(node, "records", what)};
  if (node["nodes"]) set.nodes = field<std::vector<std::string>>(node, "nodes", what);
  if (node["internal"]) set.internal = field<bool>(node, "internal", what);
  if (node["view"]) set.view = field<std::string>(node, "view", what);
  if (node["resolved"]) set.resolved = field<std::vector<std::string>>(node, "resolved", what);
  if (node["hosts"]) set.hosts = field<std::vector<std::string>>(node, "hosts", what);
  if (node["service"]) {
    const YAML::Node s = node["service"];
    if (!s.IsMap()) throw std::runtime_error(what + ": service is not a map");
    set.service = ServiceBinding{field<std::string>(s, "advert", what), field<bool>(s, "health", what), field<std::uint16_t>(s, "port", what),
                                 field<std::uint16_t>(s, "priority", what), field<std::uint16_t>(s, "weight", what)};
  }
  return set;
}

bool key_set_signature_lasts(const dns::SignatureWindow& window, std::uint32_t expiration) {
  const std::uint32_t half = (window.expiration - window.inception) / 2;
  return expiration >= window.inception + half;
}

namespace {
// Unix seconds as UTC: 2027-01-15T08:00:00Z.
std::string utc_text(std::uint32_t seconds) {
  const std::chrono::sys_seconds at{std::chrono::seconds(seconds)};
  const auto day = std::chrono::floor<std::chrono::days>(at);
  const std::chrono::year_month_day date{day};
  const std::chrono::hh_mm_ss time{at - day};
  const auto two = [](long long n) { return (n < 10 ? "0" : "") + std::to_string(n); };
  return std::to_string(static_cast<int>(date.year())) + "-" + two(static_cast<unsigned>(date.month())) + "-" + two(static_cast<unsigned>(date.day())) + "T" +
         two(time.hours().count()) + ":" + two(time.minutes().count()) + ":" + two(time.seconds().count()) + "Z";
}
}  // namespace

namespace {

// An owner as a key names it: lowered, its own '/' escaped (key_name).
std::string owner_text(const dns::Name& owner) {
  std::string out;
  for (const char c : owner.lowered().to_text()) out += c == '/' ? std::string("\\047") : std::string(1, c);
  return out;
}

}  // namespace

Snapshot build_snapshot(std::vector<StoredRegister> registers, const Bindings& bindings, const SigningKeys& keys,
                        std::map<std::string, std::optional<std::string>>* signatures) {
  std::sort(registers.begin(), registers.end(), [](const StoredRegister& a, const StoredRegister& b) { return a.key < b.key; });
  Snapshot snapshot;
  // S3: the stored signatures, and the denial records', by key.
  std::map<std::string, std::string> stored_signatures;
  for (const auto& stored : registers)
    if (stored.key.starts_with(sig_prefix) || stored.key.starts_with(denial_prefix)) stored_signatures.emplace(stored.key, stored.value);
  // The views defined, each by the networks it answers; "" is the default, for everyone else.
  std::map<std::string, std::pair<std::shared_ptr<dns::Catalog>, std::shared_ptr<dns::Catalog>>> view_catalogs;
  std::map<std::string, std::vector<std::string>> view_networks;
  view_catalogs[""] = {std::make_shared<dns::Catalog>(), std::make_shared<dns::Catalog>()};
  for (const auto& stored : registers) {
    if (!stored.key.starts_with(view_prefix)) continue;
    const std::string name = stored.key.substr(std::char_traits<char>::length(view_prefix));
    try {
      const YAML::Node node = parse("the view " + name, stored.value);
      view_networks[name] = field<std::vector<std::string>>(node, "networks", "the view " + name);
      view_catalogs[name] = {std::make_shared<dns::Catalog>(), std::make_shared<dns::Catalog>()};
    } catch (const std::exception& error) {
      snapshot.repairs.push_back("view " + name + " dropped: " + error.what());
    }
  }

  // Every node's published zone-signing key, for each signed zone's DNSKEY set.
  std::vector<std::vector<std::uint8_t>> published;
  for (const auto& stored : registers)
    if (stored.key.starts_with(batch_prefix)) snapshot.batches.push_back(stored.key);
  for (const auto& stored : registers) {
    if (!stored.key.starts_with(key_prefix)) continue;
    // A node publishes its keys comma-separated: the current, the next, and one retiring.
    std::size_t start = 0;
    while (start <= stored.value.size()) {
      const auto comma = stored.value.find(',', start);
      const std::string one = stored.value.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
      const auto rdata = from_hex(one);
      if (rdata && rdata->size() == 4 + 32 && (*rdata)[3] == dns::algorithm_ed25519)
        published.push_back(*rdata);
      else
        snapshot.repairs.push_back("the key " + stored.key + " dropped: not an Ed25519 DNSKEY");
      if (comma == std::string::npos) break;
      start = comma + 1;
    }
  }

  // Each zone's register, and its record sets: a set belongs to the longest origin its key starts with.
  std::map<std::string, ZoneParts> zones;
  for (const auto& stored : registers)
    if (stored.key.starts_with(zone_prefix)) zones[stored.key.substr(std::char_traits<char>::length(zone_prefix))].settings = stored;
  for (const auto& stored : registers) {
    if (!stored.key.starts_with(set_prefix)) continue;
    const std::string rest = stored.key.substr(std::char_traits<char>::length(set_prefix));
    std::string holder;
    for (const auto& [origin, parts] : zones)
      if (parts.settings && rest.starts_with(origin + "/") && origin.size() > holder.size()) holder = origin;
    if (holder.empty()) {
      snapshot.repairs.push_back("record set " + rest + " dropped: no zone holds it");
      continue;
    }
    zones[holder].sets.push_back(stored);
  }

  std::map<std::string, std::string> counted;
  for (const auto& stored : registers)
    if (stored.key.starts_with(serial_prefix)) counted[stored.key.substr(std::char_traits<char>::length(serial_prefix))] = stored.value;
  std::map<std::string, std::string> applied;
  for (const auto& stored : registers)
    if (stored.key.starts_with(applied_prefix)) applied[stored.key.substr(std::char_traits<char>::length(applied_prefix))] = stored.value;
  std::map<std::string, std::string> key_states;
  for (const auto& stored : registers)
    if (stored.key.starts_with(keystate_prefix)) key_states[stored.key.substr(std::char_traits<char>::length(keystate_prefix))] = stored.value;

  for (const auto& [origin_key, parts] : zones) {
    if (!parts.settings) continue;
    const auto origin = dns::Name::from_text(origin_key);
    // The serial, never edited by hand; a count that cannot be read leaves the newest stamp's seconds.
    std::uint64_t newest = parts.settings->stamp;
    for (const auto& set : parts.sets) newest = std::max(newest, set.stamp);
    std::uint64_t serial = zone_serial(newest, std::nullopt);
    try {
      if (const auto held = counted.find(origin_key); held != counted.end()) {
        serial = zone_serial(newest, held->second);
        // The entry applied names the count: its serial exactly (journalled, design (f) C).
        if (const auto names = applied.find(origin_key); names != applied.end())
          if (const auto name = parse_entry_name(names->second); name && std::to_string(name->serial) == held->second) serial = name->serial;
      }
    } catch (const std::exception& error) {
      snapshot.repairs.push_back(origin_key + ": its serial register dropped: " + error.what());
    }
    std::vector<dns::Record> apex;
    ZoneSettings settings;
    try {
      if (!origin) throw std::invalid_argument("not a name");
      settings = decode_zone(parts.settings->value);
      apex = apex_records(*origin, settings, static_cast<std::uint32_t>(serial));
      dns::Zone check(*origin, apex, nullptr);  // unsigned: no NSEC3 to hash
    } catch (const std::exception& error) {
      snapshot.repairs.push_back("zone " + origin_key + " not served: " + error.what());
      continue;
    }

    // Each record set on its own: readable, and one the zone could hold.
    std::vector<Candidate> kept;
    // In a zone with dnssec on, the server makes the DNSSEC types itself:
    // what the store holds of them is left out, named once for the zone.
    std::set<std::string> signer_types;
    for (const auto& stored : parts.sets) {
      const std::string rest = stored.key.substr(std::char_traits<char>::length(set_prefix) + origin_key.size() + 1);
      const auto slash = rest.rfind('/');
      const std::string label = origin_key + ": record set " + rest;
      try {
        if (slash == std::string::npos) throw std::invalid_argument("its key names no type");
        RecordSet set = decode_record_set(rest.substr(0, slash), type_part(rest.substr(slash + 1)), stored.value);
        if (const auto type = dns::type_from_text(set.type); settings.dnssec && type)
          if (const auto name = dns::signer_type_name(*type)) {
            signer_types.emplace(*name);
            continue;
          }
        check_binding(set);
        check_service(set);
        const bool dynamic = !set.nodes.empty() || set.service;
        if (bindings.from_store && dynamic) {
          // A transfer's build (Decision 121): what the materialiser stored. An
          // internal set is never transferred; one never resolved is left out, and named.
          if (set.internal) continue;
          if (!set.resolved) {
            snapshot.unresolved.push_back(set.owner + " " + set.type + (set.view.empty() ? "" : " in view " + set.view));
            continue;
          }
          if (set.resolved->empty()) continue;
          auto records = answered_records(*origin, set, *set.resolved, set.hosts);
          std::vector<dns::Record> alone = apex;
          alone.insert(alone.end(), records.begin(), records.end());
          dns::Zone check(*origin, alone, nullptr);
          kept.push_back(Candidate{stored, std::move(set), std::move(records)});
          continue;
        }
        RecordSet answered = set;
        if (!set.nodes.empty()) {
          std::vector<std::string> dangling;
          answered.records = bound_addresses(set, bindings, dangling);
          for (const auto& node : dangling) snapshot.repairs.push_back(label + ": its binding to node " + node + " dropped: no address of its family");
          if (answered.records.empty()) throw std::invalid_argument("no node it is bound to has an address");
        }
        auto records = set.service ? service_records(*origin, set, bindings) : set_records(*origin, answered);
        if (records.front().name == *origin && (records.front().type == dns::rr_type::soa || records.front().type == dns::rr_type::ns))
          throw std::invalid_argument("the apex SOA and NS come from the zone's settings");
        std::vector<dns::Record> alone = apex;
        alone.insert(alone.end(), records.begin(), records.end());
        dns::Zone check(*origin, alone, nullptr);
        kept.push_back(Candidate{stored, std::move(set), std::move(records)});
      } catch (const std::exception& error) {
        snapshot.repairs.push_back(label + " dropped: " + error.what());
      }
    }
    if (!signer_types.empty()) {
      std::string names;
      for (const auto& name : signer_types) names += (names.empty() ? "" : ", ") + name;
      snapshot.repairs.push_back(origin_key + ": record sets of " + names + " dropped: in a zone with dnssec on the server makes those types itself");
    }

    if (settings.dnssec) {
      snapshot.key_sets[origin_key] = published;
      snapshot.key_set_ttls[origin_key] = settings.ttl;
    }
    // The zone's key records as the threshold key signed them (Decision 127).
    std::optional<SignedKeySet> key_state;
    if (const auto held = key_states.find(origin_key); settings.dnssec && held != key_states.end()) {
      key_state = decode_key_set(held->second);
      if (key_state)
        snapshot.key_states[origin_key] = *key_state;
      else
        snapshot.repairs.push_back("the key state of " + origin_key + " dropped: it cannot be read");
    }
    const bool threshold_signed = settings.dnssec && keys.zone_signing && key_state;
    // A node whose own key is not in the signed DNSKEY set yet would sign
    // what validators refuse, so it does not serve the zone.
    if (threshold_signed &&
        std::find(key_state->dnskeys.begin(), key_state->dnskeys.end(), zone_signing_dnskey(*keys.zone_signing)) == key_state->dnskeys.end()) {
      snapshot.repairs.push_back("zone " + origin_key + " not served here: this node's key is not yet in its signed DNSKEY set");
      continue;
    }
    // The threshold key's signature over the DNSKEY set (Decision 118): due
    // once the coordinator would sign the set again and has not, run out past
    // its expiration. The zone is served with it either way, as Knot does.
    if (threshold_signed) {
      const std::uint32_t expiration = key_state->expiration;
      Snapshot::KeySetSignature signature{expiration, false, bindings.now_ns / 1000000000 > std::int64_t{expiration}};
      signature.due = !signature.expired && !key_set_signature_lasts(keys.key_set_window, expiration);
      if (signature.expired)
        snapshot.key_set_errors.push_back("the key-set signature of " + origin_key + " expired at " + utc_text(expiration) + ", " +
                                          std::to_string(bindings.now_ns / 1000000000 - std::int64_t{expiration}) +
                                          " seconds ago: the zone is still served with it, and validators refuse its DNSKEY set until enough of the "
                                          "key-signing key's holders answer to sign it again");
      else if (signature.due)
        snapshot.key_set_warnings.push_back("the key-set signature of " + origin_key + " expires at " + utc_text(expiration) +
                                            " and is due to be signed again: it is once enough of the key-signing key's holders answer");
      snapshot.key_set_signatures[origin_key] = signature;
    }
    if (settings.dnssec && !threshold_signed)
      snapshot.repairs.push_back("zone " + origin_key + " served unsigned: " +
                                 (keys.zone_signing ? "the key-signing key has not signed its DNSKEY set yet" : "no zone-signing key on this node"));

    // The zone once per view: the default (view "") holds the sets tagged with
    // no view; a view holds its own sets, and the default's where it has none
    // of its own at that owner and type.
    bool served = true;
    for (auto& [view, catalogs] : view_catalogs) {
      std::set<std::pair<std::string, std::string>> overridden;
      for (const auto& c : kept)
        if (!view.empty() && c.set.view == view) overridden.insert({key_name(c.set.owner), key_type(c.set.type)});
      std::vector<std::size_t> chosen;
      for (std::size_t i = 0; i < kept.size(); ++i) {
        const auto& set = kept[i].set;
        if (set.view == view || (set.view.empty() && !overridden.count({key_name(set.owner), key_type(set.type)}))) chosen.push_back(i);
      }

      // A CNAME loses to other data at its name unless it is the later change.
      std::map<std::string, std::vector<std::size_t>> by_owner;
      for (const auto i : chosen) by_owner[key_name(kept[i].set.owner)].push_back(i);
      std::set<std::size_t> dropped;
      for (const auto& [owner, indices] : by_owner) {
        const auto cname = std::find_if(indices.begin(), indices.end(), [&](std::size_t i) { return kept[i].records.front().type == dns::rr_type::cname; });
        if (cname == indices.end() || indices.size() == 1) continue;
        bool cname_later = true;
        for (const auto i : indices)
          if (i != *cname && !later(kept[*cname].stored, kept[i].stored)) cname_later = false;
        for (const auto i : indices) {
          if ((i == *cname) == cname_later) continue;
          dropped.insert(i);
          snapshot.repairs.push_back(origin_key + ": record set " + owner + " " + kept[i].set.type + " dropped: a CNAME and other data at one name, " +
                                     (cname_later ? "and the CNAME is the later change" : "and the CNAME is not the later change"));
        }
      }

      // Everything for the internal networks; the public catalog without the internal record sets.
      std::vector<dns::Record> all = apex;
      std::vector<dns::Record> public_records = apex;
      for (const auto i : chosen) {
        if (dropped.count(i)) continue;
        all.insert(all.end(), kept[i].records.begin(), kept[i].records.end());
        if (!kept[i].set.internal) public_records.insert(public_records.end(), kept[i].records.begin(), kept[i].records.end());
      }
      // NSEC3 needs SHA-1; where the root refuses it, NSEC whatever the settings ask.
      const bool nsec = settings.nsec || keys.nsec3_sha1 == nullptr;
      const bool signs = threshold_signed;
      if (signs) snapshot.signed_zones.push_back(origin_key);
      if (signs && !nsec) snapshot.nsec3_zones.push_back(origin_key);
      if (threshold_signed) {
        // The DNSKEY set and the CDS and CDNSKEY sets derived from it (RFC
        // 7344, RFC 8078), each with the key-signing key's RRSIG (RFC 7344
        // section 4.1), which sign_zone keeps in place of its own. A set
        // signed before the CDS and CDNSKEY were has none for them: those
        // two are signed by this node's key until it is signed again.
        const auto key_records = key_set_records(*origin, key_state->dnskeys, *keys.sha256);
        const auto zsk = zone_signing_dnskey(*keys.zone_signing);
        // S3: a set's stored signature is served while it is over the set
        // as served, by a key in the DNSKEY set, and lasts past a quarter of
        // its window; otherwise the set is signed here, counted by why. The
        // CDS and CDNSKEY sets are the key-signing key's, never stored.
        std::set<std::uint16_t> tags;
        for (const auto& dnskey : key_state->dnskeys) tags.insert(dns::key_tag(dnskey));
        const std::int64_t now = bindings.now_ns / 1000000000;
        // An NSEC3 record's owner is a hash: its register is named by the
        // name it stands for (sign_zone hashes the same names), so a change
        // finds the denial of the owner it changed.
        std::map<std::string, dns::Name> hashed_owners;
        const auto signature_of = [&](const dns::RRset& rrset) -> std::optional<std::string> {
          if (rrset.type == dns::rr_type::cds || rrset.type == dns::rr_type::cdnskey) return std::nullopt;
          if (rrset.type == dns::rr_type::nsec || rrset.type == dns::rr_type::nsec3) {
            const auto named = rrset.type == dns::rr_type::nsec3 ? hashed_owners.find(owner_text(rrset.owner)) : hashed_owners.end();
            return denial_prefix + origin_key + "/" + view + "/" + owner_text(named == hashed_owners.end() ? rrset.owner : named->second);
          }
          return signature_key(origin_key, view, owner_text(rrset.owner), store_type(rrset.type));
        };
        std::string why;
        bool counting = false;
        const auto stored = [&](const dns::RRset& rrset) -> std::optional<std::vector<std::uint8_t>> {
          const auto key = signature_of(rrset);
          if (!key) return std::nullopt;
          if (keys.resign.count(*key)) {
            why = "refresh";
            return std::nullopt;
          }
          why = "none stored";
          const auto held = stored_signatures.find(*key);
          if (held == stored_signatures.end()) return std::nullopt;
          StoredSignature signature;
          try {
            signature = decode_stored_signature(held->second);
          } catch (const std::exception&) {
            return std::nullopt;
          }
          const auto rrsig = dns::parse_rrsig(signature.rrsig);
          if (!rrsig) return std::nullopt;
          if (rrsig->type_covered != rrset.type || signature.digest != rrset_digest(rrset, *keys.sha256)) {
            why = "digest";
            return std::nullopt;
          }
          if (rrsig->key_tag != signature.key_tag || !tags.count(signature.key_tag)) {
            why = "key";
            return std::nullopt;
          }
          const std::int64_t expiration = rrsig->expiration;
          if ((expiration - now) * 4 <= expiration - std::int64_t{rrsig->inception}) {
            why = "expiring";
            return std::nullopt;
          }
          if (signatures && counting) signatures->insert_or_assign(*key, std::nullopt);  // kept as stored
          return signature.rrsig;
        };
        const auto add_set = [&](std::vector<dns::Record> records, bool public_catalog) {
          const auto add = [&](std::uint16_t type, const std::vector<std::vector<std::uint8_t>>& rdatas, const std::vector<std::uint8_t>& rrsig) {
            for (const auto& rdata : rdatas) records.push_back(dns::Record{*origin, type, dns::rr_class::in, settings.ttl, rdata});
            if (!rdatas.empty() && !rrsig.empty()) records.push_back(dns::Record{*origin, dns::rr_type::rrsig, dns::rr_class::in, settings.ttl, rrsig});
          };
          add(dns::rr_type::dnskey, key_records.dnskey, key_state->rrsig);
          add(dns::rr_type::cdnskey, key_records.cdnskey, key_state->cdnskey_rrsig);
          add(dns::rr_type::cds, key_records.cds, key_state->cds_rrsig);
          dns::ZoneSigning signing{keys.window, nsec ? dns::Denial::nsec : dns::Denial::nsec3, false, keys.nsec3_sha1};
          hashed_owners.clear();
          if (!nsec)
            for (const auto& record : records)
              for (std::optional<dns::Name> at = record.name; at && at->is_subdomain_of(*origin); at = at->parent())
                if (const auto owner = origin->prefixed(dns::base32hex(dns::nsec3_hash(*at, {}, 0, *keys.nsec3_sha1))))
                  hashed_owners.try_emplace(owner_text(*owner), *at);
          signing.stored = stored;
          counting = public_catalog;
          // The public catalog's signatures alone are counted and stored: the
          // internal one reads them where its sets are the same.
          if (public_catalog)
            signing.signed_now = [&](const dns::RRset& rrset, const std::vector<std::uint8_t>& made) {
              const auto key = signature_of(rrset);
              if (!key) return;
              ++snapshot.signed_at_build[why];
              if (signatures) signatures->insert_or_assign(*key, encode_stored_signature({dns::key_tag(zsk), rrset_digest(rrset, *keys.sha256), made}));
            };
          return dns::sign_zone(*origin, records, *keys.zone_signing, dns::key_tag(zsk), signing);
        };
        all = add_set(std::move(all), false);
        public_records = add_set(std::move(public_records), true);
      }
      try {
        auto internal_zone = std::make_shared<const dns::Zone>(*origin, all, keys.nsec3_sha1);
        auto public_zone = std::make_shared<const dns::Zone>(*origin, public_records, keys.nsec3_sha1);
        catalogs.second->add(std::move(internal_zone));
        catalogs.first->add(std::move(public_zone));
      } catch (const std::exception& error) {                                               // LCOV_EXCL_LINE
        snapshot.repairs.push_back("zone " + origin_key + " not served: " + error.what());  // LCOV_EXCL_LINE
        served = false;                                                                     // LCOV_EXCL_LINE
      }  // LCOV_EXCL_LINE
    }
    if (served) snapshot.origins.push_back(origin_key);
  }
  // Each repair once, though every view met it.
  std::vector<std::string> repairs;
  for (const auto& repair : snapshot.repairs)
    if (std::find(repairs.begin(), repairs.end(), repair) == repairs.end()) repairs.push_back(repair);
  snapshot.repairs = std::move(repairs);
  // Each zone once, though every view signed it.
  for (auto* list : {&snapshot.nsec3_zones, &snapshot.signed_zones}) {
    std::vector<std::string> once;
    for (const auto& zone : *list)
      if (std::find(once.begin(), once.end(), zone) == once.end()) once.push_back(zone);
    *list = std::move(once);
  }
  snapshot.catalog = view_catalogs.at("").first;
  snapshot.internal = view_catalogs.at("").second;
  for (auto& [view, catalogs] : view_catalogs)
    if (!view.empty()) snapshot.views[view] = {catalogs.first, catalogs.second, view_networks[view]};
  return snapshot;
}

bool every_member_advertises(const std::map<std::string, std::map<std::string, std::string>>& adverts, const char* advert) {
  if (adverts.empty()) return false;
  for (const auto& [node, said] : adverts) {
    const auto found = said.find(advert);
    if (found == said.end() || found->second != "1") return false;
  }
  return true;
}

bool every_member_reads_wire(const std::map<std::string, std::map<std::string, std::string>>& adverts) {
  return every_member_advertises(adverts, reads_wire_advert);
}

namespace {

// A record set checked as `origin` holds it: its key and the set with its
// owner as keyed and its type's mnemonic. Throws std::invalid_argument for one the zone
// cannot hold on its own.
std::pair<std::string, RecordSet> checked_record_set(const std::string& origin, const RecordSet& set) {
  const std::string zone = key_name(origin);
  const std::string owner = key_name(set.owner);
  const auto name = dns::Name::from_text(origin);
  check_binding(set);
  check_service(set);
  if (set.view.find_first_of("/@") != std::string::npos) throw std::invalid_argument("not a view's name: " + set.view);
  // A bound or service set is checked with a record standing in for its nodes'.
  RecordSet checked = set;
  checked.service.reset();
  if (!set.nodes.empty() || set.service) {
    const auto type = dns::type_from_text(set.type);
    checked.records = {type == dns::rr_type::a ? "192.0.2.1" : type == dns::rr_type::aaaa ? "2001:db8::1" : "0 0 1 host.invalid."};
  }
  const auto records = set_records(*name, checked);
  if (!records.front().name.is_subdomain_of(*name)) throw std::invalid_argument(set.owner + " is not in the zone " + zone);
  RecordSet stored{owner, canonical_type(set.type), set.ttl, set.records, set.nodes, set.internal, set.service, set.view};
  return {set_key(zone, owner, key_type(set.type), set.view), std::move(stored)};
}

}  // namespace

StoredRegister canonical_record_set(const std::string& origin, const RecordSet& set) {
  const auto [key, stored] = checked_record_set(origin, set);
  return {key, encode_record_set(stored), 0, ""};
}

StoredRegister stored_record_set(const std::string& origin, const RecordSet& set, bool wire) {
  const auto [key, stored] = checked_record_set(origin, set);
  return {key, stored_value(origin, stored, wire), 0, ""};
}

RecordSet update_record_set(const dns::UpdateChange& change) {
  RecordSet set{key_name(change.owner.to_text()), dns::type_to_text(change.type), change.set->ttl, {}};
  for (const auto& rdata : change.set->rdatas) set.records.push_back(rdata_text_of(change.owner, change.type, change.set->ttl, rdata));
  return set;
}

std::vector<dagda::heads::RegisterOp> update_writes(const std::string& origin, const std::vector<dns::UpdateChange>& changes, std::int64_t expires_ns,
                                                    bool wire) {
  const std::string zone = key_name(origin);
  std::vector<dagda::heads::RegisterOp> ops;
  for (const auto& change : changes) {
    const std::string owner = key_name(change.owner.to_text());
    const std::string type = store_type(change.type);
    if (!change.set) {
      ops.push_back(dagda::heads::RegisterOp::remove(set_key(zone, owner, type)));
      continue;
    }
    // Refused here, before anything is committed, rather than by the store's own check.
    const std::string value = stored_value(origin, update_record_set(change), wire);
    ops.push_back(dagda::heads::RegisterOp::put(set_key(zone, owner, type), bytes(value), {}, expires_ns));
  }
  return ops;
}

std::vector<RecordChange> update_items(const std::string& origin, const dns::RecordSets& before, const std::vector<dns::UpdateChange>& changes,
                                       const dns::Message& update, std::int64_t expires_ns) {
  const std::string zone = key_name(origin);
  const auto key_of = [&](const dns::Name& owner, std::uint16_t type) { return set_key(zone, key_name(owner.to_text()), store_type(type)); };
  const auto has = [](const std::vector<std::vector<std::uint8_t>>& rdatas, const std::vector<std::uint8_t>& rdata) {
    return std::find(rdatas.begin(), rdatas.end(), rdata) != rdatas.end();
  };
  std::vector<RecordChange> items;
  std::set<std::string> changed;
  for (const auto& change : changes) {
    const std::string key = key_of(change.owner, change.type);
    changed.insert(key);
    static const std::vector<std::vector<std::uint8_t>> none;
    const auto held = before.find({change.owner.lowered().to_text(), change.type});
    const auto& old = held == before.end() ? none : held->second.rdatas;
    const auto& now = change.set ? change.set->rdatas : none;
    const std::uint32_t ttl = change.set ? change.set->ttl : 0;
    const std::size_t first = items.size();
    for (const auto& rdata : old)
      if (!has(now, rdata)) items.push_back({.key = key, .expires_ns = expires_ns, .rdata = rdata});
    const std::size_t removed = items.size() - first;
    for (const auto& rdata : now)
      if (!has(old, rdata)) items.push_back({.key = key, .add = true, .ttl = ttl, .expires_ns = expires_ns, .rdata = rdata});
    // No record gained, so nothing carries the TTL: every record does.
    if (change.set && items.size() == first + removed && (removed == 0 || held->second.ttl != ttl))
      for (const auto& rdata : now) items.push_back({.key = key, .add = true, .ttl = ttl, .expires_ns = expires_ns, .rdata = rdata});
  }
  for (const auto& record : update.authorities) {
    if (record.klass != dns::rr_class::in) continue;
    const std::string key = key_of(record.name, record.type);
    const auto held = before.find({record.name.lowered().to_text(), record.type});
    if (changed.count(key) || held == before.end() || !has(held->second.rdatas, record.rdata)) continue;
    items.push_back({.key = key, .add = true, .ttl = held->second.ttl, .expires_ns = expires_ns, .rdata = record.rdata, .held = true});
  }
  return items;
}

std::vector<std::string> batch_repairs(std::vector<StoredRegister> registers, const std::string& origin, const std::vector<RecordSet>& puts,
                                       const std::vector<SetKey>& removes, const Bindings& bindings) {
  const std::string zone = key_name(origin);
  const auto before = build_snapshot(registers, bindings).repairs;
  // The batch's writes are later than everything here, as a commit's would be.
  std::uint64_t stamp = 0;
  for (const auto& stored : registers) stamp = std::max(stamp, stored.stamp);
  ++stamp;
  std::map<std::string, StoredRegister> after;
  for (auto& stored : registers) after[stored.key] = std::move(stored);
  std::set<std::string> touched;
  const auto touch = [&](const std::string& key) {
    if (!touched.insert(key).second) throw std::invalid_argument("a batch changes a record set once: " + key);
  };
  for (const auto& key : removes) {
    const std::string removed = set_key(zone, key_name(key.owner), key_type(key.type), key.view);
    touch(removed);
    after.erase(removed);
  }
  for (const auto& set : puts) {
    // Whichever form it is stored in, the zone it makes is the same.
    auto stored = canonical_record_set(origin, set);
    touch(stored.key);
    stored.stamp = stamp;
    after[stored.key] = std::move(stored);
  }
  // The zone's register is written again with every change.
  if (const auto held = after.find(zone_prefix + zone); held != after.end()) held->second.stamp = stamp;
  std::vector<StoredRegister> changed;
  for (auto& [key, stored] : after) changed.push_back(std::move(stored));
  std::vector<std::string> fresh;
  for (auto& repair : build_snapshot(std::move(changed), bindings).repairs)
    if (std::find(before.begin(), before.end(), repair) == before.end()) fresh.push_back(std::move(repair));
  return fresh;
}

std::string batch_key(const std::string& origin, const std::string& id) {
  if (id.size() != 32 || id.find_first_not_of("0123456789abcdef") != std::string::npos) throw std::invalid_argument("not a change batch's id: " + id);
  return batch_prefix + key_name(origin) + "/" + id;
}

std::vector<std::string> owed_acknowledgements(const std::vector<std::string>& keys, const std::string& node) {
  const std::set<std::string> held(keys.begin(), keys.end());
  std::vector<std::string> owed;
  for (const auto& key : held) {
    // A record is "batch/<origin>/<id>": an origin holds no slash.
    const auto rest = std::string_view(key).substr(std::char_traits<char>::length(batch_prefix));
    const auto slash = rest.find('/');
    if (slash == std::string_view::npos || rest.find('/', slash + 1) != std::string_view::npos) continue;
    const std::string ack = key + ack_part + node;
    if (!held.count(ack)) owed.push_back(ack);
  }
  return owed;
}

Zones::Zones(Store& store, std::chrono::milliseconds deadline, std::function<void(const std::string&)> warn, std::function<bool()> every_member_reads_wire,
             int tries, Journal journal)
    : _store(store),
      _deadline(deadline),
      _warn(std::move(warn)),
      _tries(std::max(tries, 1)),
      _every_member_reads_wire(std::move(every_member_reads_wire)),
      _journal(std::move(journal)) {}

Zones::~Zones() { unwatch(); }

void Zones::open() {
  const Bound bound;  // outside any change
  const auto opened = _store.open(spaces::zones, wait(bound));
  _space = opened.space;
  // This node's own head, decoded without asking a peer: what it held when it stopped. Dagda
  // refuses a second open of a space; one already open on this node is joined, as its head reads.
  const auto read = _store.read_head(_space, dagda::HeadRead::local, wait(bound));
  if (!opened.opened && !read.finished) throw std::runtime_error(std::string("cannot open ") + space + ": " + opened.why);
  if (!read.finished) throw std::runtime_error(std::string("cannot read ") + space + ": " + read.why);  // LCOV_EXCL_LINE
}

std::vector<StoredRegister> Zones::list(const Bound& caller, const std::string& prefix, bool sign) {
  // Where nothing waits at all, no zone is looked at for it.
  Bound bound = caller;
  if (!bound.agreed && journal_ports()) bound.agreed = store_list(bound, pending_prefix).empty();
  const auto stored = [](const std::string& key, const dagda::heads::Register& held) {
    return StoredRegister{key, text(held.value), held.stamp, dannan::identity::to_string(held.node)};
  };
  // The zones built here, taken before the store is read: a zone built after
  // it is read whole from the store, never half from each.
  std::map<std::string, std::map<std::string, dagda::heads::Register>> views;
  std::vector<std::string> built;
  std::map<std::string, std::string> hidden;
  {
    std::lock_guard lock(_served_mutex);
    for (const auto& [zone, state] : _served) built.push_back(zone);
    hidden = _unbuilt;
    // A zone being decided: its chain to the change deciding it, nothing to any other.
    for (const auto& [zone, state] : _deciding) {
      if (bound.deciding == zone)
        built.push_back(zone);
      else
        hidden.emplace(zone, "a reseed is being decided");
    }
  }
  for (const auto& zone : built)
    if (auto view = served_view(bound, zone, sign)) views[zone] = std::move(*view);
  std::map<std::string, StoredRegister> found;
  for (const auto& [key, held] : store_list(bound, prefix)) {
    if (const auto zone = zone_of_key(key); zone && (views.count(*zone) || hidden.count(*zone))) continue;
    found.emplace(key, stored(key, held));
  }
  for (const auto& [zone, view] : views)
    for (const auto& [key, held] : view)
      if (key.starts_with(prefix)) found.insert_or_assign(key, stored(key, held));
  std::vector<StoredRegister> listed;
  listed.reserve(found.size());
  for (auto& [key, register_] : found) listed.push_back(std::move(register_));
  return listed;
}

std::map<std::string, dagda::heads::Register> Zones::store_list(const Bound& bound, const std::string& prefix) {
  std::map<std::string, dagda::heads::Register> found;
  dannan::sched::Cursor<std::string> from;
  while (true) {
    const auto listed = _store.list(_space, prefix, from, page_operations, wait(bound));
    if (!listed.finished) throw std::runtime_error(std::string("cannot read the zones: ") + listed.why);
    for (const auto& [key, held] : listed.page.items) found.insert_or_assign(key, held);
    if (listed.page.complete()) return found;
    from = listed.page.next;
  }
}

std::optional<std::string> Zones::zone_of_key(const std::string& key) {
  for (const char* prefix : {zone_prefix, serial_prefix, applied_prefix, keystate_prefix})
    if (key.starts_with(prefix)) return key.substr(std::char_traits<char>::length(prefix));
  const char* holder = nullptr;
  for (const char* prefix : {set_prefix, sig_prefix, denial_prefix, numbered_prefix})
    if (key.starts_with(prefix)) holder = prefix;
  if (!holder) return std::nullopt;
  const std::string rest = key.substr(std::char_traits<char>::length(holder));
  const auto slash = rest.find('/');
  if (slash == std::string::npos) return std::nullopt;
  return rest.substr(0, slash);
}

std::optional<Zones::Served> Zones::served(const std::string& zone) const {
  std::lock_guard lock(_served_mutex);
  const auto found = _served.find(zone);
  if (found == _served.end()) return std::nullopt;
  return found->second;
}

std::optional<std::uint64_t> Zones::served_serial(const std::string& origin) const {
  const auto state = served(key_name(origin));
  if (!state || state->applied.empty()) return std::nullopt;
  return state->serial;
}

namespace {

// Whether a zone's registers are of a signed zone.
bool signed_content(const std::string& zone, const std::map<std::string, dagda::heads::Register>& registers) {
  const auto found = registers.find(zone_prefix + zone);
  if (found == registers.end()) return false;
  try {
    return decode_zone(text(found->second.value)).dnssec;
  } catch (const std::exception&) {
    return false;  // not served at any version
  }
}

// Whether a zone's registers name its content by its serial alone: the zone
// not signed, or signed as its last change was decided (S3), which stores
// the SOA's signature with every other it made. A transfer serves a dynamic
// set as the materialiser stored it, and an expired set until a pass removes
// it (Decision 121), so neither follows live state.
bool fixed_content(const std::string& zone, const std::map<std::string, dagda::heads::Register>& registers) {
  return !signed_content(zone, registers) || registers.count(signature_key(zone, "", zone, "SOA"));
}

}  // namespace

bool Zones::served_fixed(const std::string& origin) const {
  const std::string zone = key_name(origin);
  const auto state = served(zone);
  return state && !state->applied.empty() && fixed_content(zone, state->registers);
}

std::map<std::string, std::size_t> Zones::waiting_changes() {
  std::map<std::string, std::size_t> found;
  if (!journal_ports()) return found;
  const std::string prefix = pending_prefix;
  for (const auto& [key, held] : store_list(Bound{}, prefix)) {
    const auto slash = key.find('/', prefix.size());
    if (slash != std::string::npos) ++found[key.substr(prefix.size(), slash - prefix.size())];
  }
  return found;
}

std::optional<ZoneVersion> Zones::version(const std::string& origin, std::uint64_t serial) {
  const Bound bound;  // outside any change
  const std::string zone = key_name(origin);
  const auto state = served(zone);
  if (!state || state->applied.empty() || serial > state->serial) return std::nullopt;
  // Down the chain from the applied entry to the one `serial` names, over no
  // more changes and octets than the journal keeps for IXFR.
  std::optional<std::string> at = state->applied;
  std::uint64_t octets = 0;
  std::uint64_t depth = 0;
  try {
    while (true) {
      if (!at) return std::nullopt;
      const auto name = parse_entry_name(*at);
      if (!name || name->serial < serial) return std::nullopt;
      if (name->serial == serial) break;
      const auto body = entry_text(bound, zone, *at);
      if (!body) return std::nullopt;
      octets += body->size();
      if (octets > _journal.journal_octets || ++depth > _journal.journal_depth) return std::nullopt;
      at = parse_entry(*body).prev;
    }
    // At the served serial, what is served: the registers in memory, whole.
    const Served built = serial == state->serial ? *state : build(bound, zone, *at, std::nullopt, nullptr);
    ZoneVersion version;
    version.fixed = fixed_content(zone, built.registers);
    // Signed at the build, its signatures differ from node to node: AXFR.
    if (!version.fixed) ++_signed_ixfr_fallbacks;
    version.head = state->serial;
    version.head_fixed = fixed_content(zone, state->registers);
    for (const auto& [key, held] : built.registers)
      version.registers.push_back(StoredRegister{key, text(held.value), held.stamp, dannan::identity::to_string(held.node)});
    version.registers.push_back(StoredRegister{serial_prefix + zone, std::to_string(built.serial), built.serial, {}});
    version.registers.push_back(StoredRegister{applied_prefix + zone, built.applied, built.serial, {}});
    for (auto& view : list(bound, view_prefix)) version.registers.push_back(std::move(view));
    return version;
  } catch (const std::exception&) {
    return std::nullopt;  // a part not held here, or damaged
  }
}

std::optional<std::map<std::string, dagda::heads::Register>> Zones::served_view(const Bound& bound, const std::string& zone, bool sign) {
  // Read before the served state: a change numbered in between is then in
  // both, and its mark says so, never in neither.
  const auto changes = bound.agreed || !journal_ports() ? std::vector<Waiting>() : waiting(bound, zone);
  auto state = served(zone);
  if (state && !changes.empty()) lay_over(bound, zone, changes, sign, *state);
  if (!state && bound.deciding == zone) {
    std::lock_guard lock(_served_mutex);
    if (const auto found = _deciding.find(zone); found != _deciding.end()) state = found->second;
  }
  if (!state) return std::nullopt;
  const std::int64_t now_ns = _journal.wall ? static_cast<std::int64_t>(_journal.wall->unix_ms()) * 1000000 : 0;
  std::map<std::string, dagda::heads::Register> view;
  for (auto& [key, held] : state->registers)
    if (!held.expires_ns || !_journal.wall || *held.expires_ns > now_ns) view.emplace(key, std::move(held));
  if (!state->applied.empty()) {
    // What the build serves the serial by: exactly the applied entry's.
    dagda::heads::Register counted;
    counted.value = bytes(std::to_string(state->serial));
    counted.stamp = state->serial;
    view.emplace(serial_prefix + zone, counted);
    counted.value = bytes(state->applied);
    view.emplace(applied_prefix + zone, std::move(counted));
  }
  return view;
}

std::vector<Zones::Waiting> Zones::waiting(const Bound& bound, const std::string& zone) {
  const std::string prefix = pending_prefix + zone + "/";
  std::vector<Waiting> found;
  for (const auto& [key, held] : store_list(bound, prefix)) {
    const std::string value = text(held.value);
    const auto line = value.find('\n');
    if (line == std::string::npos) continue;
    Waiting change{.key = key, .id = key.substr(prefix.size()), .made = 0, .entry = {}, .octets = value.size() - line - 1};
    // "<made>", or "<made> <count>" and as many record changes, then the entry.
    const auto made = std::from_chars(value.data(), value.data() + line, change.made);
    if (made.ec != std::errc()) continue;
    std::size_t count = 0;
    if (made.ptr != value.data() + line) {
      if (*made.ptr != ' ') continue;
      const auto counted = std::from_chars(made.ptr + 1, value.data() + line, count);
      if (counted.ec != std::errc() || counted.ptr != value.data() + line) continue;
    }
    std::size_t at = line + 1;
    while (change.items.size() < count) {
      const auto end = value.find('\n', at);
      auto item = end == std::string::npos ? std::nullopt : read_record_line(std::string_view(value).substr(at, end - at));
      if (!item) break;
      change.items.push_back(std::move(*item));
      at = end + 1;
    }
    if (change.items.size() < count) continue;  // kept, as below
    try {
      change.entry = parse_entry(value.substr(at));
    } catch (const std::runtime_error&) {
      continue;  // kept, and named by settle_pending
    }
    found.push_back(std::move(change));
  }
  std::sort(found.begin(), found.end(), [](const Waiting& a, const Waiting& b) { return std::tie(a.made, a.id) < std::tie(b.made, b.id); });
  return found;
}

Zones::Folded Zones::fold(const std::string& zone, const std::vector<Waiting>& waiting, const std::map<std::string, dagda::heads::Register>& registers,
                          std::uint64_t most) const {
  using dagda::heads::RegisterOp;
  // What the changes numbered already wrote last: each register whole, and
  // each record of one, the record changes in the order made.
  struct Numbered {
    std::uint64_t made = 0;
    RecordChange item;
  };
  std::map<std::string, std::uint64_t> latest;
  std::map<std::string, std::vector<Numbered>> latest_items;
  std::set<std::string> numbered;
  const std::string mark_prefix = numbered_prefix + zone + "/";
  for (auto found = registers.lower_bound(mark_prefix); found != registers.end() && found->first.starts_with(mark_prefix); ++found) {
    numbered.insert(found->first);
    const std::string value = text(found->second.value);
    std::uint64_t made = 0;
    std::size_t at = value.find('\n');
    if (at == std::string::npos) continue;
    std::from_chars(value.data(), value.data() + at, made);
    for (++at; at < value.size();) {
      const auto end = std::min(value.find('\n', at), value.size());
      const std::string line = value.substr(at, end - at);
      at = end + 1;
      if (auto item = read_record_line(line)) {
        const std::string key = item->key;
        latest_items[key].push_back({made, std::move(*item)});
        continue;
      }
      auto& newest = latest[line];
      newest = std::max(newest, made);
    }
  }
  for (auto& [key, items] : latest_items) std::stable_sort(items.begin(), items.end(), [](const Numbered& a, const Numbered& b) { return a.made < b.made; });

  Folded folded;
  folded.change.accepted = true;
  std::map<std::string, RegisterOp> ops;
  const std::int64_t now_ns = static_cast<std::int64_t>(_journal.wall->unix_ms()) * 1000000;
  const auto origin = dns::Name::from_text(zone);
  // Puts one record change on its set as it is by now. False when the set
  // would be past what the store holds: it stays as it was.
  const auto apply = [&](const RecordChange& item) {
    const auto rest = item.key.substr(std::min(item.key.size(), std::string(set_prefix).size() + zone.size() + 1));
    const auto slash = rest.rfind('/');  // an owner may hold one
    if (slash == std::string::npos) return false;
    const std::string owner = rest.substr(0, slash);
    const std::string type = rest.substr(slash + 1);
    const auto name = dns::Name::from_text(owner);
    const auto code = dns::type_from_text(type);
    if (!name || !code) return false;
    std::optional<std::string> value;
    std::optional<std::int64_t> expires;
    if (const auto written = ops.find(item.key); written != ops.end()) {
      if (written->second.kind == RegisterOp::Kind::put) {
        value = text(written->second.value);
        expires = written->second.expires_ns;
      }
    } else if (const auto held = registers.find(item.key); held != registers.end()) {
      value = text(held->second.value);
      expires = held->second.expires_ns;
    }
    if (expires && *expires <= now_ns) value.reset();  // its lease has run out: the set is gone
    RecordSet set{owner, canonical_type(type), item.ttl, {}};
    std::vector<std::vector<std::uint8_t>> rdatas;
    if (value) {
      try {
        RecordSet held = decode_record_set(owner, type, *value);
        // One bound to nodes or a service holds no records an update sees: replaced, as ever.
        if (held.nodes.empty() && !held.service) {
          for (const auto& record : set_records(*origin, held)) rdatas.push_back(record.rdata);
          set = std::move(held);
        } else {
          value.reset();
        }
      } catch (const std::exception&) {
        value.reset();  // one that cannot be read is not there for an update
        rdatas.clear();
      }
    }
    if (!value) expires.reset();
    const auto same = std::find(rdatas.begin(), rdatas.end(), item.rdata);
    if (!item.add) {
      if (same == rdatas.end()) return true;  // not there: nothing to remove
      rdatas.erase(same);
    } else {
      if (*code == dns::rr_type::cname) rdatas.clear();  // one CNAME at a name: the new replaces it
      if (*code == dns::rr_type::cname || same == rdatas.end()) rdatas.push_back(item.rdata);
      set.ttl = item.ttl;
    }
    if (rdatas.empty()) {
      ops.insert_or_assign(item.key, RegisterOp::remove(item.key));
      return true;
    }
    set.records.clear();
    for (const auto& rdata : rdatas) set.records.push_back(rdata_text_of(*name, *code, set.ttl, rdata));
    try {
      const std::string stored = stored_value(zone, set, writes_wire());
      ops.insert_or_assign(item.key, RegisterOp::put(item.key, bytes(stored), {}, expires ? std::max(*expires, item.expires_ns) : item.expires_ns));
    } catch (const RecordSetTooLarge&) {
      return false;
    }
    return true;
  };

  const std::string settings_key = zone_prefix + zone;
  std::uint64_t taken = 0;
  for (const auto& change : waiting) {
    const std::string mark = mark_prefix + change.id;
    if (numbered.count(mark)) {
      folded.done.push_back(change.key);
      continue;
    }
    if (!folded.marks.empty() && taken + change.octets > most) {
      folded.whole = false;
      break;
    }
    taken += change.octets;
    std::string wrote = std::to_string(change.made) + "\n";
    // Whether no whole write of the register made later is numbered already.
    const auto stands = [&](const std::string& key) {
      const auto later = latest.find(key);
      if (later == latest.end() || later->second < change.made) return true;
      folded.passed_over.push_back(key);
      return false;
    };
    if (change.entry.zone == JournalEntry::Zone::put) {
      wrote += settings_key + "\n";
      if (stands(settings_key)) folded.change.settings = decode_zone(change.entry.settings);
    }
    for (const auto& op : change.entry.ops) {
      wrote += op.key + "\n";
      if (!stands(op.key)) continue;
      ops.insert_or_assign(op.key, op);
      // The records changed since it was made, and numbered before it, stay changed.
      if (const auto items = latest_items.find(op.key); items != latest_items.end())
        for (const auto& later : items->second)
          if (later.made >= change.made && !apply(later.item)) folded.passed_over.push_back(op.key);
    }
    for (const auto& item : change.items) {
      wrote += record_line(item);
      if (!stands(item.key)) continue;
      const auto items = latest_items.find(item.key);
      const bool changed_since = items != latest_items.end() && std::any_of(items->second.begin(), items->second.end(), [&](const Numbered& later) {
                                   return later.made >= change.made && later.item.rdata == item.rdata;
                                 });
      if (changed_since || !apply(item)) folded.passed_over.push_back(item.key);
    }
    folded.marks.emplace(mark, std::move(wrote));
  }
  for (auto& [key, op] : ops) folded.change.ops.push_back(std::move(op));
  return folded;
}

void Zones::lay_over(const Bound& bound, const std::string& zone, const std::vector<Waiting>& waiting, bool sign, Served& state) {
  // A zone that is gone answers nothing: what waits for it is kept (settle_pending).
  if (!state.registers.count(zone_prefix + zone)) return;
  auto folded = fold(zone, waiting, state.registers, std::numeric_limits<std::uint64_t>::max());
  if (folded.marks.empty()) return;
  const auto unsigned_ops = folded.change.ops.size();
  if (sign) {
    Bound agreed = bound;
    agreed.agreed = true;
    sign_change(agreed, zone, state.serial, state.registers, state.applied, folded.change);
  }
  Served next = state;
  // Under the applied entry's own name: the serial stays the agreed one.
  apply_in_memory(zone, next, state.applied, entry_body(state.applied, folded.change));
  // Its signatures are stored and this node could make none: the agreed zone
  // is answered from, whole and signed, until the change is numbered.
  if (sign && folded.change.ops.size() == unsigned_ops && signed_content(zone, next.registers) && state.registers.count(signature_key(zone, "", zone, "SOA")))
    return;
  state = std::move(next);
}

std::uint64_t Zones::held_stamp(const std::string& zone, std::uint64_t stamp, const std::vector<Waiting>& waiting) const {
  if (waiting.empty()) return stamp;
  std::string named = zone + "\n" + std::to_string(stamp) + "\n";
  for (const auto& change : waiting) named += change.id + "\n";
  const auto digest = _journal.sha256->digest(bytes(named));
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < 6; ++i) value = value << 8 | digest[i];
  return std::uint64_t{1} << 52 | value;  // past every serial, and whole in a double
}

bool Zones::accepts(const Bound& bound, const std::string& zone) {
  // Only a zone built here: one yet to be, or whose reseed is being decided, is decided on.
  return _journal.entropy && journal_ports() && served(zone) && held(zone_prefix + zone, bound);
}

void Zones::plain_change(const std::string& origin, const std::string& what, const Decide& decide, std::optional<dannan::contract::TimePoint> deadline) {
  using dagda::heads::RegisterOp;
  const Bound bound{deadline, {}, deadline};  // outside any decided change
  const std::string zone = key_name(origin);
  if (!accepts(bound, zone)) {
    const auto decided = [&](const std::optional<StoredRegister>& held, const Bound& by) {
      auto made = decide(held, by);
      // Only adds of records the zone has: nothing to decide.
      if (made && made->ops.empty() && !made->items.empty()) made.reset();
      return made;
    };
    change(zone, what, decided, deadline);
    return;
  }
  const bool cut_off = _journal.may_decide && !_journal.may_decide();
  {
    std::lock_guard lock(_accept_mutex);
    const auto before = waiting(bound, zone);
    auto stored = zone_register(bound, zone);
    if (stored) stored->stamp = held_stamp(zone, stored->stamp, before);
    auto decided = decide(stored, bound);
    if (!decided) return;
    std::string items;
    std::size_t count = 0;
    if (!decided->items.empty()) {
      decided->ops.clear();
      for (const auto& item : decided->items) {
        // A record the set has: added again only where a removal of it may be unseen.
        if (item.held && !cut_off) continue;
        items += record_line(item);
        ++count;
      }
      if (count == 0) return;
    }
    // What it writes outside the zone (a batch's record) is on no serial: written with it.
    std::vector<RegisterOp> writes;
    std::vector<RegisterOp> inside;
    for (auto& op : decided->ops) (zone_of_key(op.key) == zone ? inside : writes).push_back(std::move(op));
    decided->ops = std::move(inside);
    const std::string body = items + entry_body(std::nullopt, *decided);
    if (body.size() > _journal.entry_octets) {
      ++_entries_refused_too_large;
      throw EntryTooLarge("cannot write " + what + ": its journal entry is " + std::to_string(body.size()) + " octets, past the bound of " +
                          std::to_string(_journal.entry_octets));
    }
    // Made after everything this node holds of the zone, whatever the clocks say.
    std::uint64_t made = std::max<std::uint64_t>(static_cast<std::uint64_t>(_journal.wall->unix_ms()), _last_made + 1);
    if (!before.empty()) made = std::max(made, before.back().made + 1);
    for (const auto& [key, value] : values(numbered_prefix + zone + "/", bound)) {
      std::uint64_t at = 0;
      std::from_chars(value.data(), value.data() + value.size(), at);
      made = std::max(made, at + 1);
    }
    std::vector<std::uint8_t> id(16);
    _journal.entropy->fill(id);
    writes.push_back(
        RegisterOp::put(pending_prefix + zone + "/" + to_hex(id), bytes(std::to_string(made) + (count ? " " + std::to_string(count) : "") + "\n" + body)));
    const auto written = _store.commit(_space, std::move(writes), wait(bound));
    if (!written.mutation.finished) throw OutcomeUnknown("cannot write " + what + ": " + written.mutation.why);
    _last_made = made;
  }
  // Accepted. Numbering it now is a try: what stops it stops only the number.
  if (_journal.may_decide && !_journal.may_decide()) return;
  try {
    number_waiting(zone, deadline);
  } catch (const std::exception& error) {
    if (_warn) _warn(what + " is accepted, and not numbered yet: " + error.what());
  }
}

void Zones::number_waiting(const std::string& zone, const std::optional<dannan::contract::TimePoint>& deadline) {
  using dagda::heads::RegisterOp;
  for (bool more = true; more;) {
    more = false;
    if (waiting(Bound{deadline, {}, deadline}, zone).empty()) return;
    std::vector<std::string> done;
    std::vector<std::string> passed_over;
    decide_change(
        zone, "the accepted changes of the zone " + zone,
        [&](const std::optional<StoredRegister>& held, const Bound& bound) -> std::optional<ZoneChange> {
          more = false;
          done.clear();
          passed_over.clear();
          if (!held) return std::nullopt;  // gone: kept, and named by settle_pending
          const auto changes = waiting(bound, zone);
          // The agreed zone, which the records that wait are put on.
          const auto registers = served_view(bound, zone);
          if (!registers) return std::nullopt;  // not built here: another try numbers them
          auto folded = fold(zone, changes, *registers, _journal.entry_octets);
          done = std::move(folded.done);
          if (folded.marks.empty()) return std::nullopt;
          more = !folded.whole;
          passed_over = std::move(folded.passed_over);
          const std::int64_t now_ns = static_cast<std::int64_t>(_journal.wall->unix_ms()) * 1000000;
          const std::int64_t expires = now_ns + std::chrono::duration_cast<std::chrono::nanoseconds>(numbered_retention).count();
          auto& ops = folded.change.ops;
          if (const auto state = served(zone))
            for (const auto& [key, mark] : state->registers)
              if (key.starts_with(numbered_prefix) && mark.expires_ns && *mark.expires_ns <= now_ns) ops.push_back(RegisterOp::remove(key));
          for (auto& [key, value] : folded.marks) ops.push_back(RegisterOp::put(key, bytes(value), {}, expires));
          // The records go once the entry is agreed; one left behind is known by its mark.
          for (const auto& change : changes)
            if (folded.marks.count(numbered_prefix + zone + "/" + change.id)) ops.push_back(RegisterOp::remove(change.key));
          return std::move(folded.change);
        },
        deadline);
    if (_warn)
      for (const auto& key : passed_over) _warn("a change of " + key + " came after a later one was numbered: the later one stands");
    if (done.empty()) continue;
    std::vector<RegisterOp> removes;
    for (const auto& key : done) removes.push_back(RegisterOp::remove(key));
    const auto removed = _store.commit(_space, std::move(removes), wait(Bound{deadline, {}, deadline}));
    if (!removed.mutation.finished) throw OutcomeUnknown("cannot remove the numbered changes of " + zone + ": " + removed.mutation.why);
  }
}

void Zones::converge() { converge(Bound{}); }

void Zones::converge(const Bound& bound) {
  // The cluster's newest head when it can be had soon; otherwise what this
  // node holds, since answering from it beats not answering (spec 5.4).
  (void)_store.read_head(_space, dagda::HeadRead::converged, std::min(wait(bound), converge_deadline));
}

LateVerdict Zones::late_entry(const std::string& register_key) {
  // journal/<zone>/<serial>/<digest>/<part>, read from its end: a zone's name may hold a "/" (RFC 2317).
  std::size_t end = register_key.size();
  for (int part = 0; part < 3 && end != std::string::npos && end > 0; ++part) end = register_key.rfind('/', end - 1);
  const std::size_t start = std::string_view(journal_prefix).size();
  if (end == std::string::npos || end <= start || !_journal.agreed) return LateVerdict::ask;
  const std::string zone = register_key.substr(start, end - start);
  const auto entry = entry_of_key(zone, register_key);
  if (!entry) return LateVerdict::ask;
  const Bound bound;
  const auto caught_up = _store.read_head(_space, dagda::HeadRead::converged, wait(bound));
  if (!caught_up.finished) throw std::runtime_error("cannot read the zone " + zone + "'s journal: " + caught_up.why);
  const auto head = _journal.agreed->read(agreed_name(zone), wait(bound));
  if (!head.committed) throw std::runtime_error("cannot read the agreed serial of " + zone + ": " + head.why);
  if (head.value && *head.value == entry->text()) return LateVerdict::keep;
  std::optional<EntryName> oldest;
  journal_from(bound, zone, std::nullopt, [&](const std::string& key) {
    oldest = entry_of_key(zone, key);
    return !oldest;
  });
  return oldest && entry->serial < oldest->serial ? LateVerdict::drop : LateVerdict::ask;
}

Snapshot Zones::load(const Bindings& bindings, const SigningKeys& keys) {
  const Bound bound;
  converge(bound);
  return build_snapshot(list(bound, "", true), bindings, keys);
}

void Zones::count_key_set_signatures(const Snapshot& served) {
  for (const auto& [zone, signature] : served.key_set_signatures) {
    if (signature.due) ++_key_set_signatures_due;
    if (signature.expired) ++_key_set_signatures_expired;
  }
}

dns::RecordSets Zones::record_sets(const std::string& origin, const Bound& bound) {
  const std::string zone = key_name(origin);
  const auto name = dns::Name::from_text(zone);
  dns::RecordSets sets;
  const std::string prefix = set_prefix + zone + "/";
  for (const auto& stored : list(bound, prefix)) {
    const std::string rest = stored.key.substr(prefix.size());
    const auto slash = rest.rfind('/');
    if (slash == std::string::npos) continue;
    try {
      // An update reads and writes the default sets alone, not a view's own.
      if (rest.find('@', slash) != std::string::npos) continue;
      const RecordSet set = decode_record_set(rest.substr(0, slash), rest.substr(slash + 1), stored.value);
      if (!set.nodes.empty() || set.service || set.records.empty() || !set.view.empty()) continue;
      const auto records = set_records(*name, set);
      dns::RRset rrset{records.front().name, records.front().type, dns::rr_class::in, set.ttl, {}};
      for (const auto& r : records) rrset.rdatas.push_back(r.rdata);
      sets[{records.front().name.lowered().to_text(), records.front().type}] = std::move(rrset);
    } catch (const std::exception&) {
      // One that cannot be read is not there for an update; the repair says so when the catalog is built.
    }
  }
  return sets;
}

std::optional<std::uint64_t> Zones::reseed_pending(const std::string& origin) const {
  const std::string zone = key_name(origin);
  std::lock_guard lock(_served_mutex);
  const auto found = _reseeds.find(zone);
  if (found == _reseeds.end()) return std::nullopt;
  return found->second;
}

void Zones::SerialMutex::lock() {
  std::unique_lock lock(_mutex);
  _woken.wait(lock, [this] { return !_held; });
  _held = true;
}

bool Zones::SerialMutex::try_lock() {
  std::lock_guard lock(_mutex);
  if (_held) return false;
  _held = true;
  return true;
}

void Zones::SerialMutex::unlock() {
  {
    std::lock_guard lock(_mutex);
    _held = false;
    ++_events;
  }
  _woken.notify_all();
}

void Zones::SerialMutex::wake() {
  {
    std::lock_guard lock(_mutex);
    ++_events;
  }
  _woken.notify_all();
}

std::uint64_t Zones::SerialMutex::events() {
  std::lock_guard lock(_mutex);
  return _events;
}

void Zones::SerialMutex::wait_past(std::uint64_t seen) {
  std::unique_lock lock(_mutex);
  _woken.wait(lock, [&] { return _events != seen; });
}

void Zones::take_serial(std::unique_lock<SerialMutex>& lock, const std::string& zone, const std::string& what,
                        const std::optional<dannan::contract::TimePoint>& deadline) {
  if (!deadline || !_journal.time || !_journal.executor) {
    lock.lock();
    return;
  }
  // The deadline's wait, armed once the zone is found pending, and cancelled however this ends.
  struct Alarm {
    std::shared_ptr<dannan::contract::TimeWait> wait;
    ~Alarm() {
      if (wait) wait->cancel();
    }
  } alarm;
  for (;;) {
    // Read before the look, so a let go, decision or deadline after it is not missed.
    const auto seen = _serial_mutex->events();
    if (lock.try_lock()) return;
    // Not pending: the mutex is held by a change, a settle or a reseed yet to
    // be held as pending, each of which lets it go or holds the zone pending,
    // and either wakes this.
    if (const auto serial = reseed_pending(zone)) {
      if (_journal.time->now() >= *deadline) {
        ++_reseed_waits_refused;
        if (_warn)
          _warn("cannot write " + what + ": its deadline passed while the zone " + zone + " had a reseed pending at serial " + std::to_string(*serial) +
                ", so it is refused");
        throw ReseedPending(zone, *serial);
      }
      if (!alarm.wait)
        alarm.wait = dannan::contract::TimeWait::start(_journal.executor, *_journal.time, *deadline, [serial_mutex = _serial_mutex] { serial_mutex->wake(); });
    }
    _serial_mutex->wait_past(seen);
  }
}

dannan::contract::TimePoint Zones::deadline_from(dannan::contract::TimePoint asked) const { return asked + _deadline; }

void Zones::in_time(const Bound& bound, const std::string& what) const {
  // The zone taken in the landing window, or after: no try is begun there. Nothing is written yet.
  if (bound.deadline && _journal.time && _journal.time->now() >= *bound.deadline)
    throw std::runtime_error("cannot write " + what + ": its deadline passed while it waited for the zone");
}

std::chrono::milliseconds Zones::wait(const Bound& bound) const {
  if (!bound.deadline || !_journal.time) return _deadline;
  const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(*bound.deadline - _journal.time->now());
  return std::max(std::chrono::milliseconds(1), std::min(left, _deadline));
}

Made Zones::change(const std::string& origin, const std::string& what, const Decide& decide, std::optional<dannan::contract::TimePoint> deadline) {
  const std::string zone = key_name(origin);
  // What was accepted before this goes before it, or it would be made after it and undo it.
  if (journal_ports()) number_waiting(zone, deadline);
  return decide_change(zone, what, decide, deadline);
}

Made Zones::decide_change(const std::string& zone, const std::string& what, const Decide& decide, const std::optional<dannan::contract::TimePoint>& deadline) {
  // The deadline bounds every store and agreement call the change makes,
  // handed to each. Its span is split: what follows an agreed change here has
  // the last landing_share of it to itself, so an agreement that takes all
  // the time it is given leaves that work more than the floor; the tries and
  // the agreement end before it.
  Bound bound{deadline, {}, deadline};
  if (deadline && _journal.time) {
    const auto span = std::max(dannan::contract::TimePoint::duration::zero(), *deadline - _journal.time->now());
    bound.deadline = *deadline - span / landing_share;
  }
  bool reseed = false;
  for (int tries = 0; tries < _tries; ++tries) {
    std::unique_lock lock(*_serial_mutex, std::defer_lock);
    if (tries > 0) {
      if (bound.deadline && _journal.time && _journal.time->now() >= *bound.deadline)
        throw std::runtime_error("cannot write " + what + ": its deadline passed before its next try");
      converge(bound);                          // what overtook the last try is in this one's read
      take_serial(lock, zone, what, deadline);  // and no other change here overtakes this one
      in_time(bound, what);
    }
    if (journalled() || (journal_ports() && served(zone))) {
      if (!lock) {
        take_serial(lock, zone, what, deadline);
        in_time(bound, what);
      }
      Made made = Made::no;
      if (journal_change(bound, zone, decide, what, reseed, made)) return made;
      continue;
    }
    const auto read = held(zone_prefix + zone, bound);
    std::optional<StoredRegister> stored;
    if (read) stored = StoredRegister{zone_prefix + zone, text(read->value), read->stamp, dannan::identity::to_string(read->node)};
    auto decided = decide(stored, bound);
    if (!decided) return Made::no;
    if (!lock) {
      take_serial(lock, zone, what, deadline);
      in_time(bound, what);
    }
    if (commit_zone(bound, zone, read, std::move(*decided), what)) return Made::yes;
  }
  const std::string gave_up = "cannot write " + what + ": the zone " + zone + " changed under each of " + std::to_string(_tries) + " tries";
  if (_warn) _warn(gave_up);
  throw std::runtime_error(gave_up);
}

std::optional<dagda::heads::Register> Zones::held(const std::string& key, const Bound& bound) {
  if (const auto zone = zone_of_key(key)) {
    if (const auto view = served_view(bound, *zone)) {
      const auto found = view->find(key);
      if (found == view->end()) return std::nullopt;
      return found->second;
    }
    std::lock_guard lock(_served_mutex);
    if (_unbuilt.count(*zone) || _deciding.count(*zone)) return std::nullopt;
  }
  auto read = _store.get(_space, key, wait(bound));
  if (!read.finished) throw std::runtime_error("cannot read " + key + ": " + read.why);
  return std::move(read.value);
}

std::map<std::string, std::string> Zones::values(const std::string& prefix, const Bound& bound) {
  std::map<std::string, std::string> found;
  for (const auto& stored : list(bound, prefix)) found[stored.key] = stored.value;
  return found;
}

void Zones::put_value(const std::string& key, const std::string& value) {
  const Bound bound;  // outside any change
  const auto written = _store.commit(_space, {dagda::heads::RegisterOp::put(key, bytes(value))}, wait(bound));
  if (!written.mutation.finished) throw OutcomeUnknown("cannot write " + key + ": " + written.mutation.why);
}

void Zones::write_values(const RegisterWrites& writes) {
  const Bound bound;  // outside any change
  std::vector<dagda::heads::RegisterOp> ops;
  for (const auto& [key, value] : writes) ops.push_back(value ? dagda::heads::RegisterOp::put(key, bytes(*value)) : dagda::heads::RegisterOp::remove(key));
  if (ops.empty()) return;
  const auto written = _store.commit(_space, std::move(ops), wait(bound));
  if (!written.mutation.finished) throw OutcomeUnknown("cannot write " + writes.begin()->first + ": " + written.mutation.why);
}

void Zones::change_values(const std::function<RegisterWrites(const Bound& bound)>& make) {
  std::lock_guard lock(_values_mutex);
  write_values(make(Bound{}));  // outside any change
}

std::optional<std::string> Zones::rollover(const std::string& node) {
  const Bound bound;  // outside any change
  const auto held = _store.get(_space, "rollover/" + node, wait(bound));
  if (!held.finished) throw std::runtime_error("cannot read this node's rollover: " + held.why);
  if (!held.value) return std::nullopt;
  return text(held.value->value);
}

void Zones::save_rollover(const std::string& node, const std::string& state) {
  const Bound bound;  // outside any change
  const auto written = _store.commit(_space, {dagda::heads::RegisterOp::put("rollover/" + node, bytes(state))}, wait(bound));
  if (!written.mutation.finished) throw OutcomeUnknown("cannot save this node's rollover: " + written.mutation.why);
}

void Zones::publish_keys(const std::string& node, const std::vector<std::vector<std::uint8_t>>& dnskeys) {
  const Bound bound;  // outside any change
  const std::string key = key_prefix + node;
  std::string value;
  for (const auto& dnskey : dnskeys) value += (value.empty() ? "" : ",") + to_hex(dnskey);
  const auto held = _store.get(_space, key, wait(bound));
  if (!held.finished) throw std::runtime_error("cannot read this node's published key: " + held.why);
  if (held.value) {
    // A key this node published before stays published while a stored
    // signature (S3) names it, so what is served with it still validates.
    std::set<std::uint16_t> named;
    for (const char* prefix : {sig_prefix, denial_prefix})
      for (const auto& stored : list(bound, prefix)) try {
          named.insert(decode_stored_signature(stored.value).key_tag);
        } catch (const std::exception&) {
          // not one: names no key
        }
    const std::string before = text(held.value->value);
    for (std::size_t start = 0; start <= before.size();) {
      const auto comma = std::min(before.find(',', start), before.size());
      const std::string one = before.substr(start, comma - start);
      start = comma + 1;
      const auto rdata = from_hex(one);
      if (!rdata || rdata->empty() || std::find(dnskeys.begin(), dnskeys.end(), *rdata) != dnskeys.end()) continue;
      if (named.count(dns::key_tag(*rdata))) value += (value.empty() ? "" : ",") + one;
    }
    if (before == value) return;  // published already
  }
  const auto written = _store.commit(_space, {dagda::heads::RegisterOp::put(key, bytes(value))}, wait(bound));
  if (!written.mutation.finished) throw OutcomeUnknown("cannot publish this node's key: " + written.mutation.why);
}

std::uint32_t refresh_stagger(const std::string& node, const std::string& zone, std::chrono::milliseconds interval) {
  // FNV-1a: spread, not secret.
  std::uint64_t hash = 0xcbf29ce484222325ull;
  for (const char c : node + "\n" + zone) {
    hash ^= static_cast<unsigned char>(c);
    hash *= 0x100000001b3ull;
  }
  const auto seconds = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(interval).count());
  return seconds == 0 ? 0 : static_cast<std::uint32_t>(hash % seconds);
}

std::size_t Zones::refresh(const std::string& node, dannan::contract::TimePoint now, std::chrono::milliseconds interval, std::size_t batch) {
  std::size_t total = 0;
  if (!journalled() || !_journal.wall || !_journal.signing || !_journal.stored_sigs || !_journal.stored_sigs()) return total;
  std::vector<std::string> zones;
  {
    std::lock_guard lock(_served_mutex);
    for (const auto& [zone, state] : _served)
      if (!state.applied.empty()) zones.push_back(zone);
  }
  // A key on its way out: published after a node's current (kept while a
  // stored signature names it, publish_keys) and no node's current.
  std::set<std::uint16_t> current;
  std::set<std::uint16_t> leaving;
  for (const auto& [key, value] : values(key_prefix, Bound{}))
    for (std::size_t start = 0, index = 0; start <= value.size(); ++index) {
      const auto comma = std::min(value.find(',', start), value.size());
      const auto rdata = from_hex(value.substr(start, comma - start));
      start = comma + 1;
      if (rdata && !rdata->empty()) (index == 0 ? current : leaving).insert(dns::key_tag(*rdata));
    }
  for (const auto tag : current) leaving.erase(tag);
  const auto wall_seconds = static_cast<std::int64_t>(_journal.wall->unix_ms() / 1000);
  for (const auto& zone : zones) {
    const std::int64_t stagger = refresh_stagger(node, zone, interval);
    // The due signatures of the zone as `registers` hold it, in order.
    const auto due_in = [&](const std::map<std::string, dagda::heads::Register>& registers) {
      struct Due {
        bool leaving;
        std::int64_t expiration;
        std::string key;
        bool operator<(const Due& other) const { return std::tuple(!leaving, expiration, key) < std::tuple(!other.leaving, other.expiration, other.key); }
      };
      std::vector<Due> found;
      for (const char* prefix : {sig_prefix, denial_prefix}) {
        const std::string within = prefix + zone + "/";
        for (auto at = registers.lower_bound(within); at != registers.end() && at->first.starts_with(within); ++at) {
          StoredSignature signature;
          try {
            signature = decode_stored_signature(text(at->second.value));
          } catch (const std::exception&) {
            continue;  // the build signs its set, and says why
          }
          const auto rrsig = dns::parse_rrsig(signature.rrsig);
          if (!rrsig) continue;  // the same
          const std::int64_t expiration = rrsig->expiration;
          const std::int64_t window = expiration - std::int64_t{rrsig->inception};
          const bool out = leaving.count(signature.key_tag) > 0;
          if (out || (expiration - wall_seconds + stagger) * 2 <= window) found.push_back(Due{out, expiration, at->first});
        }
      }
      std::sort(found.begin(), found.end());
      std::vector<std::string> keys;
      for (const auto& due : found) keys.push_back(due.key);
      return keys;
    };
    const auto read = served(zone);
    if (!read || due_in(read->registers).empty()) continue;
    std::size_t signed_again = 0;
    for (std::size_t most = std::max<std::size_t>(batch, 1);;) {
      try {
        const auto deadline = std::min(deadline_from(now), now + interval);
        const Made made = change(
            zone, "the refresh of " + zone + "'s signatures",
            [&](const std::optional<StoredRegister>& zone_register, const Bound&) -> std::optional<ZoneChange> {
              // Weighed again at each decision: another node's refresh agreed first leaves none due.
              const auto current_state = served(zone);
              if (!zone_register || !current_state) return std::nullopt;
              auto keys = due_in(current_state->registers);
              if (keys.size() > most) keys.resize(most);
              signed_again = keys.size();
              if (keys.empty()) return std::nullopt;
              ZoneChange decided;
              decided.resign.insert(keys.begin(), keys.end());
              return decided;
            },
            deadline);
        if (made == Made::yes) {
          ++_refreshed_entries;
          _refreshed_signatures += signed_again;
          total += signed_again;
        }
      } catch (const EntryTooLarge&) {
        if (most > 1) {
          most /= 2;
          continue;
        }
        if (_warn) _warn("cannot refresh " + zone + "'s signatures: one alone passes the entry bound");
      } catch (const std::exception& error) {
        if (_warn) _warn("cannot refresh " + zone + "'s signatures: " + error.what());
      }
      break;
    }
  }
  return total;
}

void Zones::create_zone(const std::string& origin, const ZoneSettings& zone) {
  const std::string key = key_name(origin);
  check_settings(origin, zone);
  change(key, "the zone " + key, [&](const std::optional<StoredRegister>& held, const Bound&) {
    if (held) throw AlreadyExists("the zone " + key + " exists");
    return std::optional(ZoneChange{.settings = zone});
  });
}

void Zones::put_zone(const std::string& origin, const ZoneSettings& zone, std::optional<std::uint64_t> read) {
  const std::string key = key_name(origin);
  check_settings(origin, zone);
  plain_change(key, "the zone " + key, [&](const std::optional<StoredRegister>& held, const Bound& bound) {
    check_read(key, held, read);
    ZoneChange put{.settings = zone};
    // A zone's DNSSEC turned off takes its key state with it (Decision 127).
    // Only a zone with DNSSEC on holds one (put_key_state), so the store is
    // read for it only when this change turns DNSSEC off.
    if (!zone.dnssec && held && decode_zone(held->value).dnssec && this->held(keystate_prefix + key, bound))
      put.ops.push_back(dagda::heads::RegisterOp::remove(keystate_prefix + key));
    return std::optional(std::move(put));
  });
}

void Zones::remove_zone(const std::string& origin, std::optional<std::uint64_t> read,
                        const std::function<std::vector<dagda::heads::RegisterOp>(const Bound& bound)>& also) {
  const std::string key = key_name(origin);
  change(key, "the removal of the zone " + key, [&](const std::optional<StoredRegister>& held, const Bound& bound) -> std::optional<ZoneChange> {
    check_read(key, held, read);
    if (!held) return std::nullopt;
    ZoneChange removal{.remove = true};
    for (const auto& stored : list(bound, set_prefix + key + "/")) removal.ops.push_back(dagda::heads::RegisterOp::remove(stored.key));
    for (const auto& stored : list(bound, batch_prefix + key + "/")) removal.ops.push_back(dagda::heads::RegisterOp::remove(stored.key));
    if (this->held(keystate_prefix + key, bound)) removal.ops.push_back(dagda::heads::RegisterOp::remove(keystate_prefix + key));
    if (also)
      for (auto& op : also(bound)) removal.ops.push_back(std::move(op));
    return removal;
  });
}

Made Zones::put_key_state(const std::string& origin, const SignedKeySet& set) {
  const std::string zone = key_name(origin);
  const std::string key = keystate_prefix + zone;
  return change(zone, "the key state of " + zone, [&](const std::optional<StoredRegister>& held, const Bound& bound) -> std::optional<ZoneChange> {
    if (!held || !decode_zone(held->value).dnssec) return std::nullopt;
    if (const auto stored = this->held(key, bound))
      if (const auto state = decode_key_set(text(stored->value)); state && !signed_after(set, *state)) return std::nullopt;
    return ZoneChange{.ops = {dagda::heads::RegisterOp::put(key, bytes(encode_key_set(set)))}};
  });
}

void Zones::put_record_set(const std::string& origin, const RecordSet& set) {
  const auto stored = stored_record_set(origin, set, writes_wire());
  commit_with_zone(key_name(origin), {dagda::heads::RegisterOp::put(stored.key, bytes(stored.value))}, "the record set " + stored.key);
}

std::vector<std::string> Zones::origins() {
  const Bound bound;  // outside any change
  std::set<std::string> found;
  for (const auto& stored : list(bound, zone_prefix)) found.insert(stored.key.substr(std::char_traits<char>::length(zone_prefix)));
  {
    // A zone with a reseed pending holds nothing to any other caller, but is named (Decision 114).
    std::lock_guard lock(_served_mutex);
    for (const auto& [zone, serial] : _reseeds) found.insert(zone);
  }
  return {found.begin(), found.end()};
}

std::optional<StoredRegister> Zones::zone_register(const Bound& bound, const std::string& zone) {
  const auto read = held(zone_prefix + zone, bound);
  if (!read) return std::nullopt;
  return StoredRegister{zone_prefix + zone, text(read->value), read->stamp, dannan::identity::to_string(read->node)};
}

std::optional<ZoneSettings> Zones::settings(const std::string& origin) {
  const Bound bound;  // outside any change
  const auto settings = zone_register(bound, key_name(origin));
  if (!settings) return std::nullopt;
  return decode_zone(settings->value);
}

std::optional<ZoneState> Zones::zone(const std::string& origin) {
  const Bound bound;  // outside any change
  const std::string zone = key_name(origin);
  if (const auto pending = reseed_pending(zone)) {
    // Named with the serial its reseed proposes, and nothing of the unproven chain it is decided from.
    ZoneState state;
    state.reseed_pending = pending;
    return state;
  }
  const auto settings = zone_register(bound, zone);
  if (!settings) return std::nullopt;
  const auto changes = journal_ports() ? waiting(bound, zone) : std::vector<Waiting>();
  ZoneState state{decode_zone(settings->value), held_stamp(zone, settings->stamp, changes), {}, std::nullopt};
  for (const auto& stored : list(bound, set_prefix + zone + "/")) {
    const std::string rest = stored.key.substr(std::char_traits<char>::length(set_prefix) + zone.size() + 1);
    const auto slash = rest.rfind('/');
    try {
      if (slash == std::string::npos) continue;
      state.sets.push_back({decode_record_set(rest.substr(0, slash), type_part(rest.substr(slash + 1)), stored.value), stored.stamp});
    } catch (const std::exception&) {
      // Left out, as the build drops it and reports it (spec 9.1).
    }
  }
  return state;
}

void Zones::apply_batch(const std::string& origin, const std::vector<RecordSet>& puts, const std::vector<SetKey>& removes, const Bindings& bindings,
                        const std::optional<BatchRecord>& record, std::int64_t now_ns, std::optional<std::uint64_t> read) {
  const std::string zone = key_name(origin);
  // What it writes is the same whatever the zone holds; whether it may be written is not.
  std::vector<dagda::heads::RegisterOp> ops;
  for (const auto& key : removes) ops.push_back(dagda::heads::RegisterOp::remove(set_key(zone, key_name(key.owner), key_type(key.type), key.view)));
  for (const auto& set : puts) {
    const auto stored = stored_record_set(origin, set, writes_wire());
    ops.push_back(dagda::heads::RegisterOp::put(stored.key, bytes(stored.value)));
  }
  if (record)
    ops.push_back(dagda::heads::RegisterOp::put(batch_key(zone, record->id), bytes(record->value), {},
                                                now_ns + std::chrono::duration_cast<std::chrono::nanoseconds>(batch_retention).count()));
  plain_change(zone, "the change batch", [&](const std::optional<StoredRegister>& held, const Bound& bound) {
    check_read(zone, held, read);
    if (!held) throw NoZone(zone);
    std::vector<StoredRegister> registers{*held};
    for (auto& stored : list(bound, set_prefix + zone + "/")) registers.push_back(std::move(stored));
    for (auto& stored : list(bound, view_prefix)) registers.push_back(std::move(stored));
    const auto repairs = batch_repairs(std::move(registers), origin, puts, removes, bindings);
    if (!repairs.empty()) throw std::invalid_argument("the zone would need a repair: " + repairs.front());
    return std::optional(ZoneChange{.ops = ops});
  });
}

std::map<std::string, std::string> Zones::batch(const std::string& origin, const std::string& id) { return values(batch_key(origin, id), Bound{}); }

std::size_t Zones::acknowledge(const std::string& node, const std::vector<std::string>& keys, std::int64_t now_ns) {
  const Bound bound;  // outside any change
  const auto owed = owed_acknowledgements(keys, node);
  if (owed.empty()) return 0;
  // Kept as long as a batch written now: never shorter than the batch's own record.
  const auto expires = now_ns + std::chrono::duration_cast<std::chrono::nanoseconds>(batch_retention).count();
  std::vector<dagda::heads::RegisterOp> ops;
  for (const auto& key : owed) ops.push_back(dagda::heads::RegisterOp::put(key, bytes("1"), {}, expires));
  const auto written = _store.commit(_space, std::move(ops), wait(bound));
  if (!written.mutation.finished) throw OutcomeUnknown("cannot acknowledge the change batches: " + written.mutation.why);
  return owed.size();
}

void Zones::remove_record_set(const std::string& origin, const std::string& owner, const std::string& type, const std::string& view) {
  const std::string zone = key_name(origin);
  const std::string key = set_key(zone, key_name(owner), key_type(type), view);
  commit_with_zone(zone, {dagda::heads::RegisterOp::remove(key)}, "the record set " + key);
}

void Zones::commit_with_zone(const std::string& zone, const std::vector<dagda::heads::RegisterOp>& ops, const std::string& what) {
  plain_change(zone, what, [&](const std::optional<StoredRegister>& held, const Bound&) {
    if (!held) throw NoZone(zone);
    return std::optional(ZoneChange{.ops = ops});
  });
}

std::uint64_t Zones::serial_now(const Bound& bound, const std::string& zone) {
  const auto settings = held(zone_prefix + zone, bound);
  // The zone's register is written last in every commit, so no record set of it has a newer stamp.
  const std::uint64_t stamp = settings ? settings->stamp : 0;
  const auto counted = held(serial_prefix + zone, bound);
  if (!counted) return zone_serial(stamp, std::nullopt);
  // The entry applied names the count: its serial exactly, as the build serves it.
  if (const auto applied = held(applied_prefix + zone, bound))
    if (const auto name = parse_entry_name(text(applied->value)); name && std::to_string(name->serial) == text(counted->value)) return name->serial;
  try {
    return zone_serial(stamp, text(counted->value));
  } catch (const std::runtime_error&) {
    return zone_serial(stamp, std::nullopt);  // as the build serves it, and says
  }
}

bool Zones::commit_zone(const Bound& bound, const std::string& zone, const std::optional<dagda::heads::Register>& read, ZoneChange change,
                        const std::string& what) {
  using dagda::heads::RegisterOp;
  const std::string key = zone_prefix + zone;
  const auto expected = read ? dagda::heads::RegisterExpect::at(read->version()) : dagda::heads::RegisterExpect::absent();
  if (change.remove) {
    if (const auto serial = serial_now(bound, zone)) change.ops.push_back(RegisterOp::put(serial_prefix + zone, bytes(std::to_string(serial))));
    change.ops.push_back(RegisterOp::remove(key, expected));
  } else {
    if (!change.settings && !read) throw NoZone(zone);
    if (change.counted) change.ops.push_back(RegisterOp::put(serial_prefix + zone, bytes(std::to_string(serial_now(bound, zone) + 1))));
    change.ops.push_back(RegisterOp::put(key, change.settings ? bytes(encode_zone(*change.settings)) : read->value, {}, {}, expected));
  }
  const auto written = _store.commit(_space, std::move(change.ops), wait(bound));
  if (written.conflict) return false;
  // One that has not finished may land yet, so it is not tried again.
  if (!written.mutation.finished) throw OutcomeUnknown("cannot write " + what + ": " + written.mutation.why);
  return true;
}

bool Zones::journalled() const { return _journal.agreed && _journal.sha256 && _journal.every_member && _journal.every_member(); }

std::uint64_t Zones::past_journal(const Bound& bound, const std::string& zone, std::uint64_t at) {
  std::uint64_t highest = at;
  for (const auto& stored_part : journal_from(bound, zone, std::nullopt, [](const std::string&) { return true; }))
    if (const auto name = entry_of_key(zone, stored_part.key)) highest = std::max(highest, name->serial);
  for (const auto& [key, held] : store_list(bound, snapshot_of(zone)))
    if (const auto name = snapshot_of_key(zone, key)) highest = std::max(highest, name->serial);
  return highest + 1;
}

void Zones::sweep_own_seeds(const Bound& bound, const std::string& zone, const std::string& written, const std::string& ours) {
  const auto listed = store_list(bound, journal_of(zone));
  const auto mine = listed.find(written);
  if (mine == listed.end()) return;
  const auto node = dannan::identity::to_string(mine->second.node);
  struct Parts {
    bool whole = false;  // its part 0 is held
    bool ours = true;    // every part written by this node
    std::vector<std::string> keys;
  };
  std::map<std::string, Parts> entries;
  for (const auto& [key, held] : listed) {
    const auto name = entry_of_key(zone, key);
    if (!name || name->text() == ours) continue;
    auto& entry = entries[name->text()];
    entry.whole = entry.whole || key == entry_prefix(zone, *name) + padded(0, 6);
    entry.ours = entry.ours && dannan::identity::to_string(held.node) == node;
    entry.keys.push_back(key);
  }
  std::vector<dagda::heads::RegisterOp> removes;
  for (const auto& [name, entry] : entries)
    if (!entry.whole && entry.ours)
      for (const auto& key : entry.keys) removes.push_back(dagda::heads::RegisterOp::remove(key));
  if (removes.empty()) return;
  const auto swept = _store.commit(_space, std::move(removes), wait(bound));
  if (!swept.mutation.finished && _warn) _warn("cannot clear the zone " + zone + "'s earlier seeds: " + swept.mutation.why);
}

void Zones::sign_change(const Bound& bound, const std::string& zone, std::uint64_t serial, const std::map<std::string, dagda::heads::Register>& start,
                        const std::optional<std::string>& prev, ZoneChange& change) {
  if (!_journal.signing || !_journal.stored_sigs || !_journal.wall || !_journal.stored_sigs()) return;
  SigningKeys keys = _journal.signing();
  if (!keys.zone_signing || !keys.sha256) return;
  keys.resign = change.resign;
  // The zone as the entry leaves it, at the serial it takes, built as every
  // node builds it, signed from now by the wall: an hour back, for clocks
  // behind, over the window the build signs for.
  Served next;
  next.registers = start;
  apply_in_memory(zone, next, EntryName{serial, std::string(64, '0')}.text(), entry_body(prev, change));
  const std::int64_t now_ns = static_cast<std::int64_t>(_journal.wall->unix_ms()) * 1000000;
  std::vector<StoredRegister> registers;
  for (const auto& [key, held] : next.registers)
    if (!held.expires_ns || *held.expires_ns > now_ns)
      registers.push_back(StoredRegister{key, text(held.value), held.stamp, dannan::identity::to_string(held.node)});
  registers.push_back(StoredRegister{serial_prefix + zone, std::to_string(next.serial), next.serial, {}});
  registers.push_back(StoredRegister{applied_prefix + zone, next.applied, next.serial, {}});
  for (auto& view : list(bound, view_prefix)) registers.push_back(std::move(view));
  const auto inception = static_cast<std::uint32_t>(now_ns / 1000000000 - 3600);
  // Its length added in 64 bits, so a window to the end of time ends there.
  const std::uint64_t expiration = std::uint64_t{inception} + (keys.window.expiration - keys.window.inception);
  keys.window = dns::SignatureWindow{inception, static_cast<std::uint32_t>(std::min<std::uint64_t>(expiration, 0xffffffffu))};
  Bindings bindings;
  bindings.now_ns = now_ns;
  std::map<std::string, std::optional<std::string>> signatures;
  const auto built = build_snapshot(std::move(registers), bindings, keys, &signatures);
  // Not signed here (unsigned, or this node's key not in its DNSKEY set):
  // what is stored is left as it is.
  if (std::find(built.signed_zones.begin(), built.signed_zones.end(), zone) == built.signed_zones.end()) return;
  using dagda::heads::RegisterOp;
  for (const auto& [key, held] : next.registers)
    if ((key.starts_with(sig_prefix + zone + "/") || key.starts_with(denial_prefix + zone + "/")) && !signatures.count(key))
      change.ops.push_back(RegisterOp::remove(key));
  for (const auto& [key, made] : signatures)
    if (made) change.ops.push_back(RegisterOp::put(key, bytes(*made)));
}

bool Zones::journal_change(Bound bound, const std::string& zone, const Decide& decide, const std::string& what, bool& reseed, Made& made) {
  made = Made::no;
  bound.agreed = true;
  // Decided from the zone as this node serves it, at the entry it has
  // applied; a change decided from a stale one is declined, and decided again
  // once settled. A node yet to build the zone builds it from the agreed
  // serial first, at a caught-up view, so it chains to what the cluster has.
  auto base = served(zone);
  if (!base || reseed) converge(bound);
  // Held for the decision only, and let go however this call ends.
  struct Deciding {
    Zones& zones;
    const std::string& zone;
    bool held = false;
    ~Deciding() {
      if (!held) return;
      {
        std::lock_guard lock(zones._served_mutex);
        zones._deciding.erase(zone);
        zones._reseeds.erase(zone);
      }
      zones._serial_mutex->wake();  // a change waiting for the decision looks again
    }
  } deciding{*this, zone};
  // The serial a reseed decided on the newest chain proposes: reckoned
  // before the zone is held as pending, so every caller told it is pending
  // is told the serial the reseed then proposes (Decision 114).
  std::optional<std::uint64_t> proposed;
  if (!base) {
    const auto head = _journal.agreed->read(agreed_name(zone), wait(bound));
    if (!head.committed) throw std::runtime_error("cannot read the agreed serial of " + zone + ": " + head.why);
    if (head.value) {
      settle_to(bound, zone, *head.value);
      base = served(zone);
    } else if (auto newest = build_newest(bound, zone)) {
      // The agreed serial lost: decided from, and seeded on, the newest
      // chain this node can build. Never proven, it is not served: the
      // decision reads it, and what the reseed commits is served (Decision 112).
      base = std::move(newest);
      reseed = true;
      proposed = past_journal(bound, zone, base->serial);
      {
        std::lock_guard lock(_served_mutex);
        _deciding.insert_or_assign(zone, *base);
        _reseeds.insert_or_assign(zone, *proposed);
        deciding.held = true;
      }
      // What this change reads from here on is the chain it decides from.
      bound.deciding = zone;
      // A change already waiting for the serial mutex now waits no later than its deadline.
      _serial_mutex->wake();
    }
  }
  const auto read = held(zone_prefix + zone, bound);
  std::optional<StoredRegister> stored;
  if (read) stored = StoredRegister{zone_prefix + zone, text(read->value), read->stamp, dannan::identity::to_string(read->node)};
  auto decided = decide(stored, bound);
  if (!decided) return true;
  const auto inside = [&](const dagda::heads::RegisterOp& op) { return zone_of_key(op.key) == zone; };
  if (!decided->counted) {
    // Not counted (an update key's, a key roll's): what the zone answers is
    // the same, so its serial is too. Before the zone is built here, written
    // as before, on the zone's register; once built, its keys are outside
    // the zone and written alone, each on its own condition.
    if (!base) {
      if (!commit_zone(bound, zone, read, std::move(*decided), what)) return false;
      made = Made::yes;
      return true;
    }
    if (decided->resign.empty() && std::none_of(decided->ops.begin(), decided->ops.end(), inside)) {
      if (decided->ops.empty()) return true;
      const auto written = _store.commit(_space, std::move(decided->ops), wait(bound));
      if (written.conflict) return false;
      if (!written.mutation.finished) throw OutcomeUnknown("cannot write " + what + ": " + written.mutation.why);
      made = Made::yes;
      return true;
    }
  }
  if (!decided->remove && !decided->settings && !read) throw NoZone(zone);

  EntryName ours;
  std::optional<std::string> prev;
  std::optional<std::string> expected;
  std::optional<ZoneChange> whole;                      // seeded on a state never proven: the change on the whole zone
  std::map<std::string, dagda::heads::Register> start;  // the zone the entry is applied to
  const bool seeding = !base || reseed;
  if (!seeding) {
    ours.serial = base->serial + 1;
    prev = expected = base->applied;
    start = base->registers;
  } else {
    // Seeded: on the zone as this node serves it, or the newest chain it can
    // build, or else the zone as the store held it before it was journalled;
    // a state the zone was agreed at is snapshotted first, so the chain
    // bottoms out at it. The newest chain may hold an entry never agreed, at
    // a serial another was agreed at: the entry then names no predecessor
    // and carries the whole zone, so IXFR across it answers AXFR (Decision
    // 111). Seeded past every serial the journal, its snapshots or this zone
    // have held, so no serial is ever used again for other content.
    std::optional<Served> from = base;
    if (!from) from = build_newest(bound, zone);
    std::uint64_t at = 0;
    std::map<std::string, dagda::heads::Register> registers;
    if (from) {
      at = from->serial;
      registers = from->registers;
    } else {
      at = serial_now(bound, zone);
      if (read) registers.emplace(zone_prefix + zone, *read);
      for (auto& [key, held] : store_list(bound, set_prefix + zone + "/")) registers.emplace(key, std::move(held));
      for (auto& [key, held] : registers) {
        // Stamped with the serial they are served at, as every node builds them.
        dagda::heads::Register plain;
        plain.value = std::move(held.value);
        plain.expires_ns = held.expires_ns;
        plain.stamp = at;
        held = std::move(plain);
      }
    }
    // A reseed held as pending proposes exactly the serial it was named with.
    ours.serial = proposed ? *proposed : past_journal(bound, zone, at);
    if (from && !from->proven) {
      std::vector<dagda::heads::RegisterOp> ops;
      for (const auto& [key, held] : registers) ops.push_back(dagda::heads::RegisterOp::put(key, held.value, {}, held.expires_ns));
      ops.insert(ops.end(), decided->ops.begin(), decided->ops.end());
      whole = *decided;
      whole->ops = std::move(ops);
      // Every register is put again, stamped with this entry: none is kept
      // from a state the entry, naming no predecessor, is not applied to.
      whole->keep_stamp.clear();
    } else if (!registers.empty()) {
      prev = write_snapshot(bound, zone, at, registers, std::nullopt);
      start = std::move(registers);
    }
  }
  sign_change(bound, zone, ours.serial, start, prev, whole ? *whole : *decided);
  // A refresh this node could not sign (its key not in the DNSKEY set) writes nothing.
  if (!decided->resign.empty() && (whole ? *whole : *decided).ops.empty()) return true;
  const std::string body = entry_body(prev, whole ? *whole : *decided);
  // One change's entry is bounded, and refused past it with nothing written;
  // a seed is not, for the zone is whole in it, and is written in parts.
  if (!seeding && !decided->accepted && body.size() > _journal.entry_octets) {
    ++_entries_refused_too_large;
    throw EntryTooLarge("cannot write " + what + ": its journal entry is " + std::to_string(body.size()) + " octets, past the bound of " +
                        std::to_string(_journal.entry_octets));
  }
  ours.digest = to_hex(_journal.sha256->digest(bytes(body)));
  const std::size_t part_octets = static_cast<std::size_t>(std::max<std::uint64_t>(1, std::min<std::uint64_t>(entry_part_octets, _journal.entry_octets)));
  std::vector<dagda::heads::RegisterOp> parts;
  for (std::size_t at = 0, part = 0; at < body.size(); at += part_octets, ++part)
    parts.push_back(dagda::heads::RegisterOp::put(entry_prefix(zone, ours) + padded(part, 6), bytes(body.substr(at, part_octets))));
  const auto commit_parts = [&](std::vector<dagda::heads::RegisterOp> ops) {
    const auto written = _store.commit(_space, std::move(ops), wait(bound));
    if (!written.mutation.finished) throw OutcomeUnknown("cannot write " + what + ": its journal entry: " + written.mutation.why);
  };
  if (seeding) {
    // Each part a commit of its own, the last first and part 0 last, so the
    // entry is read only once whole (entry_text). After the first, this
    // node's earlier seeds, never whole, are cleared: they never can be.
    for (std::size_t part = parts.size() - 1; part > 0; --part) {
      commit_parts({parts[part]});
      if (part == parts.size() - 1) sweep_own_seeds(bound, zone, parts[part].key, ours.text());
    }
    const bool alone = parts.size() == 1;
    commit_parts({parts.front(), dagda::heads::RegisterOp::put(journalled_prefix + zone, bytes("1"))});
    if (alone) sweep_own_seeds(bound, zone, entry_prefix(zone, ours) + padded(0, 6), ours.text());
  } else {
    parts.push_back(dagda::heads::RegisterOp::put(journalled_prefix + zone, bytes("1")));
    commit_parts(std::move(parts));
  }

  // What follows the agreement here runs in the window of its own the change
  // was given (landing_share), not in what the agreement left.
  const Bound after{bound.landing, bound.deciding, bound.landing, true};
  // Once on the agreed chain: what it writes outside the zone (a batch's
  // record, what a removal takes with it) is written by this node, as before.
  const auto finish = [&] {
    std::vector<dagda::heads::RegisterOp> outside;
    for (const auto& op : decided->ops)
      if (!inside(op)) outside.push_back(op);
    if (outside.empty()) return;
    const auto committed = _store.commit(_space, std::move(outside), wait(after));
    if (!committed.mutation.finished) throw OutcomeUnknown("cannot write " + what + ": what it writes outside the zone: " + committed.mutation.why);
  };
  // Agreed only while the agreed serial is still the entry it was decided at.
  const std::string mine = ours.text();
  // This call's own only when the round that committed turned the entry it
  // was decided at into this one. Found already named at every look: another
  // node decided the same change from the same entry, so it is that node's,
  // made once. Named at the last look after an earlier round saw the entry
  // it was decided at: that round may have landed, or another node's
  // identical change in its place, so whose it is cannot be told.
  // Shared with fn by value: a round the agreement runs late writes here, never to this frame.
  struct Rounds {
    bool saw_expected = false;
    bool last_expected = false;
  };
  const auto rounds = std::make_shared<Rounds>();
  const auto outcome = _journal.agreed->change(
      agreed_name(zone),
      [mine, expected, rounds](const std::optional<std::string>& current) -> std::optional<std::string> {
        rounds->last_expected = current == expected && current != mine;
        rounds->saw_expected = rounds->saw_expected || rounds->last_expected;
        if (current == mine || current == expected) return mine;
        return std::nullopt;
      },
      wait(bound));
  reseed = false;
  // On the agreed chain, so made: what follows here failing is thrown as
  // Landed, and the change is never decided again.
  const auto landed = [&](const std::function<void()>& settle) {
    try {
      settle();
      finish();
    } catch (const std::exception& error) {
      throw Landed("cannot write " + what + ": it was agreed, but what follows it here failed: " + error.what());
    }
  };
  if (outcome.committed) {
    landed([&] { settle_to(after, zone, mine); });
    made = rounds->last_expected ? Made::yes : rounds->saw_expected ? Made::unknown : Made::no;
    return true;
  }
  if (outcome.declined) {
    if (!rounds->saw_expected) {
      // Overtaken: this entry names nothing, and is swept once passed.
      if (outcome.value)
        settle_to(bound, zone, *outcome.value);
      else
        reseed = true;  // the agreed serial is lost: the next try seeds it
      return false;
    }
    // An earlier round put this entry from the one it was decided at, and
    // the agreed serial has moved on since: on the chain to it, the change
    // took effect, whose cannot be told; passed by, it never did, and is
    // decided again. Lost, or the chain not readable here: not known.
    if (!outcome.value) throw MayYetBeAgreed("cannot write " + what + ": the agreed serial was lost after a round may have taken it");
    bool took = false;
    try {
      settle_to(after, zone, *outcome.value);
      took = on_chain(after, zone, *outcome.value, mine);
    } catch (const std::exception& error) {
      throw MayYetBeAgreed("cannot write " + what + ": whether a round took it cannot be read: " + error.what());
    }
    if (!took) return false;
    landed([] {});
    made = Made::unknown;
    return true;
  }
  if (!outcome.unknown) throw std::runtime_error("cannot write " + what + ": its serial is not agreed: " + outcome.why);
  // It may have taken effect: what the agreed serial is now says.
  const auto now = _journal.agreed->read(agreed_name(zone), wait(after));
  if (!now.committed) throw MayYetBeAgreed("cannot write " + what + ": whether its serial was agreed cannot be read: " + now.why);
  // Landed, by this call or another node's identical change: whose cannot be told.
  if (now.value == mine) {
    landed([&] { settle_to(after, zone, mine); });
    made = Made::unknown;
    return true;
  }
  if (now.value == expected) throw MayYetBeAgreed("cannot write " + what + ": its serial may be agreed yet: " + outcome.why);
  // Lost since: whether it was agreed before it was lost cannot be read.
  if (!now.value) throw MayYetBeAgreed("cannot write " + what + ": the agreed serial was lost after its outcome was not known");
  if (const auto head = parse_entry_name(*now.value); head && head->serial >= ours.serial) {
    bool took = false;
    try {
      settle_to(after, zone, *now.value);
      took = on_chain(after, zone, *now.value, mine);
    } catch (const std::exception& error) {
      throw MayYetBeAgreed("cannot write " + what + ": whether its serial was agreed cannot be read: " + error.what());
    }
    // On the agreed chain, it is kept; passed by, it is swept.
    if (!took) return false;
    landed([] {});
    made = Made::unknown;
    return true;
  }
  return false;
}

void Zones::settle(const std::string& origin) {
  const Bound bound;  // outside any change
  if (!journal_ports()) return;
  const std::string zone = key_name(origin);
  {
    std::lock_guard lock(*_serial_mutex);
    const auto head = _journal.agreed->read(agreed_name(zone), wait(bound));
    if (!head.committed) throw std::runtime_error("cannot read the agreed serial of " + zone + ": " + head.why);
    if (head.value) {
      try {
        settle_to(bound, zone, *head.value);
      } catch (const std::exception& error) {
        // Journalled, and not whole here: not served from the store's older keys.
        std::lock_guard served_lock(_served_mutex);
        if (!_served.count(zone)) _unbuilt.insert_or_assign(zone, error.what());
        throw;
      }
    }
  }
  number_waiting(zone, std::nullopt);
}

std::map<std::string, std::string> Zones::unbuilt() const {
  std::lock_guard lock(_served_mutex);
  return _unbuilt;
}

std::vector<std::string> Zones::settle_pending() {
  const Bound bound;  // outside any change
  std::vector<std::string> failed;
  if (!journal_ports()) return failed;
  std::set<std::string> zones;
  std::map<std::string, std::size_t> accepted;  // the changes that wait, by zone
  try {
    for (const auto& [key, held] : store_list(bound, pending_prefix)) {
      const std::string rest = key.substr(std::char_traits<char>::length(pending_prefix));
      ++accepted[rest.substr(0, rest.find('/'))];
    }
    for (const auto& [zone, count] : accepted) zones.insert(zone);
    for (const auto& origin : origins()) zones.insert(origin);
    for (const auto& [key, held] : store_list(bound, journalled_prefix)) zones.insert(key.substr(std::char_traits<char>::length(journalled_prefix)));
    std::lock_guard lock(_served_mutex);
    for (const auto& [zone, state] : _served) zones.insert(zone);
  } catch (const std::exception& error) {
    failed.push_back(std::string("cannot settle the zones: ") + error.what());
  }
  const bool may_number = !accepted.empty() && (!_journal.may_decide || _journal.may_decide());
  for (const auto& zone : zones) {
    try {
      const bool number = may_number && accepted.count(zone);
      // Pending: an entry past the one applied, or any entry of a zone not
      // built here yet.
      const auto base = served(zone);
      const auto above = base ? std::optional(padded(base->serial) + "~") : std::nullopt;
      bool first = true;
      if (journal_from(bound, zone, above, [&first](const std::string&) { return std::exchange(first, false); }).empty() && !number) continue;
      settle(zone);
      if (!number) continue;
      if (const auto left = store_list(bound, pending_prefix + zone + "/").size())
        failed.push_back(std::to_string(left) + " accepted changes of the zone " + zone +
                         " are kept and cannot be numbered: " + (held(zone_prefix + zone, bound) ? "they cannot be read" : "there is no such zone"));
    } catch (const std::exception& error) {
      std::lock_guard lock(_served_mutex);
      failed.push_back(_unbuilt.count(zone) ? "the zone " + zone + " is not served here: its agreed serial does not build: " + error.what()
                                            : "cannot settle the zone " + zone + ": " + error.what());
    }
  }
  // An entry another node found damaged, at or below what this node built:
  // its state is snapshotted after the entry it applied (the same bytes on
  // any node that built it), so a node building afresh never reads the
  // damaged entry. A node that built none of it writes nothing.
  for (const auto& zone : zones) {
    try {
      const std::string marks = damage_prefix + zone + "/";
      const auto found = store_list(bound, marks);
      if (found.empty()) continue;
      std::lock_guard lock(*_serial_mutex);
      const auto state = served(zone);
      if (!state) continue;
      bool below = false;
      for (const auto& [key, held] : found) {
        std::uint64_t serial = 0;
        const auto digits = key.substr(marks.size());
        if (std::from_chars(digits.data(), digits.data() + digits.size(), serial).ec == std::errc() && serial <= state->serial) below = true;
      }
      bool passed_over = false;
      if (!below || snapshot_text(bound, zone, state->applied) || snapshot_after(bound, zone, state->applied, &passed_over)) continue;
      write_snapshot(bound, zone, state->serial, state->registers, state->applied);
    } catch (const std::exception& error) {
      failed.push_back("cannot snapshot the zone " + zone + " past its damaged journal entry: " + error.what());
    }
  }
  return failed;
}

void Zones::settle_to(const Bound& bound, const std::string& zone, std::string head) {
  for (int round = 0; round < _tries; ++round) {
    const auto target = parse_entry_name(head);
    if (!target) throw std::runtime_error("the agreed serial of " + zone + " cannot be read: " + head);
    const auto base = served(zone);
    std::set<std::string> kept;
    if (base) kept.insert(base->applied);
    std::uint64_t started = base ? base->serial : 0;
    if (!base || target->serial > base->serial) {
      // Built whole, in memory, from the agreed serial back to the entry
      // applied or to a snapshot, and served only once built.
      auto built = build(bound, zone, head, base, &kept, &started, true);
      // After an entry (on the chain, so in `kept`), not a seeded snapshot.
      const bool due = kept.count(built.applied) && ((_journal.snapshot_entries > 0 && built.serial % _journal.snapshot_entries == 0) ||
                                                     (_journal.snapshot_octets > 0 && built.octets >= _journal.snapshot_octets));
      if (due) {
        // Every node that reaches it writes the same one: no node is needed.
        try {
          write_snapshot(bound, zone, built.serial, built.registers, built.applied);
          built.octets = 0;
          trim(bound, zone, built.applied);
        } catch (const std::exception& error) {
          if (_warn) _warn("cannot write the zone " + zone + "'s snapshot: " + error.what());
        }
      }
      std::lock_guard lock(_served_mutex);
      const auto found = _served.find(zone);
      if (found == _served.end() || found->second.serial < built.serial) _served.insert_or_assign(zone, std::move(built));
      _unbuilt.erase(zone);
    }

    // Swept: the entries from where the build started to the agreed serial
    // that are not on the chain. None below it (the chain under a snapshot is
    // kept for transfers and rebuilds), none above the agreed serial: its
    // change may land yet. Nor an entry without its part 0: a seed another
    // node is writing still, which its next seed or trim clears (Decision
    // 131); removed now, its part 0 would land on missing parts.
    std::vector<dagda::heads::RegisterOp> sweep;
    const std::uint64_t from = started;
    const auto after = from > 0 ? std::optional(padded(from - 1) + "~") : std::nullopt;
    const auto in_window = [&](const std::string& key) {
      const auto name = entry_of_key(zone, key);
      return !name || name->serial <= target->serial;
    };
    const auto listed = journal_from(bound, zone, after, in_window);
    std::set<std::string> whole;
    for (const auto& stored : listed)
      if (const auto name = entry_of_key(zone, stored.key); name && stored.key == entry_prefix(zone, *name) + padded(0, 6)) whole.insert(name->text());
    for (const auto& stored : listed)
      if (const auto name = entry_of_key(zone, stored.key); name && !kept.count(name->text()) && whole.count(name->text()))
        sweep.push_back(dagda::heads::RegisterOp::remove(stored.key));
    if (!sweep.empty()) {
      const auto swept = _store.commit(_space, std::move(sweep), wait(bound));
      if (!swept.mutation.finished && _warn) _warn("cannot sweep the zone " + zone + "'s journal: " + swept.mutation.why);
    }

    // On while the agreed serial moves, so what this node serves is the newest.
    const auto again = _journal.agreed->read(agreed_name(zone), wait(bound));
    if (!again.committed || !again.value || *again.value == head) return;
    const auto moved = parse_entry_name(*again.value);
    if (!moved || moved->serial <= target->serial) return;
    head = *again.value;
  }
}

Zones::Served Zones::build(const Bound& bound, const std::string& zone, const std::string& head, const std::optional<Served>& base, std::set<std::string>* kept,
                           std::uint64_t* started, bool write) {
  std::vector<std::pair<std::string, std::string>> chain;  // newest first
  std::set<std::uint64_t> passed;                          // serials of damaged snapshots passed over
  std::set<std::uint64_t> indexed;                         // serials a snapshot was written at
  const std::string index_of = snapshot_index_prefix + zone + "/";
  for (const auto& [key, held] : store_list(bound, index_of)) {
    std::uint64_t serial = 0;
    const auto digits = key.substr(index_of.size());
    if (std::from_chars(digits.data(), digits.data() + digits.size(), serial).ec == std::errc()) indexed.insert(serial);
  }
  std::optional<Served> start;
  std::optional<std::string> at = head;
  bool converged = false;
  while (!start) {
    if (!at) {
      start = Served{};  // seeded on nothing: a zone made under the journal
      break;
    }
    if (base && *at == base->applied) {
      start = base;
      break;
    }
    const auto name = parse_entry_name(*at);
    if (!name) throw std::runtime_error("a journal entry of " + zone + " names one that cannot be read: " + *at);
    if (indexed.count(name->serial)) {
      bool passed_over = false;
      if (const auto body = snapshot_after(bound, zone, *at, &passed_over)) {
        if (kept) kept->insert(*at);
        start = Served{*at, name->serial, parse_snapshot(*body).registers};
        break;
      }
      if (passed_over) passed.insert(name->serial);
    }
    if (const auto body = entry_text(bound, zone, *at)) {
      if (kept) kept->insert(*at);
      const auto prev = parse_entry(*body).prev;
      if (prev)
        if (const auto earlier = parse_entry_name(*prev); earlier && earlier->serial >= name->serial)
          throw std::runtime_error("the zone " + zone + "'s journal entry " + *at + " names one not before it: " + *prev);
      chain.emplace_back(*at, *body);
      at = prev;
      continue;
    }
    if (const auto body = snapshot_text(bound, zone, *at)) {
      start = Served{*at, name->serial, parse_snapshot(*body).registers};
      break;
    }
    // Written before its serial was agreed, so a peer holds it.
    if (converged) throw std::runtime_error("the zone " + zone + "'s journal entry " + *at + " is not here yet");
    converge(bound);
    converged = true;
  }
  Served state = std::move(*start);
  if (started) *started = state.serial;
  for (auto entry = chain.rbegin(); entry != chain.rend(); ++entry) {
    const auto passed_over = apply_in_memory(zone, state, entry->first, entry->second);
    if (write) _keeps_absent += passed_over;
    state.octets += entry->second.size();
    if (write && passed.count(state.serial)) {
      // Proved by the chain: written again under its name if it is the same.
      try {
        write_snapshot(bound, zone, state.serial, state.registers, state.applied);
      } catch (const std::exception& error) {
        if (_warn) _warn("cannot write the zone " + zone + "'s snapshot again: " + error.what());
      }
    }
  }
  return state;
}

std::optional<Zones::Served> Zones::build_newest(const Bound& bound, const std::string& zone) {
  std::set<std::pair<std::uint64_t, std::string>, std::greater<>> names;
  for (const auto& part : journal_from(bound, zone, std::nullopt, [](const std::string&) { return true; }))
    if (const auto name = entry_of_key(zone, part.key)) names.emplace(name->serial, name->text());
  for (const auto& [serial, name] : names) {
    try {
      Served built = build(bound, zone, name, std::nullopt, nullptr);
      built.proven = false;
      return built;
    } catch (const std::exception&) {
      // Not whole here, or damaged: the next newest.
    }
  }
  return std::nullopt;
}

bool Zones::on_chain(const Bound& bound, const std::string& zone, const std::string& head, const std::string& mine) {
  const auto ours = parse_entry_name(mine);
  if (!ours) return false;  // LCOV_EXCL_LINE: a change's own entry name always reads
  std::string at = head;
  bool converged = false;
  for (;;) {
    // Bounded as a whole, not only each read.
    if (bound.deadline && _journal.time && _journal.time->now() >= *bound.deadline)
      throw std::runtime_error("its deadline passed while the zone " + zone + "'s chain to " + head + " was read");
    if (at == mine) return true;
    const auto name = parse_entry_name(at);
    if (!name) throw std::runtime_error("a journal entry of " + zone + " names one that cannot be read: " + at);
    const auto body = entry_text(bound, zone, at);
    if (!body) {
      // A snapshot, or a seed's: what it holds may include it.
      if (snapshot_text(bound, zone, at)) throw std::runtime_error("the zone " + zone + "'s chain to " + head + " starts from a snapshot at " + at);
      // Written before its serial was agreed, so a peer holds it.
      if (converged) throw std::runtime_error("the zone " + zone + "'s journal entry " + at + " is not here yet");
      converge(bound);
      converged = true;
      continue;
    }
    // An entry below it, the chain passed by without it: it never took effect.
    if (name->serial < ours->serial) return false;
    const auto prev = parse_entry(*body).prev;
    // A seed: built from a chain that may hold it.
    if (!prev) throw std::runtime_error("the zone " + zone + "'s chain to " + head + " starts from a seed at " + at);
    if (const auto earlier = parse_entry_name(*prev); !earlier || earlier->serial >= name->serial)
      throw std::runtime_error("the zone " + zone + "'s journal entry " + at + " names one not before it: " + *prev);
    at = *prev;
  }
}

std::size_t Zones::apply_in_memory(const std::string& zone, Served& state, const std::string& name, const std::string& body) {
  using dagda::heads::RegisterOp;
  const auto named = parse_entry_name(name);
  const JournalEntry entry = parse_entry(body);
  const auto stamped = [&](dagda::store::Bytes value, std::optional<std::int64_t> expires) {
    dagda::heads::Register held;
    held.value = std::move(value);
    held.expires_ns = expires;
    held.stamp = named->serial;
    return held;
  };
  std::size_t passed_over = 0;
  for (const auto& op : entry.ops) {
    if (zone_of_key(op.key) != zone) continue;  // outside the zone: written to the store by the change's node
    if (op.kind == RegisterOp::Kind::put && entry.keep.contains(op.key)) {
      // Decision 122: the value and expiry change, the stamp stays. One gone
      // is not made again: a stamp is never minted for it.
      if (const auto held = state.registers.find(op.key); held != state.registers.end()) {
        held->second.value = op.value;
        held->second.expires_ns = op.expires_ns;
      } else {
        ++passed_over;
      }
    } else if (op.kind == RegisterOp::Kind::put)
      state.registers.insert_or_assign(op.key, stamped(op.value, op.expires_ns));
    else
      state.registers.erase(op.key);
  }
  const std::string key = zone_prefix + zone;
  if (entry.zone == JournalEntry::Zone::put)
    state.registers.insert_or_assign(key, stamped(bytes(entry.settings), std::nullopt));
  else if (entry.zone == JournalEntry::Zone::remove)
    state.registers.erase(key);
  else if (const auto found = state.registers.find(key); found != state.registers.end())
    found->second.stamp = named->serial;  // written again, so a change read before it is stale
  state.applied = name;
  state.serial = named->serial;
  return passed_over;
}

std::optional<std::string> Zones::snapshot_text(const Bound& bound, const std::string& zone, const std::string& name) {
  const auto named = parse_entry_name(name);
  if (!named) return std::nullopt;
  std::string body;
  for (const auto& [key, part] : store_list(bound, snapshot_key_prefix(zone, *named))) body += text(part.value);
  if (body.empty()) return std::nullopt;
  if (to_hex(_journal.sha256->digest(bytes(body))) != named->digest) {
    record_damage(zone, snapshot_key_prefix(zone, *named));
    throw Damaged("the zone " + zone + "'s snapshot " + name + " does not match its digest");
  }
  return body;
}

std::string Zones::write_snapshot(const Bound& bound, const std::string& zone, std::uint64_t serial,
                                  const std::map<std::string, dagda::heads::Register>& registers, const std::optional<std::string>& after) {
  const std::string body = snapshot_body(registers, after);
  const EntryName name{serial, to_hex(_journal.sha256->digest(bytes(body)))};
  bool rewrite = false;
  try {
    if (snapshot_text(bound, zone, name.text())) return name.text();
  } catch (const Damaged&) {
    rewrite = true;  // its content proved by the chain: written again
  }
  std::vector<dagda::heads::RegisterOp> parts;
  std::set<std::string> written_keys;
  for (std::size_t at = 0, part = 0; at < body.size(); at += entry_part_octets, ++part) {
    written_keys.insert(snapshot_key_prefix(zone, name) + padded(part, 6));
    parts.push_back(dagda::heads::RegisterOp::put(snapshot_key_prefix(zone, name) + padded(part, 6), bytes(body.substr(at, entry_part_octets))));
  }
  if (rewrite)
    for (const auto& [key, held] : store_list(bound, snapshot_key_prefix(zone, name)))
      if (!written_keys.count(key)) parts.push_back(dagda::heads::RegisterOp::remove(key));
  parts.push_back(dagda::heads::RegisterOp::put(snapshot_index_prefix + zone + "/" + padded(serial), bytes("1")));
  const auto written = _store.commit(_space, std::move(parts), wait(bound));
  if (!written.mutation.finished) throw OutcomeUnknown("cannot write the zone " + zone + "'s snapshot: " + written.mutation.why);
  if (rewrite) {
    std::lock_guard lock(_served_mutex);
    if (const auto found = _damaged.find(zone); found != _damaged.end()) {
      found->second.erase(snapshot_key_prefix(zone, name));
      if (found->second.empty()) _damaged.erase(found);
    }
  }
  return name.text();
}

std::optional<std::string> Zones::snapshot_after(const Bound& bound, const std::string& zone, const std::string& at, bool* passed_over) {
  const auto named = parse_entry_name(at);
  if (!named) return std::nullopt;
  const std::string prefix = snapshot_of(zone) + padded(named->serial) + "/";
  std::map<std::string, std::string> bodies;  // digest to body
  for (const auto& [key, part] : store_list(bound, prefix))
    if (const auto name = snapshot_of_key(zone, key)) bodies[name->digest] += text(part.value);
  for (const auto& [digest, body] : bodies) {
    const EntryName name{named->serial, digest};
    if (to_hex(_journal.sha256->digest(bytes(body))) != digest) {
      record_damage(zone, snapshot_key_prefix(zone, name));
      *passed_over = true;
      continue;
    }
    if (parse_snapshot(body).after == at) return body;
  }
  return std::nullopt;
}

void Zones::trim(const Bound& bound, const std::string& zone, const std::string& after) {
  if (!parse_entry_name(after)) return;
  // Down the chain from the newest snapshot's entry, the entries within the
  // floor's octets and depth are those IXFR answers from: the oldest version
  // it answers from is the serial of the first entry past them (or of a
  // damaged one, whose prev cannot be read). An entry holds what it writes,
  // not what it replaced, so that version is built from a snapshot at or
  // below it: the newest such is the floor. A chain that starts within the
  // floor is kept whole.
  std::uint64_t oldest = 0;
  std::uint64_t octets = 0;
  std::uint64_t depth = 0;
  std::optional<std::string> at = after;
  while (at) {
    const auto name = parse_entry_name(*at);
    if (!name) return;  // the seed, within the floor
    try {
      const auto body = entry_text(bound, zone, *at);
      if (!body) return;  // an entry gone below: nothing more to trim
      octets += body->size();
      if (octets > _journal.journal_octets || ++depth > _journal.journal_depth) {
        oldest = name->serial;
        break;
      }
      at = parse_entry(*body).prev;
    } catch (const Damaged&) {
      oldest = name->serial;
      break;
    }
  }
  if (!at) return;  // the chain's first entry, within the floor
  const std::string index_of = snapshot_index_prefix + zone + "/";
  std::uint64_t floor_serial = 0;
  for (const auto& [key, held] : store_list(bound, index_of)) {
    std::uint64_t serial = 0;
    const auto digits = key.substr(index_of.size());
    if (std::from_chars(digits.data(), digits.data() + digits.size(), serial).ec == std::errc() && serial <= oldest && serial > floor_serial &&
        !store_list(bound, snapshot_of(zone) + padded(serial) + "/").empty())
      floor_serial = serial;
  }
  if (floor_serial == 0) return;  // no snapshot to build the oldest version from
  std::vector<dagda::heads::RegisterOp> removed;
  const auto below = [&](const std::string& prefix) {
    for (const auto& [key, held] : store_list(bound, prefix)) {
      std::uint64_t serial = 0;
      const auto digits = key.substr(prefix.size(), 20);
      if (std::from_chars(digits.data(), digits.data() + digits.size(), serial).ec == std::errc() && serial < floor_serial)
        removed.push_back(dagda::heads::RegisterOp::remove(key));
    }
  };
  below(journal_of(zone));
  below(snapshot_of(zone));
  below(index_of);
  below(damage_prefix + zone + "/");
  if (removed.empty()) return;
  const auto swept = _store.commit(_space, std::move(removed), wait(bound));
  if (!swept.mutation.finished && _warn) _warn("cannot trim the zone " + zone + "'s journal: " + swept.mutation.why);
}

void Zones::record_damage(const std::string& zone, const std::string& key) {
  std::lock_guard lock(_served_mutex);
  _damaged[zone].insert(key);
}

std::map<std::string, std::set<std::string>> Zones::damaged() const {
  std::lock_guard lock(_served_mutex);
  return _damaged;
}

std::optional<std::string> Zones::entry_text(const Bound& bound, const std::string& zone, const std::string& name) {
  const auto named = parse_entry_name(name);
  if (!named) return std::nullopt;
  const auto parts = list(bound, entry_prefix(zone, *named));
  // A seed's part 0 is written last: without it the entry is not yet whole,
  // or never will be, and is not there to read.
  if (parts.empty() || parts.front().key != entry_prefix(zone, *named) + padded(0, 6)) return std::nullopt;
  std::string body;
  for (const auto& part : parts) body += part.value;
  if (body.empty()) return std::nullopt;
  if (to_hex(_journal.sha256->digest(bytes(body))) != named->digest) {
    record_damage(zone, entry_prefix(zone, *named));
    // Told to the cluster, so a node that built through it snapshots past it.
    const auto marked = _store.commit(_space, {dagda::heads::RegisterOp::put(damage_prefix + zone + "/" + padded(named->serial), bytes("1"))}, wait(bound));
    if (!marked.mutation.finished && _warn) _warn("cannot mark the zone " + zone + "'s damaged journal entry: " + marked.mutation.why);
    throw Damaged("the zone " + zone + "'s journal entry " + name + " does not match its digest");
  }
  return body;
}

std::vector<StoredRegister> Zones::journal_from(const Bound& bound, const std::string& zone, const std::optional<std::string>& after,
                                                const std::function<bool(const std::string&)>& more) {
  const std::string prefix = journal_of(zone);
  std::vector<StoredRegister> found;
  dannan::sched::Cursor<std::string> from;
  if (after) from.after = prefix + *after;
  while (true) {
    const auto listed = _store.list(_space, prefix, from, page_operations, wait(bound));
    if (!listed.finished) throw std::runtime_error("cannot read the zone " + zone + "'s journal: " + listed.why);
    for (const auto& [key, held] : listed.page.items) {
      if (!more(key)) return found;
      found.push_back({key, text(held.value), held.stamp, dannan::identity::to_string(held.node)});
    }
    if (listed.page.complete()) return found;
    from = listed.page.next;
  }
}

void Zones::materialise(const Bindings& bindings, dannan::contract::TimePoint now, std::chrono::milliseconds interval) {
  std::lock_guard pass(_materialise_mutex);
  // A stored resolution is wire version 2 with the stamp-keeping op, read
  // only by builds that advertise the journal: while any member does not, nothing is written.
  if (!journalled()) return;
  std::vector<std::string> zones;
  {
    std::lock_guard lock(_served_mutex);
    for (const auto& [zone, state] : _served)
      if (!state.applied.empty()) zones.push_back(zone);
  }
  const std::int64_t now_ns = _journal.wall ? static_cast<std::int64_t>(_journal.wall->unix_ms()) * 1000000 : 0;
  std::set<std::string> seen;
  for (const auto& zone : zones) {
    const auto read = served(zone);
    if (!read) continue;  // LCOV_EXCL_LINE
    const auto origin = dns::Name::from_text(zone);
    const std::string sets = set_prefix + zone + "/";
    std::map<std::string, Resolution> due;
    std::set<std::string> expired;
    for (const auto& [key, held] : read->registers) {
      if (!key.starts_with(sets)) continue;
      if (_journal.wall && held.expires_ns && *held.expires_ns <= now_ns) {
        expired.insert(key);
        continue;
      }
      const std::string rest = key.substr(sets.size());
      const auto slash = rest.rfind('/');
      if (slash == std::string::npos || !origin) continue;
      RecordSet set;
      try {
        set = decode_record_set(rest.substr(0, slash), type_part(rest.substr(slash + 1)), text(held.value));
      } catch (const std::exception&) {
        continue;  // the build drops it, and says so
      }
      // Only what a transfer carries: an internal set never is.
      if (set.internal || (set.nodes.empty() && !set.service)) continue;
      seen.insert(key);
      Resolution wanted{std::vector<std::string>{}, {}};
      try {
        if (set.service) {
          auto answer = service_answer(set, bindings);
          wanted = Resolution{std::move(answer.records), std::move(answer.hosts)};
        } else {
          std::vector<std::string> dangling;
          wanted.records = bound_addresses(set, bindings, dangling);
        }
      } catch (const std::invalid_argument&) {
        // Resolves to nothing: stored empty, left out of transfers.
      } catch (const std::exception& error) {  // LCOV_EXCL_LINE: resolution throws std::invalid_argument alone
        // Not thrown by resolution: the set is left as stored, and counted.
        ++_materialise_failures;                                                           // LCOV_EXCL_LINE
        if (_warn) _warn("the materialiser cannot resolve " + key + ": " + error.what());  // LCOV_EXCL_LINE
        continue;                                                                          // LCOV_EXCL_LINE
      }
      const Resolution stored{set.resolved, set.hosts};
      auto [tracked, fresh] = _tracked.try_emplace(key, Tracked{stored, now});
      Tracked& memory = tracked->second;
      if (!fresh && memory.stored != stored) {
        // Another write landed: held for an interval from when this node saw it.
        memory.before = memory.stored;
        memory.stored = stored;
        memory.since = now;
      }
      if (wanted == stored) {
        memory.candidate.reset();
        continue;
      }
      const bool agreed = memory.candidate == wanted;
      memory.candidate = wanted;
      if (!agreed) continue;
      if (stored.records && now - memory.since < interval) continue;
      due.emplace(key, std::move(wanted));
    }
    if (due.empty() && expired.empty()) continue;

    std::vector<std::string> written;
    std::uint64_t restored = 0;
    std::uint64_t removed = 0;
    std::uint64_t absent = 0;
    Made made = Made::no;
    try {
      // Bounded by the interval as well, every store and agreement call of the change with it,
      // so a stuck decision never holds the pass past the next.
      const auto deadline = std::min(deadline_from(now), now + interval);
      made = change(
          zone, "the materialised record sets of " + zone,
          [&](const std::optional<StoredRegister>& zone_register, const Bound&) -> std::optional<ZoneChange> {
            written.clear();
            restored = 0;
            removed = 0;
            absent = 0;
            const auto current = served(zone);
            if (!zone_register || !current) return std::nullopt;
            ZoneChange decided;
            for (const auto& key : expired) {
              const auto found = current->registers.find(key);
              if (found == current->registers.end() || !found->second.expires_ns || *found->second.expires_ns > now_ns) continue;
              decided.ops.push_back(dagda::heads::RegisterOp::remove(key));
              ++removed;
            }
            for (const auto& [key, wanted] : due) {
              // Only a set still as the pass read it: another write is weighed at the next pass.
              const auto found = current->registers.find(key);
              if (found == current->registers.end()) {
                // Gone by the decision (Decision 122): a kept stamp needs a register to keep it from.
                ++absent;
                continue;
              }
              if (found->second.value != read->registers.at(key).value) continue;
              const std::string rest = key.substr(sets.size());
              const auto slash = rest.rfind('/');
              RecordSet set = decode_record_set(rest.substr(0, slash), type_part(rest.substr(slash + 1)), text(found->second.value));
              set.resolved = wanted.records;
              set.hosts = wanted.hosts;
              // The register's stamp is kept (Decision 122): the conflict order between sets is what it was.
              decided.ops.push_back(dagda::heads::RegisterOp::put(key, bytes(stored_value(zone, set, writes_wire())), {}, found->second.expires_ns));
              decided.keep_stamp.insert(key);
              written.push_back(key);
              if (_tracked.at(key).before == wanted) ++restored;
            }
            if (decided.ops.empty()) {
              written.clear();
              restored = 0;
              removed = 0;
              return std::nullopt;
            }
            return decided;
          },
          deadline);
    } catch (const MayYetBeAgreed& error) {
      _materialised_absent += absent;
      ++_materialised_unknown;
      if (_warn) _warn("the materialiser's change to " + zone + " is not known: " + error.what());
      continue;
    } catch (const Landed& error) {
      // Made, by this node or another's identical change: counted as not known.
      _materialised_absent += absent;
      ++_materialised_unknown;
      if (_warn) _warn("the materialiser's change to " + zone + " was agreed, but: " + error.what());
      continue;
    } catch (const std::exception& error) {
      _materialised_absent += absent;
      if (_warn) _warn("the materialiser could not write " + zone + ": " + error.what());
      continue;
    }
    _materialised_absent += absent;
    // Nothing written, or another node's identical change found agreed: theirs to count, and the next pass sees it stored.
    if (made == Made::no) continue;
    if (made == Made::unknown) {
      ++_materialised_unknown;
      continue;
    }
    _materialised_writes += written.size();
    _materialised_restores += restored;
    _expired_removed += removed;
    for (const auto& key : written) {
      Tracked& memory = _tracked.at(key);
      memory.before = memory.stored;
      memory.stored = due.at(key);
      memory.since = now;
      memory.candidate.reset();
    }
  }
  // Forget the sets gone, or no longer dynamic.
  std::erase_if(_tracked, [&](const auto& entry) { return !seen.count(entry.first); });
}

void Zones::watch(boost::asio::any_io_executor executor, std::function<void()> moved) {
  unwatch();
  const auto watching = _store.watch(_space, std::move(executor), [moved = std::move(moved)](dagda::heads::HeadMoved) { moved(); });
  if (!watching.watching) throw std::runtime_error("cannot follow the zones: " + watching.why);
  _watch = watching.token;
}

void Zones::unwatch() {
  if (_watch) _store.unwatch(_space, *_watch);
  _watch.reset();
}

}  // namespace manannan::daemon
