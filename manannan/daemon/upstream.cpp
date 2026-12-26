//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/upstream.h"

#include <algorithm>
#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <utility>

#include "manannan/daemon/config.h"

namespace manannan::daemon {
namespace {

constexpr const char* target_prefix = "target/";
constexpr const char* record_prefix = "record/";
constexpr const char* removed_prefix = "removed/";
// Writes made again because what they were read from changed, at most.
constexpr int write_attempts = 8;
// Keys visited per page of a list.
constexpr std::size_t page_operations = 256;

dagda::store::Bytes bytes(const std::string& text) { return dagda::store::Bytes(text.begin(), text.end()); }
std::string text(const dagda::store::Bytes& bytes) { return std::string(bytes.begin(), bytes.end()); }

std::string emit(const YAML::Node& node) {
  YAML::Emitter out;
  out << node;
  return out.c_str();
}

// A node's content as text, alike for alike content whatever its style or
// its keys' order, so two records can be compared.
std::string canonical(const YAML::Node& node) {
  if (node.IsScalar()) return std::to_string(node.Scalar().size()) + ":" + node.Scalar();
  std::string text;
  if (node.IsSequence()) {
    text = "[";
    for (const auto& item : node) text += canonical(item) + ",";
    return text + "]";
  }
  if (node.IsMap()) {
    std::vector<std::pair<std::string, std::string>> entries;
    for (const auto& entry : node) entries.emplace_back(canonical(entry.first), canonical(entry.second));
    std::sort(entries.begin(), entries.end());
    text = "{";
    for (const auto& [key, value] : entries) text += key + "=" + value + ",";
    return text + "}";
  }
  return "~";
}

std::string flow(const YAML::Node& node) {
  YAML::Emitter out;
  out << YAML::Flow << node;
  return out.c_str();
}

YAML::Node parse(const std::string& what, const std::string& text) {
  try {
    return YAML::Load(text);
  } catch (const YAML::Exception& error) {
    throw std::runtime_error(what + " is not YAML: " + error.what());
  }
}

}  // namespace

std::string encode_target(const Target& target) {
  YAML::Node document(YAML::NodeType::Map);
  document["settings"] = target.settings.IsMap() ? YAML::Clone(target.settings) : YAML::Node(YAML::NodeType::Map);
  YAML::Node records(YAML::NodeType::Sequence);
  for (const auto& bound : target.records) {
    YAML::Node entry(YAML::NodeType::Map);
    entry["node"] = bound.node;
    entry["record"] = YAML::Clone(bound.record);
    records.push_back(entry);
  }
  document["records"] = records;
  YAML::Node secrets(YAML::NodeType::Sequence);
  for (const auto& key : target.secrets) secrets.push_back(key);
  document["secrets"] = secrets;
  return emit(document);
}

Target decode_target(const std::string& plugin, const std::string& text) {
  const auto what = "the upstream target " + plugin;
  const auto document = parse(what, text);
  if (!document.IsMap()) throw std::runtime_error(what + " is not a map");
  Target target{plugin, YAML::Node(YAML::NodeType::Map), {}, {}};
  if (const auto settings = document["settings"]) {
    if (!settings.IsMap()) throw std::runtime_error(what + ": settings is not a map");
    target.settings = YAML::Clone(settings);
  }
  if (const auto records = document["records"]) {
    if (!records.IsSequence()) throw std::runtime_error(what + ": records is not a list");
    for (const auto& entry : records) {
      if (!entry.IsMap() || !entry["node"] || !entry["node"].IsScalar() || !entry["record"])
        throw std::runtime_error(what + ": a record is not a map of node and record");
      target.records.push_back({entry["node"].as<std::string>(), YAML::Clone(entry["record"])});
    }
  }
  if (const auto secrets = document["secrets"]) {
    if (!secrets.IsSequence()) throw std::runtime_error(what + ": secrets is not a list");
    for (const auto& key : secrets) {
      if (!key.IsScalar()) throw std::runtime_error(what + ": a secret's key is not text");
      target.secrets.push_back(key.as<std::string>());
    }
  }
  return target;
}

std::string encode_addresses(const NodeAddresses& addresses) {
  YAML::Node document(YAML::NodeType::Map);
  document["ipv4"] = addresses.ipv4;
  document["ipv6"] = addresses.ipv6;
  document["observed_ns"] = addresses.observed_ns;
  return emit(document);
}

NodeAddresses decode_addresses(const std::string& text) {
  const auto document = parse("a node's addresses", text);
  if (!document.IsMap()) throw std::runtime_error("a node's addresses are not a map");
  return {document["ipv4"].as<std::string>(""), document["ipv6"].as<std::string>(""), document["observed_ns"].as<std::int64_t>(0)};
}

std::vector<std::string> secret_keys(SettingsSchema schema) {
  std::vector<std::string> keys;
  for (const auto& setting : schema)
    if (setting.kind == SettingKind::secret) keys.emplace_back(setting.key);
  return keys;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

YAML::Node without_secrets(const YAML::Node& block, const std::vector<std::string>& secrets) {
  auto stripped = YAML::Clone(block);
  const auto strip = [&](YAML::Node map) {
    for (const auto& key : secrets) {
      // A dotted key names a nested one: walk to its map, then remove the leaf.
      auto parent = map;
      std::string rest = key;
      bool found = true;
      for (auto dot = rest.find('.'); dot != std::string::npos; dot = rest.find('.')) {
        const auto part = rest.substr(0, dot);
        if (!parent.IsMap() || !parent[part].IsMap()) {
          found = false;
          break;
        }
        parent.reset(parent[part]);
        rest = rest.substr(dot + 1);
      }
      if (found && parent.IsMap()) parent.remove(rest);
    }
  };
  if (!stripped.IsMap()) return stripped;
  strip(stripped);
  if (stripped["records"].IsSequence())
    for (auto record : stripped["records"])
      if (record.IsMap()) strip(record);
  return stripped;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc; nothing here throws on a map

Target found_target(const std::string& plugin, const YAML::Node& block, const std::vector<std::string>& secrets, const std::string& node) {
  Target target{plugin, YAML::Node(YAML::NodeType::Map), {}, secrets};
  if (!block.IsMap()) return target;
  target.settings = without_secrets(block, secrets);
  target.settings.remove("records");
  if (block["records"].IsSequence())
    for (const auto& record : without_secrets(block, secrets)["records"]) target.records.push_back({node, YAML::Clone(record)});
  return target;
}

std::string encode_record(const BoundRecord& record) {
  YAML::Node document(YAML::NodeType::Map);
  document["node"] = record.node;
  document["record"] = YAML::Clone(record.record);
  return emit(document);
}

BoundRecord decode_record(const std::string& text) {
  const auto document = parse("an upstream record", text);
  if (!document.IsMap() || !document["node"] || !document["node"].IsScalar() || !document["record"])
    throw std::runtime_error("an upstream record is not a map of node and record");
  return {document["node"].as<std::string>(), YAML::Clone(document["record"])};
}

std::string record_key(const dannan::crypto::Hash& sha256, const std::string& plugin, const YAML::Node& record) {
  const auto shape = canonical(record);
  const auto digest = sha256.digest({reinterpret_cast<const std::uint8_t*>(shape.data()), shape.size()});
  static constexpr char hex[] = "0123456789abcdef";
  std::string key = std::string(record_prefix) + plugin + "/";
  for (const auto byte : digest) {
    key += hex[byte >> 4];
    key += hex[byte & 0x0f];
  }
  return key;
}

YAML::Node document_for(const Target& target, const std::string& node, const YAML::Node& local) {
  auto document = YAML::Clone(local);
  if (!document.IsMap()) document = YAML::Node(YAML::NodeType::Map);
  YAML::Node block = target.settings.IsMap() ? YAML::Clone(target.settings) : YAML::Node(YAML::NodeType::Map);
  const auto own = local.IsMap() && local["registry"].IsMap() ? local["registry"][target.plugin] : YAML::Node();
  if (own.IsMap()) merge_into(block, own);
  // The records are the store's: the node's own list only lends a record its secrets.
  std::vector<std::pair<std::string, YAML::Node>> own_records;
  if (own.IsMap() && own["records"].IsSequence()) {
    YAML::Node holder(YAML::NodeType::Map);
    for (const auto& record : own["records"]) {
      holder["records"] = YAML::Node(YAML::NodeType::Sequence);
      holder["records"].push_back(YAML::Clone(record));
      own_records.emplace_back(canonical(without_secrets(holder, target.secrets)["records"][0]), record);
    }
  }
  YAML::Node records(YAML::NodeType::Sequence);
  for (const auto& bound : target.records) {
    if (bound.node != node) continue;
    const auto shape = canonical(bound.record);
    const auto lent = std::find_if(own_records.begin(), own_records.end(), [&](const auto& entry) { return entry.first == shape; });
    records.push_back(YAML::Clone(lent != own_records.end() ? lent->second : bound.record));
  }
  block["records"] = records;
  if (!document["registry"].IsMap()) document["registry"] = YAML::Node(YAML::NodeType::Map);
  document["registry"][target.plugin] = block;
  return document;
}

Upstream::Upstream(Store& store, const dannan::crypto::Hash& sha256, std::function<Majority()> majority, std::chrono::milliseconds deadline)
    : _store(store), _sha256(sha256), _majority(std::move(majority)), _deadline(deadline) {}

Upstream::~Upstream() {
  unwatch();
  unwatch_nodes();
}

void Upstream::open() {
  for (const auto& [space, id] : {std::pair{spaces::upstream, &_upstream}, std::pair{spaces::nodes, &_nodes}}) {
    const auto opened = _store.open(space, _deadline);
    if (!opened.opened) throw std::runtime_error(std::string("cannot open ") + space.name + ": " + opened.why);
    *id = opened.space;
    converge(*id, space.name);
  }
}

void Upstream::converge(const dagda::heads::SpaceId& space, const char* name) {
  const auto read = _store.read_head(space, dagda::HeadRead::converged, _deadline);
  if (!read.finished) throw std::runtime_error(std::string("cannot read ") + name + ": " + read.why);
}

// Every live register under a prefix of the upstream space, in key order.
std::vector<std::pair<std::string, std::string>> Upstream::list(const std::string& prefix) {
  std::vector<std::pair<std::string, std::string>> found;
  dannan::sched::Cursor<std::string> from;
  while (true) {
    const auto listed = _store.list(_upstream, prefix, from, page_operations, _deadline);
    if (!listed.finished) throw std::runtime_error(std::string("cannot read the upstream targets: ") + listed.why);
    for (const auto& [key, held] : listed.page.items) found.emplace_back(key, text(held.value));
    if (listed.page.complete()) return found;
    from = listed.page.next;
  }
}

std::vector<Target> Upstream::targets() {
  converge(_upstream, upstream_space);
  std::map<std::string, Target> found;
  for (const auto& [key, value] : list(target_prefix)) {
    const auto plugin = key.substr(std::char_traits<char>::length(target_prefix));
    found[plugin] = decode_target(plugin, value);
  }
  // A record whose target has no settings yet (its write not here yet) still counts, with none.
  for (const auto& [key, value] : list(record_prefix)) {
    const auto rest = key.substr(std::char_traits<char>::length(record_prefix));
    const auto plugin = rest.substr(0, rest.find('/'));
    auto& target = found.try_emplace(plugin, Target{plugin, YAML::Node(YAML::NodeType::Map), {}, {}}).first->second;
    target.records.push_back(decode_record(value));
  }
  std::vector<Target> targets;
  for (auto& [plugin, target] : found) targets.push_back(std::move(target));
  return targets;
}

void Upstream::put(const Target& target) {
  require_majority(_majority(), "the write of the upstream target " + target.plugin);
  converge(_upstream, upstream_space);
  std::vector<dagda::heads::RegisterOp> ops;
  ops.push_back(dagda::heads::RegisterOp::put(target_prefix + target.plugin, bytes(encode_target({target.plugin, target.settings, {}, target.secrets}))));
  std::set<std::string> kept;
  for (const auto& record : target.records) {
    const auto key = record_key(_sha256, target.plugin, record.record);
    kept.insert(key);
    ops.push_back(dagda::heads::RegisterOp::put(key, bytes(encode_record(record))));
  }
  for (const auto& [key, value] : list(record_prefix + target.plugin + "/"))
    if (!kept.contains(key)) ops.push_back(dagda::heads::RegisterOp::remove(key));
  const auto written = _store.commit(_upstream, std::move(ops), _deadline);
  if (!written.mutation.finished) throw OutcomeUnknown("cannot write the upstream target " + target.plugin + ": " + written.mutation.why);
}

void Upstream::remove(const std::string& plugin) {
  require_majority(_majority(), "the removal of the upstream target " + plugin);
  converge(_upstream, upstream_space);
  std::vector<dagda::heads::RegisterOp> ops{dagda::heads::RegisterOp::remove(target_prefix + plugin)};
  for (const auto& [key, value] : list(record_prefix + plugin + "/")) ops.push_back(dagda::heads::RegisterOp::remove(key));
  const auto written = _store.commit(_upstream, std::move(ops), _deadline);
  if (!written.mutation.finished) throw OutcomeUnknown("cannot remove the upstream target " + plugin + ": " + written.mutation.why);
}

std::vector<Imported> Upstream::import(const std::string& node, const std::vector<Target>& own) {
  const auto read = [&](const std::string& key) {
    auto held = _store.get(_upstream, key, _deadline);
    if (!held.finished) throw std::runtime_error("cannot read the upstream targets: " + held.why);
    return held;
  };  // LCOV_EXCL_LINE: converge() fails first on a space that cannot be read
  for (int attempt = 0; attempt < write_attempts; ++attempt) {
    converge(_upstream, upstream_space);
    std::vector<dagda::heads::RegisterOp> ops;
    std::vector<Imported> report;
    for (const auto& mine : own) {
      // A plugin new to the store brings its settings; one there keeps the cluster's, and gains any secret key it lacked.
      const auto key = target_prefix + mine.plugin;
      const auto there = read(key);
      if (!there.value) {
        ops.push_back(dagda::heads::RegisterOp::put(key, bytes(encode_target({mine.plugin, mine.settings, {}, mine.secrets})), {}, {},
                                                    dagda::heads::RegisterExpect::absent()));
      } else {
        auto target = decode_target(mine.plugin, text(there.value->value));
        bool added = false;
        for (const auto& secret : mine.secrets)
          if (std::find(target.secrets.begin(), target.secrets.end(), secret) == target.secrets.end()) {
            target.secrets.push_back(secret);
            added = true;
          }
        if (added)
          ops.push_back(dagda::heads::RegisterOp::put(key, bytes(encode_target(target)), {}, {}, dagda::heads::RegisterExpect::at(there.value->version())));
      }
      // The store's records are the API's alone to add (Decision 148): one the configuration lists only lends its secrets.
      Imported result{mine.plugin, {}};
      for (const auto& record : mine.records) {
        const auto held = read(record_key(_sha256, mine.plugin, record.record));
        if (!held.value || decode_record(text(held.value->value)).node != node) result.ignored.push_back(flow(record.record));
      }
      report.push_back(std::move(result));
    }
    if (ops.empty()) return report;
    require_majority(_majority(), "this node's import of its registries");
    const auto written = _store.commit(_upstream, std::move(ops), _deadline);
    if (written.mutation.finished) return report;
    if (!written.conflict) throw OutcomeUnknown("cannot import this node's registries: " + written.mutation.why);
    // A key changed since it was read here: read again.
  }
  throw std::runtime_error("cannot import this node's registries: the upstream targets kept changing");  // LCOV_EXCL_LINE
}

std::string encode_tombstone(const Tombstone& tombstone) {
  YAML::Node document(YAML::NodeType::Map);
  document["node"] = tombstone.node;
  document["record"] = YAML::Clone(tombstone.record);
  document["owed"] = tombstone.owed;
  document["outcome"] = tombstone.outcome;
  document["evidence"] = tombstone.evidence;
  return emit(document);
}

Tombstone decode_tombstone(const std::string& plugin, const std::string& digest, const std::string& text) {
  const auto what = "the removal of " + plugin + "/" + digest;
  const auto document = parse(what, text);
  if (!document.IsMap() || !document["node"] || !document["node"].IsScalar() || !document["record"])
    throw std::runtime_error(what + " is not a map of node and record");
  Tombstone tombstone{plugin, digest, document["node"].as<std::string>(), YAML::Clone(document["record"]), true, {}, {}};
  try {
    if (const auto owed = document["owed"]) tombstone.owed = owed.as<bool>();
    if (const auto outcome = document["outcome"]) tombstone.outcome = outcome.as<std::string>();
    if (const auto evidence = document["evidence"]) tombstone.evidence = evidence.as<std::string>();
  } catch (const YAML::Exception& error) {
    throw std::runtime_error(what + ": " + error.what());
  }
  return tombstone;
}

namespace {
// A record's plugin and digest from its key's rest, "<plugin>/<digest>".
std::pair<std::string, std::string> named(const std::string& rest) {
  const auto slash = rest.find('/');
  return {rest.substr(0, slash), slash == std::string::npos ? std::string() : rest.substr(slash + 1)};
}

const char* outcome_name(Removal::Outcome outcome) {
  switch (outcome) {
    case Removal::Outcome::removed:
      return "removed";
    case Removal::Outcome::differs:
      return "differs";
    case Removal::Outcome::absent:
      break;
  }
  return "absent";
}
}  // namespace

std::vector<ListedRecord> Upstream::records() {
  converge(_upstream, upstream_space);
  std::vector<ListedRecord> found;
  for (const auto& [key, value] : list(record_prefix)) {
    auto [plugin, digest] = named(key.substr(std::char_traits<char>::length(record_prefix)));
    found.push_back({std::move(plugin), std::move(digest), decode_record(value)});
  }
  return found;
}

std::vector<Tombstone> Upstream::removals() {
  converge(_upstream, upstream_space);
  std::vector<Tombstone> found;
  for (const auto& [key, value] : list(removed_prefix)) {
    const auto [plugin, digest] = named(key.substr(std::char_traits<char>::length(removed_prefix)));
    found.push_back(decode_tombstone(plugin, digest, value));
  }
  return found;
}

namespace {
bool hex_of(const std::string& text, std::size_t size) {
  return text.size() == size && std::all_of(text.begin(), text.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

void check_plugin(const std::string& plugin) {
  const auto plugin_char = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'; };
  if (plugin.empty() || plugin.size() > 64 || !std::all_of(plugin.begin(), plugin.end(), plugin_char))
    throw std::invalid_argument("a registry's name is lowercase letters, digits and underscores");
}
}  // namespace

bool Upstream::remove_record(const std::string& plugin, const std::string& digest) {
  check_plugin(plugin);
  if (!hex_of(digest, 64)) throw std::invalid_argument("a record's digest is 64 lowercase hex digits");
  const auto key = record_prefix + plugin + "/" + digest;
  for (int attempt = 0; attempt < write_attempts; ++attempt) {
    converge(_upstream, upstream_space);
    const auto held = _store.get(_upstream, key, _deadline);
    if (!held.finished) throw std::runtime_error("cannot read the upstream record: " + held.why);
    if (!held.value) return false;
    const auto bound = decode_record(text(held.value->value));
    std::vector<dagda::heads::RegisterOp> ops;
    ops.push_back(dagda::heads::RegisterOp::remove(key, dagda::heads::RegisterExpect::at(held.value->version())));
    ops.push_back(dagda::heads::RegisterOp::put(removed_prefix + plugin + "/" + digest,
                                                bytes(encode_tombstone({plugin, digest, bound.node, bound.record, true, {}, {}}))));
    require_majority(_majority(), "the removal of the upstream record " + plugin + "/" + digest);
    const auto written = _store.commit(_upstream, std::move(ops), _deadline);
    if (written.mutation.finished) return true;
    if (!written.conflict) throw OutcomeUnknown("cannot remove the upstream record: " + written.mutation.why);
    // The record changed since it was read here: read again.
  }
  throw std::runtime_error("cannot remove the upstream record: it kept changing");  // LCOV_EXCL_LINE
}

SettingsPut Upstream::put_settings(const std::string& plugin, const YAML::Node& settings, const std::vector<std::string>& secrets) {
  check_plugin(plugin);
  if (!settings.IsMap()) throw std::invalid_argument("settings must be a mapping");
  if (settings["records"]) throw std::invalid_argument("settings: records are added one by one, each bound to its node");
  if (canonical(without_secrets(settings, secrets)) != canonical(settings))
    throw std::invalid_argument("settings: a secret is set in each node's configuration, not through the store");
  const auto key = target_prefix + plugin;
  for (int attempt = 0; attempt < write_attempts; ++attempt) {
    converge(_upstream, upstream_space);
    const auto held = _store.get(_upstream, key, _deadline);
    if (!held.finished) throw std::runtime_error("cannot read the upstream target " + plugin + ": " + held.why);
    Target target{plugin, YAML::Clone(settings), {}, secrets};
    auto expected = dagda::heads::RegisterExpect::absent();
    if (held.value) {
      const auto there = decode_target(plugin, text(held.value->value));
      // A secret key a newer node knows of is kept.
      for (const auto& secret : there.secrets)
        if (std::find(target.secrets.begin(), target.secrets.end(), secret) == target.secrets.end()) target.secrets.push_back(secret);
      if (canonical(there.settings) == canonical(settings) && there.secrets.size() == target.secrets.size()) return SettingsPut::kept;
      expected = dagda::heads::RegisterExpect::at(held.value->version());
    }
    require_majority(_majority(), "the settings of the registry " + plugin);
    const auto written = _store.commit(_upstream, {dagda::heads::RegisterOp::put(key, bytes(encode_target(target)), {}, {}, expected)}, _deadline);
    if (written.mutation.finished) return held.value ? SettingsPut::replaced : SettingsPut::founded;
    if (!written.conflict) throw OutcomeUnknown("cannot write the upstream target " + plugin + ": " + written.mutation.why);
    // The settings changed since they were read here: read again.
  }
  throw std::runtime_error("cannot write the upstream target " + plugin + ": it kept changing");  // LCOV_EXCL_LINE
}

RegistryRemoval Upstream::remove_registry(const std::string& plugin) {
  check_plugin(plugin);
  const auto key = target_prefix + plugin;
  for (int attempt = 0; attempt < write_attempts; ++attempt) {
    converge(_upstream, upstream_space);
    if (!list(record_prefix + plugin + "/").empty()) return RegistryRemoval::has_records;
    const auto held = _store.get(_upstream, key, _deadline);
    if (!held.finished) throw std::runtime_error("cannot read the upstream target " + plugin + ": " + held.why);
    if (!held.value) return RegistryRemoval::absent;
    require_majority(_majority(), "the removal of the registry " + plugin);
    const auto written = _store.commit(_upstream, {dagda::heads::RegisterOp::remove(key, dagda::heads::RegisterExpect::at(held.value->version()))}, _deadline);
    if (written.mutation.finished) return RegistryRemoval::removed;
    if (!written.conflict) throw OutcomeUnknown("cannot remove the upstream target " + plugin + ": " + written.mutation.why);
    // The settings changed since they were read here: read again.
  }
  throw std::runtime_error("cannot remove the upstream target " + plugin + ": it kept changing");  // LCOV_EXCL_LINE
}

AddedRecord Upstream::add_record(const std::string& plugin, const std::string& node, const YAML::Node& record) {
  check_plugin(plugin);
  if (!hex_of(node, 32)) throw std::invalid_argument("a node is named by its 32-digit lowercase hex id");
  if (!record.IsMap()) throw std::invalid_argument("record must be a mapping");
  const auto key = record_key(_sha256, plugin, record);
  const auto digest = key.substr(key.rfind('/') + 1);
  const auto removal = removed_prefix + plugin + "/" + digest;
  const auto read = [&](const std::string& at) {
    auto held = _store.get(_upstream, at, _deadline);
    if (!held.finished) throw std::runtime_error("cannot read the upstream record: " + held.why);
    return held;
  };
  for (int attempt = 0; attempt < write_attempts; ++attempt) {
    converge(_upstream, upstream_space);
    const auto target = read(target_prefix + plugin);
    if (!target.value) throw NoRegistry("no registry " + plugin + " in the store");
    for (const auto& secret : decode_target(plugin, text(target.value->value)).secrets)
      if (record[secret]) throw std::invalid_argument("record: " + secret + " is set in each node's configuration, not through the store");
    if (const auto held = read(key); held.value) {
      const auto holder = decode_record(text(held.value->value)).node;
      if (holder == node) return {digest, false, false};
      throw RecordBound("the record is bound to the node " + holder, holder);
    }
    const auto tombstone = read(removal);
    std::vector<dagda::heads::RegisterOp> ops;
    ops.push_back(dagda::heads::RegisterOp::put(key, bytes(encode_record({node, YAML::Clone(record)})), {}, {}, dagda::heads::RegisterExpect::absent()));
    if (tombstone.value) ops.push_back(dagda::heads::RegisterOp::remove(removal, dagda::heads::RegisterExpect::at(tombstone.value->version())));
    require_majority(_majority(), "the addition of an upstream record of " + plugin);
    const auto written = _store.commit(_upstream, std::move(ops), _deadline);
    if (written.mutation.finished) return {digest, true, tombstone.value.has_value()};
    if (!written.conflict) throw OutcomeUnknown("cannot add the upstream record: " + written.mutation.why);
    // The record or its removal changed since it was read here: read again.
  }
  throw std::runtime_error("cannot add the upstream record: it kept changing");  // LCOV_EXCL_LINE
}

std::size_t Upstream::settle(const std::string& node, const Remover& remover) {
  std::size_t settled = 0;
  std::map<std::string, Target> targets;
  for (auto& target : this->targets()) targets.emplace(target.plugin, std::move(target));
  for (const auto& [key, value] : list(removed_prefix)) {
    const auto [plugin, digest] = named(key.substr(std::char_traits<char>::length(removed_prefix)));
    const auto listed = decode_tombstone(plugin, digest, value);
    // Only the bound node settles its own, never another's, gone or not.
    if (!listed.owed || listed.node != node) continue;
    const auto held = _store.get(_upstream, key, _deadline);
    if (!held.finished) throw std::runtime_error("cannot read the removal of " + plugin + "/" + digest + ": " + held.why);
    if (!held.value) continue;  // LCOV_EXCL_LINE: a removal is never removed
    auto tombstone = decode_tombstone(plugin, digest, text(held.value->value));
    if (!tombstone.owed) continue;  // LCOV_EXCL_LINE: cleared between the list and the read
    const auto found = targets.find(plugin);
    Target one{plugin, YAML::Node(YAML::NodeType::Map), {}, {}};
    if (found != targets.end()) one = {plugin, found->second.settings, {}, found->second.secrets};
    one.records.push_back({node, tombstone.record});
    // Not deleted at the registry while its outcome cannot be recorded.
    require_majority(_majority(), "the settling of the removed record " + plugin + "/" + digest);
    const auto maintained = addresses(tombstone.node).value_or(NodeAddresses{});
    bool done = false;
    try {
      const auto answer = remover(one, maintained);
      tombstone.owed = false;
      tombstone.outcome = outcome_name(answer.outcome);
      tombstone.evidence = answer.answer;
      done = true;
    } catch (const std::exception& error) {
      if (tombstone.outcome == "failed" && tombstone.evidence == error.what()) continue;
      tombstone.outcome = "failed";
      tombstone.evidence = error.what();
    }
    const auto written = _store.commit(
        _upstream, {dagda::heads::RegisterOp::put(key, bytes(encode_tombstone(tombstone)), {}, {}, dagda::heads::RegisterExpect::at(held.value->version()))},
        _deadline);
    // Another node's word since: theirs stands.
    if (!written.mutation.finished && !written.conflict)
      throw OutcomeUnknown("cannot record the removal of " + plugin + "/" + digest + ": " + written.mutation.why);
    if (written.mutation.finished && done) ++settled;
  }
  return settled;
}

void Upstream::record(const std::string& node, const NodeAddresses& addresses) {
  const auto written = _store.commit(_nodes, {dagda::heads::RegisterOp::put(node, bytes(encode_addresses(addresses)))}, _deadline);
  if (!written.mutation.finished) throw OutcomeUnknown("cannot record the node's addresses: " + written.mutation.why);
}

std::optional<NodeAddresses> Upstream::addresses(const std::string& node) {
  converge(_nodes, nodes_space);
  const auto read = _store.get(_nodes, node, _deadline);
  if (!read.finished) throw std::runtime_error("cannot read the node's addresses: " + read.why);
  if (!read.value) return std::nullopt;
  return decode_addresses(text(read.value->value));
}

std::map<std::string, NodeAddresses> Upstream::all_addresses() {
  // The cluster's newest when it comes within seconds; otherwise this node's own.
  (void)_store.read_head(_nodes, dagda::HeadRead::converged, std::min(_deadline, std::chrono::milliseconds(5000)));
  std::map<std::string, NodeAddresses> found;
  dannan::sched::Cursor<std::string> from;
  while (true) {
    const auto listed = _store.list(_nodes, "", from, page_operations, _deadline);
    if (!listed.finished) throw std::runtime_error("cannot read the nodes' addresses: " + listed.why);
    for (const auto& [key, held] : listed.page.items) {
      try {
        found[key] = decode_addresses(text(held.value));
      } catch (const std::exception&) {
        // A node whose record cannot be read has no address to give.
      }
    }
    if (listed.page.complete()) return found;
    from = listed.page.next;
  }
}

void Upstream::watch_nodes(boost::asio::any_io_executor executor, std::function<void()> moved) {
  unwatch_nodes();
  const auto watching = _store.watch(_nodes, std::move(executor), [moved = std::move(moved)](dagda::heads::HeadMoved) { moved(); });
  if (!watching.watching) throw std::runtime_error("cannot follow the nodes' addresses: " + watching.why);
  _nodes_watch = watching.token;
}

void Upstream::unwatch_nodes() {
  if (_nodes_watch) _store.unwatch(_nodes, *_nodes_watch);
  _nodes_watch.reset();
}

void Upstream::watch(boost::asio::any_io_executor executor, std::function<void()> moved) {
  unwatch();
  const auto watching = _store.watch(_upstream, std::move(executor), [moved = std::move(moved)](dagda::heads::HeadMoved) { moved(); });
  if (!watching.watching) throw std::runtime_error("cannot follow the upstream targets: " + watching.why);
  _watch = watching.token;
}

void Upstream::unwatch() {
  if (_watch) _store.unwatch(_upstream, *_watch);
  _watch.reset();
}

}  // namespace manannan::daemon
