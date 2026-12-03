//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/upstream.h"

#include <openssl/sha.h>

#include <algorithm>
#include <map>
#include <set>
#include <stdexcept>
#include <utility>

#include "manannan/daemon/config.h"

namespace manannan::daemon {
namespace {

constexpr const char* target_prefix = "target/";
constexpr const char* imported_prefix = "imported/";
constexpr const char* record_prefix = "record/";
// Imports made again because the targets changed under them, at most.
constexpr int import_attempts = 8;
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

std::vector<std::string> secret_keys(const PluginDescriptor& descriptor) {
  std::vector<std::string> keys;
  for (std::size_t index = 0; index < descriptor.setting_count; ++index)
    if (descriptor.settings[index].kind == SettingKind::secret) keys.emplace_back(descriptor.settings[index].key);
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

std::string record_key(const std::string& plugin, const YAML::Node& record) {
  const auto shape = canonical(record);
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char*>(shape.data()), shape.size(), digest);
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

Upstream::Upstream(dagda::Context& store, std::chrono::milliseconds deadline) : _store(store), _deadline(deadline) {}

Upstream::~Upstream() {
  unwatch();
  unwatch_nodes();
}

void Upstream::open() {
  auto& registers = _store.registers();
  for (auto [name, space] : {std::pair{upstream_space, &_upstream}, std::pair{nodes_space, &_nodes}}) {
    const auto opened = registers.open(name, dagda::Context::Registers::defaults(), _deadline);
    if (!opened.opened) throw std::runtime_error(std::string("cannot open ") + name + ": " + opened.why);
    *space = opened.space;
    converge(*space, name);
  }
}

void Upstream::converge(const dagda::heads::SpaceId& space, const char* name) {
  const auto read = _store.heads().read(space, dagda::HeadRead::converged, _deadline);
  if (!read.finished) throw std::runtime_error(std::string("cannot read ") + name + ": " + read.why);
}

// Every live register under a prefix of the upstream space, in key order.
std::vector<std::pair<std::string, std::string>> Upstream::list(const std::string& prefix) {
  std::vector<std::pair<std::string, std::string>> found;
  dannan::sched::Cursor<std::string> from;
  while (true) {
    const auto listed = _store.registers().list(_upstream, prefix, from, page_operations, _deadline);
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
  converge(_upstream, upstream_space);
  std::vector<dagda::heads::RegisterOp> ops;
  ops.push_back(dagda::heads::RegisterOp::put(target_prefix + target.plugin, bytes(encode_target({target.plugin, target.settings, {}, target.secrets}))));
  std::set<std::string> kept;
  for (const auto& record : target.records) {
    const auto key = record_key(target.plugin, record.record);
    kept.insert(key);
    ops.push_back(dagda::heads::RegisterOp::put(key, bytes(encode_record(record))));
  }
  for (const auto& [key, value] : list(record_prefix + target.plugin + "/"))
    if (!kept.contains(key)) ops.push_back(dagda::heads::RegisterOp::remove(key));
  const auto written = _store.registers().commit(_upstream, std::move(ops), _deadline);
  if (!written.mutation.finished) throw std::runtime_error("cannot write the upstream target " + target.plugin + ": " + written.mutation.why);
}

void Upstream::remove(const std::string& plugin) {
  converge(_upstream, upstream_space);
  std::vector<dagda::heads::RegisterOp> ops{dagda::heads::RegisterOp::remove(target_prefix + plugin)};
  for (const auto& [key, value] : list(record_prefix + plugin + "/")) ops.push_back(dagda::heads::RegisterOp::remove(key));
  const auto written = _store.registers().commit(_upstream, std::move(ops), _deadline);
  if (!written.mutation.finished) throw std::runtime_error("cannot remove the upstream target " + plugin + ": " + written.mutation.why);
}

bool Upstream::imported(const std::string& node) {
  converge(_upstream, upstream_space);
  const auto read = _store.registers().get(_upstream, imported_prefix + node, _deadline);
  if (!read.finished) throw std::runtime_error("cannot read whether this node has imported: " + read.why);
  return read.value.has_value();
}

std::vector<Imported> Upstream::import(const std::string& node, const std::vector<Target>& own) {
  auto& registers = _store.registers();
  const auto read = [&](const std::string& key) {
    auto held = registers.get(_upstream, key, _deadline);
    if (!held.finished) throw std::runtime_error("cannot read the upstream targets: " + held.why);
    return held;
  };  // LCOV_EXCL_LINE: imported() fails first on a space that cannot be read
  for (int attempt = 0; attempt < import_attempts; ++attempt) {
    if (imported(node)) return {};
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
      Imported result{mine.plugin, 0, {}};
      for (const auto& record : mine.records) {
        const auto record_at = record_key(mine.plugin, record.record);
        const auto held = read(record_at);
        if (!held.value) {
          ops.push_back(dagda::heads::RegisterOp::put(record_at, bytes(encode_record({node, record.record})), {}, {}, dagda::heads::RegisterExpect::absent()));
          ++result.added;
        } else if (const auto holder = decode_record(text(held.value->value)).node; holder != node) {
          result.clashes.emplace_back(flow(record.record), holder);
        }
      }
      report.push_back(std::move(result));
    }
    ops.push_back(dagda::heads::RegisterOp::put(imported_prefix + node, bytes("imported"), {}, {}, dagda::heads::RegisterExpect::absent()));
    const auto written = registers.commit(_upstream, std::move(ops), _deadline);
    if (written.mutation.finished) return report;
    if (!written.conflict) throw std::runtime_error("cannot import this node's registries: " + written.mutation.why);
    // A key changed since it was read here: read again.
  }
  throw std::runtime_error("cannot import this node's registries: the upstream targets kept changing");  // LCOV_EXCL_LINE
}

void Upstream::record(const std::string& node, const NodeAddresses& addresses) {
  const auto written = _store.registers().commit(_nodes, {dagda::heads::RegisterOp::put(node, bytes(encode_addresses(addresses)))}, _deadline);
  if (!written.mutation.finished) throw std::runtime_error("cannot record the node's addresses: " + written.mutation.why);
}

std::optional<NodeAddresses> Upstream::addresses(const std::string& node) {
  converge(_nodes, nodes_space);
  const auto read = _store.registers().get(_nodes, node, _deadline);
  if (!read.finished) throw std::runtime_error("cannot read the node's addresses: " + read.why);
  if (!read.value) return std::nullopt;
  return decode_addresses(text(read.value->value));
}

std::map<std::string, NodeAddresses> Upstream::all_addresses() {
  // The cluster's newest when it comes within seconds; otherwise this node's own.
  (void)_store.heads().read(_nodes, dagda::HeadRead::converged, std::min(_deadline, std::chrono::milliseconds(5000)));
  std::map<std::string, NodeAddresses> found;
  dannan::sched::Cursor<std::string> from;
  while (true) {
    const auto listed = _store.registers().list(_nodes, "", from, page_operations, _deadline);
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
  const auto watching = _store.heads().watch(_nodes, std::move(executor), [moved = std::move(moved)](dagda::heads::HeadMoved) { moved(); });
  if (!watching.watching) throw std::runtime_error("cannot follow the nodes' addresses: " + watching.why);
  _nodes_watch = watching.token;
}

void Upstream::unwatch_nodes() {
  if (_nodes_watch) _store.heads().unwatch(_nodes, *_nodes_watch);
  _nodes_watch.reset();
}

void Upstream::watch(boost::asio::any_io_executor executor, std::function<void()> moved) {
  unwatch();
  const auto watching = _store.heads().watch(_upstream, std::move(executor), [moved = std::move(moved)](dagda::heads::HeadMoved) { moved(); });
  if (!watching.watching) throw std::runtime_error("cannot follow the upstream targets: " + watching.why);
  _watch = watching.token;
}

void Upstream::unwatch() {
  if (_watch) _store.heads().unwatch(_upstream, *_watch);
  _watch.reset();
}

}  // namespace manannan::daemon
