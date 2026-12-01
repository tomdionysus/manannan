//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/upstream.h"

#include <algorithm>
#include <stdexcept>
#include <utility>

#include "manannan/daemon/config.h"

namespace manannan::daemon {
namespace {

constexpr const char* target_prefix = "target/";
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
}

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
}

Target found_target(const std::string& plugin, const YAML::Node& block, const std::vector<std::string>& secrets, const std::string& node) {
  Target target{plugin, YAML::Node(YAML::NodeType::Map), {}, secrets};
  if (!block.IsMap()) return target;
  target.settings = without_secrets(block, secrets);
  target.settings.remove("records");
  if (block["records"].IsSequence())
    for (const auto& record : without_secrets(block, secrets)["records"]) target.records.push_back({node, YAML::Clone(record)});
  return target;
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

Upstream::~Upstream() { unwatch(); }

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

std::vector<Target> Upstream::targets() {
  converge(_upstream, upstream_space);
  std::vector<Target> found;
  dannan::sched::Cursor<std::string> from;
  do {
    const auto listed = _store.registers().list(_upstream, target_prefix, from, page_operations, _deadline);
    if (!listed.finished) throw std::runtime_error(std::string("cannot read the upstream targets: ") + listed.why);
    for (const auto& [key, held] : listed.page.items)
      found.push_back(decode_target(key.substr(std::char_traits<char>::length(target_prefix)), text(held.value)));
    from = listed.page.next;
    if (listed.page.complete()) break;
  } while (true);
  return found;
}

void Upstream::put(const Target& target) {
  const auto written =
      _store.registers().commit(_upstream, {dagda::heads::RegisterOp::put(target_prefix + target.plugin, bytes(encode_target(target)))}, _deadline);
  if (!written.mutation.finished) throw std::runtime_error("cannot write the upstream target " + target.plugin + ": " + written.mutation.why);
}

void Upstream::remove(const std::string& plugin) {
  const auto written = _store.registers().commit(_upstream, {dagda::heads::RegisterOp::remove(target_prefix + plugin)}, _deadline);
  if (!written.mutation.finished) throw std::runtime_error("cannot remove the upstream target " + plugin + ": " + written.mutation.why);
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
