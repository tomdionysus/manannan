//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The upstream settings in Dagda, shared by every node of the cluster.
//
// manannan/upstream holds one register per target, "target/<plugin>": the
// registry plugin's settings, the same YAML-shaped block it read from
// config.yaml in 0.4, and its records, each bound to the node that publishes
// it. A node publishes only the records bound to it, so an address is only
// ever written upstream by the node that observed it. Credentials are never
// in the store: each node keeps its own, scoped to its own records, in its
// secrets.yaml, and its own block there is merged over the shared settings.
//
// manannan/nodes holds one register per node, keyed by its id: the addresses
// it last observed and when.
//
// Both are register spaces: the later write of a key wins, by HLC stamp.
#pragma once
#include <dagda/context.h>
#include <yaml-cpp/yaml.h>

#include <boost/asio/any_io_executor.hpp>
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "manannan/plugin.h"

namespace manannan::daemon {

// A record of a target, and the node that publishes it.
struct BoundRecord {
  std::string node;   // the node's id, 32 lowercase hex digits
  YAML::Node record;  // the record as the plugin reads it from its records list
};

// A registry plugin and what it keeps.
struct Target {
  std::string plugin;
  YAML::Node settings;  // the plugin's block, without its records or secrets; a map
  std::vector<BoundRecord> records;
  std::vector<std::string> secrets;  // the keys the plugin marks secret, which no node's copy of the target holds
};

// What a node observed of its own addresses.
struct NodeAddresses {
  std::string ipv4;
  std::string ipv6;
  std::int64_t observed_ns = 0;  // wall nanoseconds
};

// The register value of a target, and back. decode_target throws
// std::runtime_error for a value that is not one.
std::string encode_target(const Target& target);
Target decode_target(const std::string& plugin, const std::string& text);
std::string encode_addresses(const NodeAddresses& addresses);
NodeAddresses decode_addresses(const std::string& text);

// The keys a plugin's settings schema marks secret, dotted for a nested one.
std::vector<std::string> secret_keys(const PluginDescriptor& descriptor);
// A plugin's block without its secret keys, at its top level and in each of
// its records.
YAML::Node without_secrets(const YAML::Node& block, const std::vector<std::string>& secrets);
// A target founded from a node's own block (0.4's registry.<plugin>): its
// settings without the secrets or the records, and each record, without its
// secrets, bound to `node`.
Target found_target(const std::string& plugin, const YAML::Node& block, const std::vector<std::string>& secrets, const std::string& node);

// The configuration document a target's plugin reads on `node`: `local` (the
// node's config.yaml with secrets.yaml merged over it) with
// registry.<plugin> made of the target's settings, the node's own block from
// `local` merged over them, and only the records bound to `node`. Empty
// records when none are. A bound record that the node's own block also
// lists, the same once both are without the target's secrets, is taken from
// the node's block, so a record's own credentials stay in the node's files.
YAML::Node document_for(const Target& target, const std::string& node, const YAML::Node& local);

// The two spaces, through Dagda's registers. Every call waits on the store
// and must not run on an io thread; each throws std::runtime_error with the
// store's reason when it cannot be done.
class Upstream {
 public:
  static constexpr const char* upstream_space = "manannan/upstream";
  static constexpr const char* nodes_space = "manannan/nodes";

  explicit Upstream(dagda::Context& store, std::chrono::milliseconds deadline = std::chrono::seconds(30));
  ~Upstream();
  Upstream(const Upstream&) = delete;
  Upstream& operator=(const Upstream&) = delete;

  // Opens or joins both spaces and waits for a head of each.
  void open();
  std::vector<Target> targets();
  void put(const Target& target);
  void remove(const std::string& plugin);
  void record(const std::string& node, const NodeAddresses& addresses);
  std::optional<NodeAddresses> addresses(const std::string& node);
  // Calls `moved` on `executor` each time the upstream space's head moves
  // here, by a commit on this node or one taken from a peer. One watch at a
  // time; unwatch() withdraws it, and the destructor too.
  void watch(boost::asio::any_io_executor executor, std::function<void()> moved);
  void unwatch();

 private:
  // Brings this node's view of a space to the newest head it knows of.
  void converge(const dagda::heads::SpaceId& space, const char* name);

  dagda::Context& _store;
  std::chrono::milliseconds _deadline;
  dagda::heads::SpaceId _upstream{};
  dagda::heads::SpaceId _nodes{};
  std::optional<std::uint64_t> _watch;
};

}  // namespace manannan::daemon
