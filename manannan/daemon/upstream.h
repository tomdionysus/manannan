//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The upstream settings in Dagda, shared by every node of the cluster.
//
// manannan/upstream holds one register per target, "target/<plugin>": the
// registry plugin's settings, the same YAML-shaped block it read from
// config.yaml in 0.4, and the keys its schema marks secret; and one register
// per record, "record/<plugin>/<digest>", bound to the node that publishes
// it. The record is the unit of change: two nodes adding records at once
// both keep theirs. A node publishes only the records bound to it, so an
// address is only ever written upstream by the node that observed it. Credentials are never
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
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "dannan/crypto/ports.h"
#include "manannan/daemon/majority.h"
#include "manannan/daemon/store.h"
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

// What a node's import came to for one plugin: the records its configuration
// lists that the store does not hold bound to it, which nothing publishes,
// each as YAML in flow style.
struct Imported {
  std::string plugin;
  std::vector<std::string> ignored;
};

// A record as the store holds it: its plugin, its digest and its binding.
struct ListedRecord {
  std::string plugin;
  std::string digest;
  BoundRecord bound;
};

// A record removed for good, "removed/<plugin>/<digest>".
struct Tombstone {
  std::string plugin;
  std::string digest;
  std::string node;
  YAML::Node record;
  bool owed = true;
  std::string outcome;
  std::string evidence;
};
std::string encode_tombstone(const Tombstone& tombstone);
Tombstone decode_tombstone(const std::string& plugin, const std::string& digest, const std::string& text);

// What add_record did: the record's digest, whether it was written (false
// when the node already kept it), and whether a tombstone was cleared.
struct AddedRecord {
  std::string digest;
  bool added = false;
  bool cleared = false;
};

// No target of the plugin is in the store.
class NoRegistry : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// What put_settings and remove_registry did.
enum class SettingsPut : std::uint8_t { founded, replaced, kept };
enum class RegistryRemoval : std::uint8_t { removed, absent, has_records };

// The record is bound to another node already: `holder`.
class RecordBound : public std::runtime_error {
 public:
  RecordBound(const std::string& what, std::string bound_to) : std::runtime_error(what), holder(std::move(bound_to)) {}
  std::string holder;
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
// A record's register value, and back; decode_record throws
// std::runtime_error for a value that is not one.
std::string encode_record(const BoundRecord& record);
BoundRecord decode_record(const std::string& text);
// The key of a plugin's record in the upstream space: "record/<plugin>/"
// and the SHA-256 of its content (`sha256`), alike for alike content whatever
// its style, so a record is one register whoever adds it.
std::string record_key(const dannan::crypto::Hash& sha256, const std::string& plugin, const YAML::Node& record);

// The keys a kind's settings schema marks secret, dotted for a nested one.
std::vector<std::string> secret_keys(SettingsSchema schema);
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
// store's reason when it cannot be done. The writes to targets, records and
// removals throw NoMajority, writing nothing, while `majority` says this node
// is not on the majority side; a node's own addresses are its own and go on.
class Upstream {
 public:
  static constexpr const char* upstream_space = spaces::upstream.name;
  static constexpr const char* nodes_space = spaces::nodes.name;

  // `sha256` keys the records (record_key) and must outlive this.
  Upstream(Store& store, const dannan::crypto::Hash& sha256, std::function<Majority()> majority, std::chrono::milliseconds deadline = std::chrono::seconds(30));
  ~Upstream();
  Upstream(const Upstream&) = delete;
  Upstream& operator=(const Upstream&) = delete;

  // Opens or joins both spaces and waits for a head of each.
  void open();
  std::vector<Target> targets();
  void put(const Target& target);
  void remove(const std::string& plugin);
  // A node's own targets, as found_target() makes them from its
  // configuration: a plugin new to the store brings its settings; one already
  // there keeps the cluster's, and gains any secret key it lacked. No record
  // is written: records are added through add_record alone (Decision 148),
  // and those the configuration lists that are not in the store bound to
  // `node` are reported. One commit, conditional on what was read, made again
  // if any changed meanwhile; none when there is nothing to write.
  std::vector<Imported> import(const std::string& node, const std::vector<Target>& own);
  // A registry's shared settings, whole, its records left as they are; a
  // registry the store lacks is founded. `secrets` are the keys its kind marks
  // secret: one among the settings throws std::invalid_argument. Nothing is
  // written when the store holds the same already.
  SettingsPut put_settings(const std::string& plugin, const YAML::Node& settings, const std::vector<std::string>& secrets);
  // A registry with no records left, removed. A record another node adds at
  // the same moment stays, with no shared settings until they are put again.
  RegistryRemoval remove_registry(const std::string& plugin);
  std::vector<ListedRecord> records();
  std::vector<Tombstone> removals();
  bool remove_record(const std::string& plugin, const std::string& digest);
  // A record put in the store bound to `node`, clearing its tombstone if it
  // was removed (owed or not), in one commit.
  AddedRecord add_record(const std::string& plugin, const std::string& node, const YAML::Node& record);
  using Remover = std::function<Removal(const Target& one, const NodeAddresses& maintained)>;
  // Deletes at their registries the removed records bound to `node`, and
  // only those: a record is written or deleted upstream only by its own node
  // (Decision 148), so one bound to a node that has gone stays owed.
  std::size_t settle(const std::string& node, const Remover& remover);
  void record(const std::string& node, const NodeAddresses& addresses);
  std::optional<NodeAddresses> addresses(const std::string& node);
  // Every node's addresses, by node id, from this node's replica.
  std::map<std::string, NodeAddresses> all_addresses();
  // Calls `moved` on `executor` each time the nodes space's head moves here.
  // One such watch at a time, withdrawn by unwatch_nodes() and the destructor.
  void watch_nodes(boost::asio::any_io_executor executor, std::function<void()> moved);
  void unwatch_nodes();
  // Calls `moved` on `executor` each time the upstream space's head moves
  // here, by a commit on this node or one taken from a peer. One watch at a
  // time; unwatch() withdraws it, and the destructor too.
  void watch(boost::asio::any_io_executor executor, std::function<void()> moved);
  void unwatch();

 private:
  // Brings this node's view of a space to the newest head it knows of.
  void converge(const dagda::heads::SpaceId& space, const char* name);
  // Every live register under a prefix of the upstream space: key and value.
  std::vector<std::pair<std::string, std::string>> list(const std::string& prefix);

  Store& _store;
  const dannan::crypto::Hash& _sha256;
  std::function<Majority()> _majority;
  std::chrono::milliseconds _deadline;
  dagda::heads::SpaceId _upstream{};
  dagda::heads::SpaceId _nodes{};
  std::optional<std::uint64_t> _watch;
  std::optional<std::uint64_t> _nodes_watch;
};

}  // namespace manannan::daemon
