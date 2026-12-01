//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/node.h"

#include <dagda/domain/storage_key.h>
#include <dagda/node.h>
#include <dannan/config/config.h>
#include <dannan/identity/cluster_key.h>
#include <dannan/status/readiness.h>
#include <dannan/supervise/node_program.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "manannan/daemon/clock.h"
#include "manannan/daemon/config.h"
#include "manannan/daemon/migrate.h"
#include "manannan/daemon/plugin_loader.h"
#include "manannan/daemon/service.h"
#include "manannan/loggers/logger_dannan.h"
#include "manannan/version.h"

namespace manannan::daemon {
namespace {

using Kind = dannan::config::Setting::Kind;

void add(dannan::config::Reader& reader, const std::string& key, Kind kind, const std::string& what) {
  reader.settings.push_back({key, kind, "--" + flag_name(key), environment_name(key), what});
}

// Manannan's own settings, beside Dannan's (cluster.*, log.*, node.*). The
// plugins' blocks (source.<name>, registry.<name>) are read from the files
// as 0.4 read them, until they move into the store.
void add_settings(dannan::config::Reader& reader) {
  add(reader, "manannan.cadence", Kind::value, "an interval: a number with ms, s, m or h");
  add(reader, "manannan.source", Kind::value, "the source plugin's name");
  add(reader, "manannan.registries", Kind::list, "registry plugin names");
  add(reader, "manannan.plugin_directories", Kind::list, "directories holding .so plugins");
}

// A cluster of one, when the operator names no cluster: no cluster.key and no
// cluster.bootstrap. Its key is the node's own, made at the first start in the
// state directory (0600), and it listens on loopback on a port of its own
// choosing, since there is no peer to reach it (as Lugh's does). Naming a
// cluster later is a configuration change.
// Whether it made one.
bool cluster_of_one(const dannan::config::Settings& settings, dannan::NodeConfig& node) {
  if (settings.text("cluster.key") || !settings.list("cluster.bootstrap").empty()) return false;
  namespace fs = std::filesystem;
  const auto key = node.state_path / "cluster.key";
  if (!fs::exists(key)) {
    fs::create_directories(node.state_path);
    fs::permissions(node.state_path, fs::perms::owner_all, fs::perm_options::replace);
    static constexpr char hex[] = "0123456789abcdef";
    std::string text;
    for (const auto byte : dannan::identity::random_bytes(32)) {
      text += hex[byte >> 4];
      text += hex[byte & 0x0f];
    }
    {
      std::ofstream out(key, std::ios::binary | std::ios::trunc);
      out << text << "\n";
      if (!out) throw std::runtime_error("cannot write " + key.string());  // LCOV_EXCL_LINE
    }
    fs::permissions(key, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
  }
  node.key = dannan::identity::load_cluster_key(key);
  node.listen_host = "127.0.0.1";
  node.advertise_host = "127.0.0.1";
  node.port = 0;
  return true;
}

// The 0.4 command, kept: manannan migrate <manannan.yaml> <environment> <config.yaml> <secrets.yaml>.
int migrate_command(const dannan::config::Settings& settings) {
  const auto& words = settings.positional;
  if (words.size() != 5) {
    std::cerr << "usage: manannan migrate <manannan.yaml> <environment> <config.yaml> <secrets.yaml>\n";
    return 2;
  }
  migrate(words[1], words[2], words[3], words[4]);
  std::cout << "migrated " << words[1] << " and " << words[2] << " to " << words[3] << " and " << words[4] << "\n";
  return 0;
}

// The plugins' configuration: config.yaml with secrets.yaml merged over it,
// the environment's overrides applied, and the command line's for Manannan's
// own scalar settings (Dannan's reader has refused any other flag).
Config plugin_config(const dannan::config::Settings& settings) {
  if (settings.path.empty()) throw std::runtime_error("no configuration file: name one with --config or MANANNAN_CONFIG");
  Flags flags;
  for (const char* key : {"manannan.cadence", "manannan.source"}) {
    const auto* value = settings.find(key);
    if (value && value->source.starts_with("--") && value->items.size() == 1) flags.emplace_back(flag_name(key), value->items.front());
  }
  std::optional<std::filesystem::path> secrets;
  if (!settings.secrets_path.empty()) secrets = settings.secrets_path;
  auto config = load_config(settings.path, secrets, flags);
  if (const auto registries = settings.list("manannan.registries"); !registries.empty()) config.registry_plugins = registries;
  if (const auto directories = settings.list("manannan.plugin_directories"); !directories.empty())
    config.plugin_directories.assign(directories.begin(), directories.end());
  return config;
}

// What runs once the node has started: the store, when there is custody to open
// it, and the service loop on its own thread.
class Serving {
 public:
  Serving(dannan::supervise::Program& program, dagda::Node* store) : _program(program), _store(store) {}

  void start() {
    const auto log = _program.logger("manannan");
    if (_store) {
      _store->open_store();
      log.info("the store is open");
    } else {
      log.warn("no key custody: the store is not opened (make it with manannan --init-custody; see docs/running.md)");
    }
    const auto config = plugin_config(_program.settings());
    _logger = std::make_shared<loggers::LoggerDannan>(log);
    _loader = std::make_unique<PluginLoader>(_logger);
    _loader->scan(config.plugin_directories);
    // The loader has checked each descriptor's kind: dynamic_cast is not used,
    // since RTTI is not reliably shared with RTLD_LOCAL plugins.
    _source.emplace(_loader->create(PluginType::source, config.source_plugin, config.document));
    std::vector<Registry> registries;
    for (const auto& name : config.registry_plugins) {
      _registries.push_back(_loader->create(PluginType::registry, name, config.document));
      auto* registry = static_cast<RegistryPlugin*>(&_registries.back().instance());
      const auto records = registry->records();
      if (records.empty()) throw std::runtime_error("registry " + name + " has no records configured");
      for (const auto& record : records) log.info("managing " + name + ":" + record);
      registries.push_back({name, registry});
    }
    _service = std::make_unique<Service>(static_cast<SourcePlugin&>(_source->instance()), std::move(registries), config.cadence, _clock, _logger);
    // A loop that stops cycling reads as not ready once three cadences pass.
    auto& readiness = _program.context().readiness();
    const auto valid_for = std::chrono::duration_cast<std::chrono::milliseconds>(config.cadence * 3);
    _service->on_cycle([&readiness, valid_for] { readiness.set("manannan.service", dannan::status::Health::ready, {}, valid_for); });
    log.info("Manannan " + std::string(version) + " started");
    _thread = std::thread([this] {
      try {
        _service->run(_wake);
        // The loop catches every plugin's errors itself; this guards the thread from the rest.
      } catch (const std::exception& error) {                                                        // LCOV_EXCL_LINE
        _program.logger("manannan").error(std::string("the service loop failed: ") + error.what());  // LCOV_EXCL_LINE
        _program.stop();                                                                             // LCOV_EXCL_LINE
      }  // LCOV_EXCL_LINE
    });
  }

  void reload() { _wake.retry(); }

  // On the program's main thread, before the node stops.
  void stop() {
    _wake.stop();
    if (_thread.joinable()) _thread.join();
    _service.reset();
    _registries.clear();
    _source.reset();
    if (_store) _store->stop();
  }

 private:
  dannan::supervise::Program& _program;
  dagda::Node* _store;
  std::shared_ptr<loggers::Logger> _logger;
  std::unique_ptr<PluginLoader> _loader;
  std::optional<LoadedPlugin> _source;
  std::vector<LoadedPlugin> _registries;
  SystemClock _clock;
  Wake _wake;
  std::unique_ptr<Service> _service;
  std::thread _thread;
};

}  // namespace

int run_node(int argc, char** argv) {
  dannan::supervise::ProgramSpec spec;
  spec.name = "manannan";
  spec.prefix = "MANANNAN";
  spec.version = version;
  spec.default_config = MANANNAN_DEFAULT_CONFIG;
  spec.settings = add_settings;
  spec.commands["migrate"] = migrate_command;

  std::optional<dagda::NodeOptions> store_options;
  spec.configure = [&](const dannan::config::Settings& settings, dannan::NodeConfig& node) {
    if (node.state_path.empty()) node.state_path = MANANNAN_DEFAULT_STATE;
    const bool has_cluster_key = cluster_of_one(settings, node) || settings.text("cluster.key").has_value();
    // The store needs key custody and the cluster key its storage key derives from.
    if (node.custody && has_cluster_key) {
      dagda::NodeOptions options;
      options.state = node.state_path / "store";
      options.key = std::make_shared<const dagda::domain::StorageKey>(dagda::domain::StorageKey::derive_v1(node.key));
      store_options = std::move(options);
    }
  };
  std::unique_ptr<dagda::Node> store;
  spec.prepare = [&](dannan::Node& node) {
    // Dagda registers its message types here, before the node starts; it opens later.
    if (store_options) store = std::make_unique<dagda::Node>(node.context(), std::move(*store_options), dagda::Node::OpenLater{});
  };

  std::unique_ptr<Serving> serving;
  return dannan::supervise::run_node_program(argc, argv, std::move(spec), [&](dannan::supervise::Program& program) {
    serving = std::make_unique<Serving>(program, store.get());
    program.on_reload([&] {
      if (serving) serving->reload();
    });
    program.on_stop([&] {
      if (serving) serving->stop();
      serving.reset();
      store.reset();
    });
    serving->start();
  });
}

}  // namespace manannan::daemon
