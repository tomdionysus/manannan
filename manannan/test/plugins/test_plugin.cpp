//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Plugins for the loader's and the daemon's tests, built once per variant
// from this file (see manannan/test/CMakeLists.txt).
//
// test_source returns its configured 'value'. test_registry holds the
// configured 'records' in memory; its 'create' setting makes the factory
// throw a std::exception ("throw"), throw something else ("throw_int") or
// return nothing ("null"). While MANANNAN_TEST_CHANGED is set, the descriptor
// claims to be the other kind of plugin, as a library replaced after the scan
// would. TEST_PLUGIN_REGISTRAR and TEST_PLUGIN_AUTHENTICATION build the ABI 3
// kinds, and test_source carries a settings schema. The VARIANT_* macros
// build the malformed libraries the scan skips.

#include <cstdlib>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "manannan/plugin.h"

namespace {

class TestSource final : public manannan::SourcePlugin {
 public:
  explicit TestSource(const YAML::Node& config) : _value(config["value"].as<std::string>("")) {}
  std::string get_value() override { return _value; }

 private:
  std::string _value;
};

class TestRegistry final : public manannan::RegistryPlugin {
 public:
  explicit TestRegistry(const YAML::Node& config) {
    for (const auto& record : config["records"]) _values[record.as<std::string>()] = "";
  }
  std::vector<std::string> records() const override {
    std::vector<std::string> names;
    for (const auto& [name, value] : _values) names.push_back(name);
    return names;
  }
  std::string get_value(const std::string& record) override { return _values.at(record); }
  void set_value(const std::string& record, const std::string& value) override { _values.at(record) = value; }

 private:
  std::map<std::string, std::string> _values;
};

class TestRegistrar final : public manannan::RegistrarPlugin {
 public:
  std::vector<std::string> domains() const override { return {"example.com"}; }
  bool sets_ds() const override { return true; }
  manannan::Delegation get_delegation(const std::string&) override { return _delegation; }
  void set_delegation(const std::string&, const manannan::Delegation& delegation) override { _delegation = delegation; }

 private:
  manannan::Delegation _delegation;
};

class TestAuthentication final : public manannan::AuthenticationPlugin {
 public:
  manannan::SignIn start_sign_in(const std::string& return_to) override { return {"https://sign-in.example/?r=" + return_to, "state-1"}; }
  manannan::Identity finish_sign_in(const std::map<std::string, std::string>& returned, const std::string& state) override {
    if (state != "state-1" || returned.count("code") == 0) throw std::runtime_error("sign-in refused");
    return {"user-1", "User One", {{manannan::Role::editor, {"example.com"}}}};
  }
  manannan::Identity verify_bearer(const std::string& token) override {
    if (token != "token-1") throw std::runtime_error("token refused");
    return {"robot", "Robot", {{manannan::Role::administrator, {}}}};
  }
};

manannan::Plugin* create(const YAML::Node& config, std::shared_ptr<manannan::loggers::Logger> logger) {
  logger->debug("create()");
#if defined(TEST_PLUGIN_SOURCE)
  return new TestSource(config);
#elif defined(TEST_PLUGIN_REGISTRAR)
  (void)config;
  return new TestRegistrar();
#elif defined(TEST_PLUGIN_AUTHENTICATION)
  (void)config;
  return new TestAuthentication();
#else
  const auto mode = config["create"].as<std::string>("");
  if (mode == "throw") throw std::runtime_error("refused by configuration");
  if (mode == "throw_int") throw 7;
  if (mode == "null") return nullptr;
  return new TestRegistry(config);
#endif
}

void destroy(manannan::Plugin* plugin) { delete plugin; }

#if defined(VARIANT_UNKNOWN_KIND)
constexpr auto kind = static_cast<manannan::PluginType>(9);
constexpr auto other_kind = manannan::PluginType::source;
constexpr const char* root = "registry." TEST_PLUGIN_NAME;
#elif defined(TEST_PLUGIN_SOURCE)
constexpr auto kind = manannan::PluginType::source;
constexpr auto other_kind = manannan::PluginType::registry;
constexpr const char* root = "source." TEST_PLUGIN_NAME;
#elif defined(TEST_PLUGIN_REGISTRAR)
constexpr auto kind = manannan::PluginType::registrar;
constexpr auto other_kind = manannan::PluginType::registry;
constexpr const char* root = "registrar." TEST_PLUGIN_NAME;
#elif defined(TEST_PLUGIN_AUTHENTICATION)
constexpr auto kind = manannan::PluginType::authentication;
constexpr auto other_kind = manannan::PluginType::registry;
constexpr const char* root = "authentication." TEST_PLUGIN_NAME;
#else
constexpr auto kind = manannan::PluginType::registry;
constexpr auto other_kind = manannan::PluginType::source;
constexpr const char* root = "registry." TEST_PLUGIN_NAME;
#endif

#if defined(VARIANT_WRONG_ABI)
constexpr std::uint32_t abi = manannan::plugin_abi_version + 1;
#else
constexpr std::uint32_t abi = manannan::plugin_abi_version;
#endif

[[maybe_unused]] const manannan::SettingSchema schema[] = {
    {"value", manannan::SettingKind::text, "the value it returns", true, nullptr},
    {"timeout_seconds", manannan::SettingKind::number, "how long to wait", false, "10"},
};

#if defined(VARIANT_NO_CREATE)
const manannan::PluginDescriptor descriptor{abi, kind, TEST_PLUGIN_NAME, root, nullptr, destroy};
#elif defined(VARIANT_SETTINGS_MISSING)
const manannan::PluginDescriptor descriptor{abi, kind, TEST_PLUGIN_NAME, root, create, destroy, nullptr, 2};
#elif defined(TEST_PLUGIN_SOURCE)
const manannan::PluginDescriptor descriptor{abi, kind, TEST_PLUGIN_NAME, root, create, destroy, schema, 2};
#else
const manannan::PluginDescriptor descriptor{abi, kind, TEST_PLUGIN_NAME, root, create, destroy};
#endif
const manannan::PluginDescriptor changed{abi, other_kind, TEST_PLUGIN_NAME, root, create, destroy};

}  // namespace

#if !defined(VARIANT_NO_ENTRYPOINT)
extern "C" __attribute__((visibility("default"))) const manannan::PluginDescriptor* manannan_plugin_descriptor() {
#if defined(VARIANT_NULL_DESCRIPTOR)
  return nullptr;
#else
  return std::getenv("MANANNAN_TEST_CHANGED") ? &changed : &descriptor;
#endif
}
#endif
