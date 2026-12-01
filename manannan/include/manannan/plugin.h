//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The plugin interface. ABI 3 keeps ABI 2's interface whole, so a source or
// registry written for it builds unchanged, and adds: IPv6 addresses beside
// IPv4 (AAAA), the registrar and authentication kinds, and a settings schema
// per plugin. docs/PLUGINS.md is the contract.
#pragma once

#include <yaml-cpp/yaml.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "manannan/loggers/logger.h"

namespace manannan {

inline constexpr std::uint32_t plugin_abi_version = 3;

enum class PluginType : std::uint32_t { source = 1, registry = 2, registrar = 3, authentication = 4 };

enum class AddressFamily : std::uint8_t { ipv4 = 4, ipv6 = 6 };

class Plugin {
 public:
  virtual ~Plugin() = default;
};

// Produces the value to publish: the node's public address.
class SourcePlugin : public Plugin {
 public:
  // The public IPv4 address.
  virtual std::string get_value() = 0;
  // The public IPv6 address, or an empty string when the source has none or
  // was not set up to look (ABI 3).
  virtual std::string get_ipv6_value() { return {}; }
};

// A registry manages one or more records, each named by an identifier that is
// unique within the plugin (for DNS registries, the record name). The service
// reconciles every record, and every address family of it, independently.
class RegistryPlugin : public Plugin {
 public:
  virtual std::vector<std::string> records() const = 0;
  // Returns the record's current IPv4 value, or an empty string when it is unset.
  virtual std::string get_value(const std::string& record) = 0;
  virtual void set_value(const std::string& record, const std::string& value) = 0;

  // ABI 3: the families the registry keeps for a record; IPv4 alone unless it says otherwise.
  virtual std::vector<AddressFamily> families(const std::string& record) const {
    (void)record;
    return {AddressFamily::ipv4};
  }
  // ABI 3: the record's value in one family (an AAAA record for IPv6). IPv4
  // is get_value and set_value; a registry that keeps IPv6 overrides these.
  virtual std::string get_address(const std::string& record, AddressFamily family) {
    if (family != AddressFamily::ipv4) throw std::logic_error("this registry keeps no IPv6 addresses");
    return get_value(record);
  }
  virtual void set_address(const std::string& record, AddressFamily family, const std::string& value) {
    if (family != AddressFamily::ipv4) throw std::logic_error("this registry keeps no IPv6 addresses");
    set_value(record, value);
  }
};

// A delegation as a registrar holds it (spec section 7.2): the name servers,
// the glue for those inside the domain, and the DS records naming the
// zone's key-signing key.
struct GlueRecord {
  std::string name;
  std::vector<std::string> addresses;  // IPv4 and IPv6, in text form

  friend bool operator==(const GlueRecord&, const GlueRecord&) = default;
};

struct DsRecord {
  std::uint16_t key_tag = 0;
  std::uint8_t algorithm = 0;
  std::uint8_t digest_type = 0;
  std::string digest;  // lower-case hex

  friend bool operator==(const DsRecord&, const DsRecord&) = default;
};

struct Delegation {
  std::vector<std::string> name_servers;
  std::vector<GlueRecord> glue;
  std::vector<DsRecord> ds;

  friend bool operator==(const Delegation&, const Delegation&) = default;
};

// Keeps each of its domains' delegations current at a registrar (ABI 3).
class RegistrarPlugin : public Plugin {
 public:
  virtual std::vector<std::string> domains() const = 0;
  // Whether the registrar's API sets DS records; when it does not, the
  // operator enters them by hand and the dashboard shows them.
  virtual bool sets_ds() const = 0;
  virtual Delegation get_delegation(const std::string& domain) = 0;
  virtual void set_delegation(const std::string& domain, const Delegation& delegation) = 0;
};

// Who someone is, and what they may do (spec section 11.4).
enum class Role : std::uint8_t { administrator = 1, editor = 2, read_only = 3 };

struct Grant {
  Role role = Role::read_only;
  std::vector<std::string> zones;  // empty: every zone

  friend bool operator==(const Grant&, const Grant&) = default;
};

struct Identity {
  std::string subject;  // stable, unique within the plugin
  std::string display_name;
  std::vector<Grant> grants;

  friend bool operator==(const Identity&, const Identity&) = default;
};

struct SignIn {
  std::string redirect_url;  // where the browser goes to sign in
  std::string state;         // kept by the daemon in the session, handed back to finish_sign_in
};

// Signs people in for the API and the dashboard (ABI 3).
class AuthenticationPlugin : public Plugin {
 public:
  // Starts a sign-in that returns to `return_to` when done.
  virtual SignIn start_sign_in(const std::string& return_to) = 0;
  // Finishes it from the parameters the return carried; throws if it fails.
  virtual Identity finish_sign_in(const std::map<std::string, std::string>& returned, const std::string& state) = 0;
  // The identity behind a bearer token, for automation; throws if it is not valid.
  virtual Identity verify_bearer(const std::string& token) = 0;
};

// One setting a plugin reads, for the dashboard's forms (ABI 3). The plugin
// still reads and checks its own block; this only describes it.
enum class SettingKind : std::uint8_t { text = 1, secret = 2, number = 3, toggle = 4, list = 5, map = 6 };

struct SettingSchema {
  const char* key;  // within the plugin's block; dotted for a nested one
  SettingKind kind;
  const char* description;
  bool required;
  const char* default_value;  // as YAML, or null
};

using CreatePlugin = Plugin* (*)(const YAML::Node&, std::shared_ptr<loggers::Logger>);
using DestroyPlugin = void (*)(Plugin*);

struct PluginDescriptor {
  std::uint32_t abi_version;
  PluginType type;
  const char* name;
  const char* yaml_root;
  CreatePlugin create;
  DestroyPlugin destroy;
  const SettingSchema* settings = nullptr;  // ABI 3
  std::size_t setting_count = 0;
};

using GetPluginDescriptor = const PluginDescriptor* (*)();

}  // namespace manannan

#define MANANNAN_PLUGIN_ENTRYPOINT "manannan_plugin_descriptor"
