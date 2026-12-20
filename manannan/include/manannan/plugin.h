//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The interfaces the daemon's sources, registries, registrars and
// authentication implement. Each kind is a C++ class built into the daemon
// and constructed by the composition root (manannan/daemon/node.cpp) from its
// settings and its ports; nothing is loaded at run time.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace manannan {

enum class AddressFamily : std::uint8_t { ipv4 = 4, ipv6 = 6 };

// Produces the value to publish: the node's public address.
class SourcePlugin {
 public:
  virtual ~SourcePlugin() = default;
  // The public IPv4 address.
  virtual std::string get_value() = 0;
  // The public IPv6 address, or an empty string when the source has none or
  // was not set up to look.
  virtual std::string get_ipv6_value() { return {}; }
};

// What a registry did when told a record is no longer kept: deleted it,
// found nothing there, or found it holding something other than the address
// the node kept, and left it. `answer` is what the registry said.
struct Removal {
  enum class Outcome : std::uint8_t { removed = 1, absent = 2, differs = 3 };
  Outcome outcome = Outcome::absent;
  std::string answer;
};

// A registry manages one or more records, each named by an identifier that is
// unique within the registry (for DNS registries, the record name). The
// service reconciles every record, and every address family of it,
// independently.
class RegistryPlugin {
 public:
  virtual ~RegistryPlugin() = default;
  virtual std::vector<std::string> records() const = 0;
  // Returns the record's current IPv4 value, or an empty string when it is unset.
  virtual std::string get_value(const std::string& record) = 0;
  virtual void set_value(const std::string& record, const std::string& value) = 0;

  // The families the registry keeps for a record; IPv4 alone unless it says otherwise.
  virtual std::vector<AddressFamily> families(const std::string& record) const {
    (void)record;
    return {AddressFamily::ipv4};
  }
  // The record's value in one family (an AAAA record for IPv6). IPv4 is
  // get_value and set_value; a registry that keeps IPv6 overrides these.
  virtual std::string get_address(const std::string& record, AddressFamily family) {
    if (family != AddressFamily::ipv4) throw std::logic_error("this registry keeps no IPv6 addresses");
    return get_value(record);
  }
  virtual void set_address(const std::string& record, AddressFamily family, const std::string& value) {
    if (family != AddressFamily::ipv4) throw std::logic_error("this registry keeps no IPv6 addresses");
    set_value(record, value);
  }
  // Deletes the record at the registry where it holds what `maintained` says
  // of each family the record keeps (the address the node kept), and only then.
  virtual Removal remove(const std::string& record, const std::map<AddressFamily, std::string>& maintained) {
    (void)record;
    (void)maintained;
    throw std::logic_error("this registry cannot delete records");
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

// Keeps each of its domains' delegations current at a registrar.
class RegistrarPlugin {
 public:
  virtual ~RegistrarPlugin() = default;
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
  std::string subject;  // stable, unique within the authentication kind
  std::string display_name;
  std::vector<Grant> grants;

  friend bool operator==(const Identity&, const Identity&) = default;
};

struct SignIn {
  std::string redirect_url;  // where the browser goes to sign in
  std::string state;         // kept by the daemon in the session, handed back to finish_sign_in
};

// Signs people in for the API and the dashboard.
class AuthenticationPlugin {
 public:
  virtual ~AuthenticationPlugin() = default;
  // Starts a sign-in that returns to `return_to` when done.
  virtual SignIn start_sign_in(const std::string& return_to) = 0;
  // Finishes it from the parameters the return carried; throws if it fails.
  virtual Identity finish_sign_in(const std::map<std::string, std::string>& returned, const std::string& state) = 0;
  // The identity behind a bearer token, for automation; throws if it is not valid.
  virtual Identity verify_bearer(const std::string& token) = 0;
};

// One setting a kind reads, for the dashboard's forms and for telling its
// secrets apart. The kind still reads and checks its own block; this only
// describes it.
enum class SettingKind : std::uint8_t { text = 1, secret = 2, number = 3, toggle = 4, list = 5, map = 6 };

struct SettingSchema {
  const char* key;  // within the kind's block; dotted for a nested one
  SettingKind kind;
  const char* description;
  bool required;
  const char* default_value;  // as YAML, or null
};

using SettingsSchema = std::span<const SettingSchema>;

}  // namespace manannan
