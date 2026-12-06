# Writing plugins

Manannan loads four kinds of plugin:

- A **source** produces the value to publish: the public IPv4 address, and
  the IPv6 address where it can.
- A **registry** holds one or more records that should match that value, for
  example DNS A and AAAA records.
- A **registrar** keeps a domain's delegation current at its registrar: the
  name servers, their glue, and the DS records.
- An **authentication** plugin signs people in to the API and the dashboard.

Each plugin is a shared library (`.so`) in one of the directories listed under
`manannan.plugin_directories`.

## Contract

Include `manannan/plugin.h` (in the `manannan-dev` package, or installed to
`/usr/local/include` by a source install) and implement one of these
interfaces:

```cpp
class SourcePlugin : public Plugin {
  virtual std::string get_value() = 0;          // the public IPv4 address
  virtual std::string get_ipv6_value();         // optional: "" by default
};

class RegistryPlugin : public Plugin {
  virtual std::vector<std::string> records() const = 0;
  virtual std::string get_value(const std::string& record) = 0;  // IPv4; "" when unset
  virtual void set_value(const std::string& record, const std::string& value) = 0;
  // Optional, for AAAA: the families kept for a record (IPv4 alone by
  // default), and the value per family (IPv4 is get_value and set_value).
  virtual std::vector<AddressFamily> families(const std::string& record) const;
  virtual std::string get_address(const std::string& record, AddressFamily family);
  virtual void set_address(const std::string& record, AddressFamily family, const std::string& value);
};

class RegistrarPlugin : public Plugin {
  virtual std::vector<std::string> domains() const = 0;
  virtual bool sets_ds() const = 0;  // whether the registrar's API takes DS records
  virtual Delegation get_delegation(const std::string& domain) = 0;
  virtual void set_delegation(const std::string& domain, const Delegation& delegation) = 0;
};

class AuthenticationPlugin : public Plugin {
  virtual SignIn start_sign_in(const std::string& return_to) = 0;
  virtual Identity finish_sign_in(const std::map<std::string, std::string>& returned, const std::string& state) = 0;
  virtual Identity verify_bearer(const std::string& token) = 0;
};
```

A `Delegation` is the name servers, the glue for name servers inside the
domain, and the DS records. An `Identity` is a stable subject, a display
name and its grants: administrator, editor or read-only, each over named
zones or all of them. Every method may throw; the message is logged.

Export a descriptor with C linkage:

```cpp
const manannan::SettingSchema settings[] = {
    {"records", manannan::SettingKind::list, "the records kept", true, nullptr},
    {"ttl", manannan::SettingKind::number, "default TTL in seconds", false, "60"},
};
const manannan::PluginDescriptor descriptor{
    manannan::plugin_abi_version, manannan::PluginType::registry,
    "my_registry", "registry.my_registry", create, destroy,
    settings, sizeof(settings) / sizeof(settings[0])};

extern "C" __attribute__((visibility("default")))
const manannan::PluginDescriptor* manannan_plugin_descriptor() { return &descriptor; }
```

- `name` is what users list under `manannan.source` or `manannan.registries`.
- `yaml_root` is a dotted path into the configuration file. Manannan passes the
  node found there to `create`. Startup fails if the node is missing.
- `create` receives that node and a logger that prefixes messages with the
  plugin name. It returns a new plugin object, or throws with a message
  explaining what is wrong.
- `destroy` deletes an object returned by `create`.
- `settings` describes the plugin's block, one entry per setting (a key,
  dotted for a nested one; its kind; what it is; whether it is required; a
  default as YAML). The plugin still reads and checks its block itself.
  A setting of kind `secret` (a credential) is never put in the store: it
  stays in each node's `secrets.yaml`, for the plugin's block and for each
  record. A registry that leaves the schema out is not put in the store at
  all, since nothing says which of its settings are secret, and stays in
  each node's own configuration.
- In the store, a registry's records are bound to nodes, and each node
  passes the plugin only the records bound to it, so `records()` may list
  fewer records than the cluster keeps.

## Behaviour

- On each cycle Manannan calls the source once, and asks it for an IPv6
  address when some record keeps AAAA or, with the store open, to record
  the node's addresses. It then reads every record of
  every registry in each family the registry keeps for it, and writes those
  whose value differs.
- A source with no IPv6 address leaves AAAA records as they are. A failure to
  read it is the AAAA records' alone: they back off and park as any record
  does.
- An exception from reading or writing a record is logged against that record
  (`registry:record`, or `registry:record AAAA`) and does not affect other
  records. A record that keeps failing is retried less often, from one
  cadence up to 64, and is parked after 8 failures in a row (see
  [running.md](running.md)). An exception from the source's IPv4 address
  backs off the whole cycle the same way.
- Plugins are loaded with `RTLD_LOCAL` and stay loaded until shutdown.
- The interface uses C++ types, so a plugin must be built with the same
  compiler family, C++ standard library and yaml-cpp as Manannan.
- The current ABI version is 3. It keeps version 2's interface, so a source
  or registry written for 2 builds unchanged, but it must be rebuilt: plugins
  built for another version are skipped.

## Building

Build the plugin as a CMake `MODULE` library without the `lib` prefix, and
install it into the plugin directory. See `plugins/aws_route53/CMakeLists.txt`
for an example.
