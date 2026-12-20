# Plugins

Manannan has four kinds of plugin:

- A **source** produces the value to publish: the public IPv4 address, and
  the IPv6 address where it can.
- A **registry** holds one or more records that should match that value, for
  example DNS A and AAAA records.
- A **registrar** keeps a domain's delegation current at its registrar: the
  name servers, their glue, and the DS records.
- An **authentication** plugin signs people in to the API and the dashboard.

Since 0.6.0 every plugin is a C++20 class built into the daemon: nothing is
loaded at run time, and no headers are installed for outside plugins. The
built-in ones are the sources `amazon_check_ip` and `cloudflare_trace`, and
the registry `aws_route53`. `manannan.plugin_directories`, read before
0.6.0, is accepted and unused.

## Contract

A plugin implements one of the interfaces in
`manannan/include/manannan/plugin.h`:

```cpp
class SourcePlugin {
  virtual std::string get_value() = 0;          // the public IPv4 address
  virtual std::string get_ipv6_value();         // optional: "" by default
};

class RegistryPlugin {
  virtual std::vector<std::string> records() const = 0;
  virtual std::string get_value(const std::string& record) = 0;  // IPv4; "" when unset
  virtual void set_value(const std::string& record, const std::string& value) = 0;
  // Optional, for AAAA: the families kept for a record (IPv4 alone by
  // default), and the value per family (IPv4 is get_value and set_value).
  virtual std::vector<AddressFamily> families(const std::string& record) const;
  virtual std::string get_address(const std::string& record, AddressFamily family);
  virtual void set_address(const std::string& record, AddressFamily family, const std::string& value);
  // Optional: deletes a record no longer kept, where it still holds the
  // address the node kept in each family; throws by default.
  virtual Removal remove(const std::string& record, const std::map<AddressFamily, std::string>& maintained);
};

class RegistrarPlugin {
  virtual std::vector<std::string> domains() const = 0;
  virtual bool sets_ds() const = 0;  // whether the registrar's API takes DS records
  virtual Delegation get_delegation(const std::string& domain) = 0;
  virtual void set_delegation(const std::string& domain, const Delegation& delegation) = 0;
};

class AuthenticationPlugin {
  virtual SignIn start_sign_in(const std::string& return_to) = 0;
  virtual Identity finish_sign_in(const std::map<std::string, std::string>& returned, const std::string& state) = 0;
  virtual Identity verify_bearer(const std::string& token) = 0;
};
```

A `Delegation` is the name servers, the glue for name servers inside the
domain, and the DS records. An `Identity` is a stable subject, a display
name and its grants: administrator, editor or read-only, each over named
zones or all of them. Every method may throw; the message is logged.

## Adding one

A plugin lives in `plugins/<name>/` as a static library the daemon links,
in its own namespace, and offers:

- `Settings read_settings(const YAML::Node& block)`: its block (at
  `source.<name>` or `registry.<name>`) read and checked into a settings
  struct, throwing `std::runtime_error` with a message for anything that
  cannot be used. A plugin that reads the environment (for `${NAME}`
  references, say) takes Dannan's `config::Environment` here.
- `SettingsSchema schema()`: its settings described, one `SettingSchema`
  per setting (a key, dotted for a nested one; its kind; what it is;
  whether it is required; a default as YAML). A setting of kind `secret`
  (a credential) is never put in the store: it stays in each node's
  `secrets.yaml`, for the plugin's block and for each record.
- `dannan::http::ClientOptions client_options(const Settings&,
  dannan::listen::TlsTuning tuning, dannan::crypto::Relaxation relaxation)`,
  when it makes HTTP requests: the connection's limits and TLS. The root
  hands in `tuning` (the Suite's groups and signature algorithms, and the
  logger) and the connection's own relaxation, read from
  `tls.relaxations.<name>.refuse`, where the plugin names it with
  `relaxation_name` and `relaxation_allows`. Anything classical the external
  system forces is taken under that relaxation alone, through
  `ecdsa_external_tls` or `rsa_external_tls` (manannan/exchange.h). TLS
  refuses RSA anywhere in the chain by default; a plugin allows it only for
  an external system that serves nothing else, and says so.
- The class, constructed from its settings and its ports: Dannan's
  `http::Requester` for its connection, the executor the exchanges run on,
  its logger, and whatever else it needs from outside (`aws_route53` takes
  a `WallClock` to date its signatures). It creates none of them.
  `manannan/exchange.h` waits for one exchange from the service's thread.

The composition root, `manannan/daemon/node.cpp`, constructs it by name
(`make_source`, `make_registry`, and `registry_schema` for its schema) and
builds a Dannan HTTP client with its `client_options` for it. Tests give it
a fake `Requester` (`manannan/test/fixtures/requester.h`).

## Behaviour

- In the store, a registry's records are bound to nodes, and each node
  passes the plugin only the records bound to it, so `records()` may list
  fewer records than the cluster keeps.
- A record removed through the admin API is deleted at its registry by
  `remove()`: the plugin deletes it only where every family the record keeps
  holds exactly the address in `maintained`, and answers `removed`;
  `absent` when nothing is there; and `differs`, deleting nothing, when
  something else is (a family with no address in `maintained` holds
  something the node never wrote). A registry that cannot delete keeps the default,
  which throws, and the removal stays owed. `aws_route53` deletes the record
  set with its own TTL and values, so Route 53 refuses the change if the set
  moved in between.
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
