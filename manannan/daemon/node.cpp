//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/node.h"

#include <dagda/domain/storage_key.h>
#include <dagda/domain/wrap.h>
#include <dagda/lease/keeper.h>
#include <dagda/node.h>
#include <dagda/store/local_store_files.h>
#include <dannan/admin/api.h>
#include <dannan/admin/common.h>
#include <dannan/admin/dannan_routes.h>
#include <dannan/admin/sign_on.h>
#include <dannan/admin/tokens.h>
#include <dannan/agree/registers.h>
#include <dannan/config/config.h>
#include <dannan/config/node_settings.h>
#include <dannan/context.h>
#include <dannan/contract/time_source.h>
#include <dannan/crypto/algorithm.h>
#include <dannan/crypto/openssl/adapters.h>
#include <dannan/crypto/openssl/standard.h>
#include <dannan/crypto/relaxation.h>
#include <dannan/dns/resolver.h>
#include <dannan/encoding/base.h>
#include <dannan/http/server.h>
#include <dannan/http/static_site.h>
#include <dannan/identity/cluster_key.h>
#include <dannan/identity/key_custody.h>
#include <dannan/identity/node_id.h>
#include <dannan/identity/node_identity.h>
#include <dannan/identity/password.h>
#include <dannan/listen/certificates.h>
#include <dannan/listen/listener.h>
#include <dannan/membership/node_record.h>
#include <dannan/sched/work.h>
#include <dannan/sched/worker_pool.h>
#include <dannan/status/readiness.h>
#include <dannan/storage/file_system.h>
#include <dannan/supervise/node_program.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <boost/asio/thread_pool.hpp>
#include <boost/json/serialize.hpp>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "amazon_check_ip.h"
#include "aws_route53.h"
#include "cloudflare_trace.h"
#include "manannan/admin/local_administrator.h"
#include "manannan/admin/mount.h"
#include "manannan/admin/store_backend.h"
#include "manannan/daemon/admin_certificate.h"
#include "manannan/daemon/admin_log.h"
#include "manannan/daemon/clock.h"
#include "manannan/daemon/config.h"
#include "manannan/daemon/dagda_store.h"
#include "manannan/daemon/dns_server.h"
#include "manannan/daemon/duration.h"
#include "manannan/daemon/forwarder.h"
#include "manannan/daemon/founding.h"
#include "manannan/daemon/key_roll.h"
#include "manannan/daemon/late_inbox.h"
#include "manannan/daemon/majority.h"
#include "manannan/daemon/migrate.h"
#include "manannan/daemon/owed_writes.h"
#include "manannan/daemon/rollover.h"
#include "manannan/daemon/secret_files.h"
#include "manannan/daemon/service.h"
#include "manannan/daemon/store.h"
#include "manannan/daemon/threshold.h"
#include "manannan/daemon/transfers.h"
#include "manannan/daemon/updates.h"
#include "manannan/daemon/upstream.h"
#include "manannan/daemon/zones.h"
#include "manannan/dns/recursor.h"
#include "manannan/exchange.h"
#include "manannan/frost/frost_ed25519.h"
#include "manannan/loggers/logger_dannan.h"
#include "manannan/version.h"

namespace manannan::daemon {
namespace {

using Kind = dannan::config::Setting::Kind;

void add(dannan::config::Reader& reader, const std::string& key, Kind kind, const std::string& what) {
  reader.settings.push_back({key, kind, "--" + flag_name(key), environment_name(key), what});
}

// The TLS relaxations (Decision 39), by name and what each lets through, in
// RelaxationSettings' order: the external systems' (named by their kinds)
// and the admin listener's certificate for browsers.
const std::array<std::pair<const char*, const char*>, 4> tls_relaxations{{
    {check_ip::relaxation_name, check_ip::relaxation_allows},
    {aws::relaxation_name, aws::relaxation_allows},
    {trace::relaxation_name, trace::relaxation_allows},
    {"admin.browser", "the admin listener's ECDSA certificate, for browsers, which take no ML-DSA certificate"},
}};

// Manannan's own settings, beside Dannan's (cluster.*, log.*, node.*). The
// kinds' blocks (source.<kind>, registry.<kind>) are read from the files
// as 0.4 read them, until they move into the store: each is a node setting,
// read whole and only from the files, so the reader does not warn of it.
void add_settings(dannan::config::Reader& reader) {
  reader.settings.push_back({"source", Kind::node, "", "", "the sources' blocks, source.<kind>"});
  reader.settings.push_back({"registry", Kind::node, "", "", "the registries' blocks, registry.<kind>"});
  reader.settings.push_back(
      {"update_keys", Kind::node, "", "", "the certbot inis this node keeps through an update key's roll, update_keys.<key>.certbot_ini"});
  add(reader, "manannan.cadence", Kind::value, "an interval: a number with ms, s, m or h");
  add(reader, "manannan.source", Kind::value, "the source: amazon_check_ip or cloudflare_trace");
  add(reader, "manannan.registries", Kind::list, "the registries: aws_route53");
  // Read before 0.6.0 built the kinds in; taken so that an older configuration loads, and unused.
  add(reader, "manannan.plugin_directories", Kind::list, "unused since 0.6.0");
  add(reader, "dns.listen", Kind::list, "addresses to answer DNS on, ADDRESS:PORT or [ADDRESS]:PORT");
  add(reader, "cluster.genesis", Kind::list,
      "the node ids, 32 hex digits, that found the cluster's agreement: the same on every node for the cluster's life (default: a cluster of one's own "
      "node, otherwise none)");
  add(reader, "dns.rate_limit", Kind::value, "responses a second to one client prefix over UDP, 0 for no limit");
  add(reader, "dns.internal_networks", Kind::list, "networks answered the internal record sets, ADDRESS/PREFIX");
  add(reader, "dns.update_records", Kind::value, "the most records an update may carry, every section's together, 1 to 13104 (default 13104, any message)");
  add(reader, "dns.update_queue", Kind::value, "updates waiting for the update thread before more go unanswered, 1 to 1048576 (default 64)");
  add(reader, "dns.tcp_connections", Kind::value, "DNS connections over TCP held at once, 1 to 1048576 (default 256)");
  add(reader, "dns.tcp_per_client", Kind::value, "DNS connections over TCP one address may hold, 1 to 1048576 (default 16)");
  add(reader, "dns.tcp_timeout", Kind::value, "how long an idle DNS connection over TCP is kept, a number with ms, s, m or h (default 10s)");
  add(reader, "dns.transfer_timeout", Kind::value, "how long each message of a zone transfer may take to write, a number with ms, s, m or h (default 500ms)");
  add(reader, "dns.change_tries", Kind::value,
      "how often a change to a zone, overtaken by another, is decided again before it is given up, 1 to 1048576 (default 8)");
  add(reader, "dns.change_deadline", Kind::value,
      "how long a change to a zone may take, an update's from its arrival, its wait for a reseed included, a number with ms, s, m or h (default 30s)");
  add(reader, "dns.materialise_interval", Kind::value,
      "how long a bound or service record set's stored value stands before a pass may store another, which transfers serve, 1s to 1h, a number with ms, "
      "s, m or h (default 60s)");
  add(reader, "dns.snapshot_entries", Kind::value,
      "a journalled zone's snapshot every this many serials, which a node builds from, 1 to 4294967296 (default 1000)");
  add(reader, "dns.snapshot_octets", Kind::value,
      "or once this many octets of changes are applied since the last snapshot, 0 for none, to 1099511627776 (default 16777216)");
  add(reader, "dns.journal_octets", Kind::value, "the octets of changes kept below a zone's newest snapshot, for IXFR, 0 to 1099511627776 (default 104857600)");
  add(reader, "dns.journal_depth", Kind::value, "the changes kept below a zone's newest snapshot, for IXFR, 2 to 4294967296 (default 20)");
  add(reader, "dns.version", Kind::value, "the TXT answered in class CH at version.bind and version.server, at most 255 octets (default: refused)");
  add(reader, "dns.hostname", Kind::value, "the TXT answered in class CH at hostname.bind, at most 255 octets (default: refused)");
  add(reader, "dns.server_id", Kind::value, "the TXT answered in class CH at id.server, at most 255 octets (default: refused)");
  add(reader, "resolver.listen", Kind::list, "internal addresses a resolver answers on, ADDRESS:PORT or [ADDRESS]:PORT");
  add(reader, "resolver.forwarders", Kind::list, "the resolvers it forwards to, ADDRESS:PORT or [ADDRESS]:PORT");
  add(reader, "resolver.queue", Kind::value, "queries waiting for recursion before more go unanswered, 1 to 1048576 (default 256)");
  add(reader, "resolver.validate", Kind::toggle, "whether recursion validates DNSSEC from the root's trust anchors (default true)");
  add(reader, "admin.listen", Kind::list, "addresses the admin API answers HTTPS on, ADDRESS:PORT or [ADDRESS]:PORT");
  add(reader, "admin.public", Kind::toggle, "whether admin.listen may name public addresses (default false)");
  add(reader, "admin.certificate", Kind::value, "the admin listener's certificate chain, PEM, leaf first (default: one the node makes)");
  add(reader, "admin.key", Kind::value, "the admin listener's private key, PEM");
  add(reader, "admin.body_limit", Kind::value, "the most body an admin API request may carry, in octets, 1024 to 1073741824 (default 65536)");
  add(reader, "admin.batch_limit", Kind::value, "the most body a change batch may carry, in octets, 1024 to 1073741824 (default 1048576)");
  add(reader, "dnssec.retire_after", Kind::value,
      "how long a key-signing key holder goes unheard before the majority retires it for good: a number with ms, s, m or h (default 24h)");
  add(reader, "admin.plugin", Kind::value,
      "the directory holding the admin screens' Tir Admin plugin and its tir-admin.json (default the packaged one; none there: no screens)");
  add(reader, "admin.local", Kind::toggle, "whether the local administrator may sign in (default true)");
  reader.settings.push_back({"admin.tokens", Kind::node, "", "", "bearer tokens for automation: a list of {subject, name, sha3_256, scopes}"});
  reader.settings.push_back({"admin.limits", Kind::node, "", "", "callers limited to some zones: a list of {subject, zones}"});
  add(reader, "admin.cors_origins", Kind::list, "the origins a browser may call the admin API from (default none)");
  add(reader, "admin.step_up", Kind::list, "admin routes, \"METHOD pattern\", that take only a credential with one of admin.step_up_acr's acr values");
  add(reader, "admin.step_up_acr", Kind::list, "the acr values admin.step_up's routes take");
  // Each relaxation of external security for compatibility (Decision 39) can be refused.
  add(reader, "relaxations.dnssec.nsec3.refuse", Kind::toggle,
      "refuse NSEC3's SHA-1: sign zones with NSEC and accept only NSEC denials (default false; Decision 40)");
  add(reader, "relaxations.dnssec.sign.refuse", Kind::toggle,
      "refuse classical DNSSEC signing: this node signs nothing and serves its zones unsigned (default false; Decision 39)");
  add(reader, "relaxations.dnssec.validate.refuse", Kind::toggle,
      "refuse classical DNSSEC signatures when validating: every signed zone fails validation (default false; Decision 39)");
  add(reader, "relaxations.sealing.x25519.refuse", Kind::toggle,
      "refuse opening what 0.5 sealed with X25519 alone: those update keys and shares are not read (default false; Decision 44)");
  add(reader, "relaxations.sealing.custody_v1.refuse", Kind::toggle,
      "refuse opening what was sealed to custody version 1's key: those update keys and shares are not read (default false; Decision 79)");
  // The TLS ones, each connection's own, under Dannan's tls.relaxations.<name>.refuse.
  for (const auto& [name, allows] : tls_relaxations) dannan::supervise::add_relaxation_setting(reader, "MANANNAN", name, allows);
}

// The relaxations of external security (Decision 39), each accepted unless
// its refuse setting says otherwise.
struct RelaxationSettings {
  dannan::crypto::Relaxation dnssec_nsec3;
  dannan::crypto::Relaxation dnssec_validate;
  dannan::crypto::Relaxation dnssec_sign;
  dannan::crypto::Relaxation sealing_x25519;
  dannan::crypto::Relaxation sealing_custody_v1;
  // TLS, each named by its connection: the external systems' chains, and the admin listener's
  // own ECDSA certificate for browsers.
  dannan::crypto::Relaxation aws_checkip;
  dannan::crypto::Relaxation aws_route53;
  dannan::crypto::Relaxation cloudflare_trace;
  dannan::crypto::Relaxation admin_browser;
};

RelaxationSettings relaxation_settings(const dannan::config::Settings& settings) {
  const auto tls = [&settings](std::size_t at) {
    return dannan::supervise::relaxation_setting(settings, tls_relaxations[at].first, tls_relaxations[at].second);
  };
  return {{"dnssec.nsec3", "SHA-1, the only hash RFC 5155 defines; set relaxations.dnssec.nsec3.refuse to use NSEC alone",
           settings.toggle("relaxations.dnssec.nsec3.refuse").value_or(false)},
          {"dnssec.validate",
           "a classical DNSSEC signature (RSA, ECDSA or EdDSA: DNSSEC has no post-quantum algorithm); set relaxations.dnssec.validate.refuse to refuse them",
           settings.toggle("relaxations.dnssec.validate.refuse").value_or(false)},
          {"dnssec.sign",
           "Ed25519 (algorithm 15), a classical signature: DNSSEC has no post-quantum algorithm; set relaxations.dnssec.sign.refuse to serve zones unsigned",
           settings.toggle("relaxations.dnssec.sign.refuse").value_or(false)},
          {"sealing.x25519",
           "a value 0.5 sealed with X25519 alone, opened to be sealed again post-quantum; set relaxations.sealing.x25519.refuse to leave it unread",
           settings.toggle("relaxations.sealing.x25519.refuse").value_or(false)},
          {"sealing.custody_v1",
           "a value sealed to custody version 1's key (0.5's derivation), opened to be sealed again; set relaxations.sealing.custody_v1.refuse to leave it "
           "unread",
           settings.toggle("relaxations.sealing.custody_v1.refuse").value_or(false)},
          tls(0),
          tls(1),
          tls(2),
          tls(3)};
}

// The admin API's listener (spec 11.2, Decision 32): none unless
// admin.listen names addresses, each internal unless admin.public is true.
// The operator's certificate, or one the node makes in its state directory.
struct AdminSettings {
  std::vector<std::string> listen;
  std::filesystem::path certificate;
  std::filesystem::path key;
  std::filesystem::path state;  // where a made certificate is kept
  bool local = true;            // the local administrator's sign-in
  // The most body the admin API reads: every route's, and a change batch's.
  std::uint64_t body_limit = 64 * 1024;
  std::uint64_t batch_limit = 1024 * 1024;
  // The kit's (Decisions 143, 144): bearer tokens, zone limits, CORS and step-up.
  std::vector<dannan::admin::Token> tokens;
  std::vector<admin::Limit> limits;
  std::vector<std::string> cors_origins;
  std::vector<std::string> step_up;
  std::vector<std::string> step_up_acr;
  // The node's NodeConfig::clock_offset_bound, for the kit's clock route.
  std::chrono::milliseconds clock_offset_bound{};
  // The Tir Admin plugin's directory (the screens), and the cluster's id, 32 hex digits, for /api/v1/cluster.
  std::filesystem::path plugin = MANANNAN_DEFAULT_PLUGIN;
  std::string cluster_id;
};

// admin.tokens as the kit's TokenStore: the configured list, fixed for the
// process (a change is a restart).
class ConfiguredTokens final : public dannan::admin::TokenStore {
 public:
  explicit ConfiguredTokens(std::vector<dannan::admin::Token> tokens) : _tokens(std::move(tokens)) {}
  std::vector<dannan::admin::Token> tokens() override { return _tokens; }

 private:
  const std::vector<dannan::admin::Token> _tokens;
};

// admin.limits: a list of {subject, zones}, each subject named once.
std::vector<admin::Limit> limits_from(const dannan::config::Settings& settings) {
  const auto node = settings.node("admin.limits");
  std::vector<admin::Limit> limits;
  if (!node) return limits;
  const auto refused = [&] { return settings.refuse("admin.limits", "a list of {subject, zones: [ZONE, ...]}, each subject once"); };
  if (!node.IsSequence()) throw refused();
  for (const auto& row : node) {
    if (!row.IsMap() || row.size() != 2 || !row["subject"] || !row["subject"].IsScalar() || !row["zones"] || !row["zones"].IsSequence()) throw refused();
    admin::Limit limit{row["subject"].as<std::string>(), {}};
    for (const auto& zone : row["zones"]) {
      if (!zone.IsScalar()) throw refused();
      limit.zones.push_back(zone.as<std::string>());
    }
    if (limit.subject.empty() || std::any_of(limits.begin(), limits.end(), [&](const admin::Limit& held) { return held.subject == limit.subject; }))
      throw refused();
    limits.push_back(std::move(limit));
  }
  return limits;
}

// The key-signing key's settings (Decision 67).
struct KeySettings {
  std::chrono::milliseconds retire_after{std::chrono::hours(24)};
};

KeySettings key_settings(const dannan::config::Settings& settings) {
  KeySettings keys;
  if (const auto text = settings.text("dnssec.retire_after")) {
    try {
      keys.retire_after = parse_duration(*text);
    } catch (const std::invalid_argument&) {
      throw settings.refuse("dnssec.retire_after", "a number with ms, s, m or h");
    }
    if (keys.retire_after <= std::chrono::milliseconds(0)) throw settings.refuse("dnssec.retire_after", "more than nothing");
  }
  return keys;
}

AdminSettings admin_settings(const dannan::config::Settings& settings) {
  AdminSettings admin;
  admin.listen = settings.list("admin.listen");
  const bool open = settings.toggle("admin.public").value_or(false);
  for (const auto& text : admin.listen) {
    std::string host;
    try {
      host = parse_listen(text).first;
    } catch (const std::invalid_argument&) {
      throw settings.refuse("admin.listen", "ADDRESS:PORT or [ADDRESS]:PORT");
    }
    if (!open && !internal_address(host))
      throw settings.refuse("admin.listen", "an internal ADDRESS:PORT (loopback, private, link-local or unique local), or admin.public: true to open it");
  }
  if (const auto chain = settings.text("admin.certificate")) admin.certificate = *chain;
  if (const auto key = settings.text("admin.key")) admin.key = *key;
  if (admin.certificate.empty() != admin.key.empty())
    throw settings.refuse(admin.key.empty() ? "admin.key" : "admin.certificate", "admin.certificate and admin.key together, or neither");
  // No authentication plugin is configured yet, so the local administrator is on unless turned off.
  admin.local = settings.toggle("admin.local").value_or(true);
  if (const auto limit = settings.number("admin.body_limit", 1024, 1 << 30)) admin.body_limit = static_cast<std::uint64_t>(*limit);
  if (const auto limit = settings.number("admin.batch_limit", 1024, 1 << 30)) admin.batch_limit = static_cast<std::uint64_t>(*limit);
  if (const auto tokens = settings.node("admin.tokens")) try {
      admin.tokens = dannan::admin::tokens_from(tokens);
    } catch (const std::exception& error) {
      throw settings.refuse("admin.tokens", std::string("a list of {subject, name, sha3_256, scopes}: ") + error.what());
    }
  admin.limits = limits_from(settings);
  admin.cors_origins = settings.list("admin.cors_origins");
  admin.step_up = settings.list("admin.step_up");
  for (const auto& route : admin.step_up)
    if (!admin::is_route(route)) throw settings.refuse("admin.step_up", "admin routes as \"METHOD pattern\": no route " + route);
  admin.step_up_acr = settings.list("admin.step_up_acr");
  if (const auto plugin = settings.path_of("admin.plugin")) admin.plugin = *plugin;
  if (!admin.step_up.empty() && admin.step_up_acr.empty()) throw settings.refuse("admin.step_up_acr", "the acr values admin.step_up's routes take");
  return admin;
}

// What the made certificate names: this host, localhost, and each address
// listened on but the unspecified ones.
std::vector<std::string> admin_names(const std::vector<std::string>& listen) {
  std::vector<std::string> names;
  char host[256] = {};
  if (::gethostname(host, sizeof host - 1) == 0 && host[0]) names.emplace_back(host);
  names.emplace_back("localhost");
  for (const auto& text : listen) {
    const auto address = parse_listen(text).first;
    if (address != "0.0.0.0" && address != "::" && std::find(names.begin(), names.end(), address) == names.end()) names.push_back(address);
  }
  return names;
}

// The resolver for internal clients (spec 8.4): none unless resolver.listen
// names addresses, each internal (never a public one), and
// resolver.forwarders names where it forwards. Throws ConfigError.
struct ResolverSettings {
  DnsServerSettings server;
  ForwarderSettings forwarder;
  bool validate = true;
  std::size_t queue = 256;  // queries waiting for recursion (resolver.queue)
};

std::optional<ResolverSettings> resolver_settings(const dannan::config::Settings& settings, const DnsServerSettings& dns) {
  const auto listen = settings.list("resolver.listen");
  const auto forwarders = settings.list("resolver.forwarders");
  if (listen.empty() && forwarders.empty()) return std::nullopt;
  for (const auto& text : listen) {
    try {
      if (!internal_address(parse_listen(text).first)) throw std::invalid_argument("public");
    } catch (const std::invalid_argument&) {
      throw settings.refuse("resolver.listen", "an internal ADDRESS:PORT (loopback, private, link-local or unique local), never a public one");
    }
  }
  // Without forwarders it recurses from the roots.
  if (listen.empty()) throw settings.refuse("resolver.listen", "the internal addresses the resolver answers on, with resolver.forwarders");
  for (const auto& text : forwarders) {
    try {
      parse_listen(text);
    } catch (const std::invalid_argument&) {
      throw settings.refuse("resolver.forwarders", "ADDRESS:PORT or [ADDRESS]:PORT");
    }
  }
  ResolverSettings out;
  out.server = dns;
  out.server.listen = listen;
  out.forwarder.servers = forwarders;
  out.validate = settings.toggle("resolver.validate").value_or(true);
  if (const auto queue = settings.number("resolver.queue", 1, 1048576)) out.queue = static_cast<std::size_t>(*queue);
  return out;
}

// The DNS server's settings: none, so no listener, unless dns.listen names
// addresses (Decision 28). Throws ConfigError for a value that cannot be used.
DnsServerSettings dns_settings(const dannan::config::Settings& settings) {
  DnsServerSettings dns;
  dns.listen = settings.list("dns.listen");
  for (const auto& text : dns.listen) {
    try {
      parse_listen(text);
    } catch (const std::invalid_argument&) {
      throw settings.refuse("dns.listen", "ADDRESS:PORT or [ADDRESS]:PORT");
    }
  }
  if (const auto limit = settings.number("dns.rate_limit", 0, 1000000)) dns.rate.responses_per_second = static_cast<std::uint32_t>(*limit);
  if (const auto records = settings.number("dns.update_records", 1, static_cast<std::int64_t>(default_update_records)))
    dns.update_records = static_cast<std::size_t>(*records);
  if (const auto queue = settings.number("dns.update_queue", 1, 1048576)) dns.update_queue = static_cast<std::size_t>(*queue);
  if (const auto held = settings.number("dns.tcp_connections", 1, 1048576)) dns.tcp_connections = static_cast<std::size_t>(*held);
  if (const auto held = settings.number("dns.tcp_per_client", 1, 1048576)) dns.tcp_per_client = static_cast<std::size_t>(*held);
  if (const auto tries = settings.number("dns.change_tries", 1, 1048576)) dns.change_tries = static_cast<int>(*tries);
  if (const auto every = settings.number("dns.snapshot_entries", 1, std::int64_t{1} << 32)) dns.snapshot_entries = static_cast<std::uint64_t>(*every);
  if (const auto octets = settings.number("dns.snapshot_octets", 0, std::int64_t{1} << 40)) dns.snapshot_octets = static_cast<std::uint64_t>(*octets);
  if (const auto octets = settings.number("dns.journal_octets", 0, std::int64_t{1} << 40)) dns.journal_octets = static_cast<std::uint64_t>(*octets);
  if (const auto depth = settings.number("dns.journal_depth", 2, std::int64_t{1} << 32)) dns.journal_depth = static_cast<std::uint64_t>(*depth);
  if (const auto text = settings.text("dns.tcp_timeout")) {
    try {
      dns.tcp_timeout = parse_duration(*text);
    } catch (const std::invalid_argument&) {
      throw settings.refuse("dns.tcp_timeout", "a number with ms, s, m or h");
    }
    if (dns.tcp_timeout <= std::chrono::milliseconds(0)) throw settings.refuse("dns.tcp_timeout", "more than nothing");
  }
  if (const auto text = settings.text("dns.transfer_timeout")) {
    try {
      dns.transfer_timeout = parse_duration(*text);
    } catch (const std::invalid_argument&) {
      throw settings.refuse("dns.transfer_timeout", "a number with ms, s, m or h");
    }
    if (dns.transfer_timeout <= std::chrono::milliseconds(0)) throw settings.refuse("dns.transfer_timeout", "more than nothing");
  }
  if (const auto text = settings.text("dns.change_deadline")) {
    try {
      dns.change_deadline = parse_duration(*text);
    } catch (const std::invalid_argument&) {
      throw settings.refuse("dns.change_deadline", "a number with ms, s, m or h");
    }
    if (dns.change_deadline <= std::chrono::milliseconds(0)) throw settings.refuse("dns.change_deadline", "more than nothing");
  }
  if (const auto text = settings.text("dns.materialise_interval")) {
    try {
      dns.materialise_interval = parse_duration(*text);
    } catch (const std::invalid_argument&) {
      throw settings.refuse("dns.materialise_interval", "a number with ms, s, m or h");
    }
    if (dns.materialise_interval < std::chrono::seconds(1) || dns.materialise_interval > std::chrono::hours(1))
      throw settings.refuse("dns.materialise_interval", "from 1s to 1h");
  }
  // RFC 4892: what the server says of itself in class CH, one TXT string each.
  for (const auto& [name, into] : {std::pair{"dns.version", &dns.engine.chaos.version}, std::pair{"dns.hostname", &dns.engine.chaos.hostname},
                                   std::pair{"dns.server_id", &dns.engine.chaos.server_id}}) {
    if (const auto text = settings.text(name)) {
      if (text->size() > 255) throw settings.refuse(name, "at most 255 octets");
      *into = *text;
    }
  }
  dns.internal_networks = settings.list("dns.internal_networks");
  for (const auto& text : dns.internal_networks) {
    try {
      parse_network(text);
    } catch (const std::invalid_argument&) {
      throw settings.refuse("dns.internal_networks", "ADDRESS/PREFIX");
    }
  }
  return dns;
}

// The agreement's genesis set (cluster.genesis): the same node ids on every
// node, fixed for the cluster's life, used once to found each space (Dannan's
// docs/guide/founding.md); the first node alone is enough, as admission moves
// each slot onto the nodes that join. A cluster of one is its own. None: this
// node agrees nothing, and keeps the serial without the journal.
std::vector<dannan::identity::NodeId> agreement_genesis(const dannan::config::Settings& settings, const dannan::NodeConfig& node, bool of_one,
                                                        dannan::storage::FileSystem& files, dannan::crypto::Entropy& entropy) {
  std::vector<dannan::identity::NodeId> genesis;
  for (const auto& text : settings.list("cluster.genesis")) {
    const auto id = dannan::identity::NodeId::parse(text);
    if (!id) throw settings.refuse("cluster.genesis", "a node id, 32 hex digits");
    genesis.push_back(*id);
  }
  if (genesis.empty() && of_one) genesis.push_back(dannan::identity::load_or_create_node_id(node.state_path, files, entropy));
  return genesis;
}

// A cluster of one, when the operator names no cluster: no cluster.key and no
// cluster.bootstrap. Its key is the node's own, made at the first start in the
// state directory (0600), and it listens on loopback on a port of its own
// choosing, since there is no peer to reach it (as Lugh's does). To found a
// cluster later it names this key as cluster.key; to join one, it sets aside
// the store, which is sealed under this key (docs/running.md, Making a cluster).
// The key file, when it made one; the caller loads it.
std::optional<std::filesystem::path> cluster_of_one(const dannan::config::Settings& settings, dannan::NodeConfig& node) {
  if (settings.text("cluster.key") || !settings.list("cluster.bootstrap").empty()) return std::nullopt;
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
  node.listen_host = "127.0.0.1";
  node.advertise_host = "127.0.0.1";
  node.port = 0;
  return key;
}

// The cluster key file as Dannan takes it: version 2 (SHA-384, HKDF-SHA384).
dannan::identity::ClusterKey cluster_key_v2(dannan::storage::FileSystem& files, const std::filesystem::path& path) {
  const dannan::crypto::openssl::EvpHash hash(dannan::crypto::algorithm::sha384);
  return dannan::identity::load_cluster_key(files, path, hash, std::make_shared<const dannan::crypto::openssl::EvpHkdf>(dannan::crypto::algorithm::sha384),
                                            dannan::identity::cluster_key_v2);
}

// Domain v1's storage key, Dagda's: the same file loaded as version 1 (SHA-256, HKDF-SHA256), so
// the store's data sealed under it still opens. A bridge until Dagda's layout v20 re-keys the
// store (Decision 46).
std::shared_ptr<const dagda::domain::StorageKey> storage_key_v1(dannan::storage::FileSystem& files, const std::filesystem::path& path) {
  const dannan::crypto::openssl::EvpHash hash(dannan::crypto::algorithm::sha256);
  const auto v1 = dannan::identity::load_cluster_key(
      files, path, hash, std::make_shared<const dannan::crypto::openssl::EvpHkdf>(dannan::crypto::algorithm::sha256), dannan::identity::cluster_key_v1);
  return std::make_shared<const dagda::domain::StorageKey>(v1.derive(dagda::domain::storage_key_label_v1, 32));
}

// The credential the package's postinst seals the custody root into, and its
// unit imports when it exists (ImportCredential=, so a node without it still
// starts). With no custody named, a node uses it when it was imported and
// the custody it opens exists.
constexpr const char* packaged_credential = "manannan-custody";

void packaged_custody(dannan::NodeConfig& node, dannan::storage::FileSystem& files, const dannan::config::Environment& environment) {
  if (node.custody) return;
  const auto directory = environment.get("CREDENTIALS_DIRECTORY");
  if (!directory || !std::filesystem::exists(std::filesystem::path(*directory) / packaged_credential)) return;
  if (!dannan::identity::KeyCustody::exists(files, node.state_path)) return;
  node.custody = dannan::identity::KeySource::systemd_credential(packaged_credential, std::filesystem::path(*directory));
}

// Replaces `path` whole with `text`, through a file beside it given `mode`
// before the text goes in, so a secret is never readable by others.
void replace_file(const std::filesystem::path& path, const std::string& text, std::filesystem::perms mode) {
  const auto staged = std::filesystem::path(path.string() + ".migrating");
  {
    std::ofstream create(staged, std::ios::trunc);
    if (!create) throw std::runtime_error("cannot write " + staged.string());
  }
  std::filesystem::permissions(staged, mode, std::filesystem::perm_options::replace);
  std::ofstream file(staged, std::ios::trunc);
  file << text;
  file.close();
  if (!file) throw std::runtime_error("cannot write " + staged.string());  // LCOV_EXCL_LINE
  std::filesystem::rename(staged, path);
}

// The 0.4 command, kept: manannan migrate <manannan.yaml> <environment> <config.yaml> <secrets.yaml>.
int migrate_command(const dannan::config::Settings& settings) {
  const auto& words = settings.positional;
  if (words.size() != 5) {
    std::cerr << "usage: manannan migrate <manannan.yaml> <environment> <config.yaml> <secrets.yaml>\n";
    return 2;
  }
  const auto migration = migrate(words[1], words[2]);
  using std::filesystem::perms;
  replace_file(words[3], migration.config, perms::owner_read | perms::owner_write | perms::group_read | perms::others_read);
  replace_file(words[4], migration.secrets, perms::owner_read | perms::owner_write);
  std::cout << "migrated " << words[1] << " and " << words[2] << " to " << words[3] << " and " << words[4] << "\n";
  return 0;
}

// Where `manannan admin-password` and `admin-remove` leave what they were told
// for the node to take into the store (Decisions 34 and 167): a command cannot
// open the store a running node holds, so the node takes the files at its
// start and at each reload, and removes them. Each command leaves a file of
// its own, "admin-password.<when it was given>", so none replaces another's.
constexpr const char* admin_password_file = "admin-password";
// The same, given while the node waited to be founded, and kept until it is.
constexpr const char* waiting_password_file = "admin-password.waiting";

// The files left under `name` in `state`: that of an earlier version, `name`
// itself, then each command's in the order given.
std::vector<std::filesystem::path> files_given(const std::filesystem::path& state, const std::string& name) {
  std::vector<std::filesystem::path> files;
  std::error_code failed;
  const std::string prefix = name + ".";
  for (std::filesystem::directory_iterator at(state, failed), end; !failed && at != end; at.increment(failed)) {
    const auto file = at->path().filename().string();
    const bool numbered = file.size() > prefix.size() && file.starts_with(prefix) && file.find_first_not_of("0123456789", prefix.size()) == std::string::npos;
    if (file == name || numbered) files.push_back(at->path());
  }
  // The times are of one length, so by name is by time.
  std::ranges::sort(files);
  return files;
}

// Leaves `told` for the node in the state directory, whole or not at all,
// owned as the directory is and readable by its owner alone: the node's user,
// not root, must read it. The command's exit status.
int leave_for_node(const dannan::config::Settings& settings, const dannan::contract::WallClock& wall, const std::string& told) {
  namespace fs = std::filesystem;
  const fs::path state = settings.path_of("cluster.state").value_or(MANANNAN_DEFAULT_STATE);
  auto given = wall.unix_ms();
  std::error_code failed;
  while (fs::exists(state / (admin_password_file + ("." + std::to_string(given))), failed)) ++given;  // LCOV_EXCL_LINE: two in one millisecond
  const fs::path file = state / (admin_password_file + ("." + std::to_string(given)));
  const fs::path staged = state / ("." + file.filename().string());
  {
    std::ofstream out(staged, std::ios::binary | std::ios::trunc);
    if (!out) {
      std::cerr << "cannot write " << staged.string() << "\n";
      return 1;
    }
    fs::permissions(staged, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
    out << told;
  }
  struct stat owner{};
  if (::stat(state.c_str(), &owner) == 0 && ::chown(staged.c_str(), owner.st_uid, owner.st_gid) != 0) {
    std::cerr << "cannot give " << staged.string() << " to the state directory's owner\n";  // LCOV_EXCL_LINE
    return 1;                                                                               // LCOV_EXCL_LINE
  }
  fs::rename(staged, file);
  return 0;
}

// One line from standard input, without its echo when it is a terminal.
std::string read_secret(const char* prompt) {
  const bool terminal = ::isatty(STDIN_FILENO);
  termios before{};
  if (terminal) {
    std::cerr << prompt << std::flush;              // LCOV_EXCL_LINE
    ::tcgetattr(STDIN_FILENO, &before);             // LCOV_EXCL_LINE
    termios quiet = before;                         // LCOV_EXCL_LINE
    quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);  // LCOV_EXCL_LINE
    ::tcsetattr(STDIN_FILENO, TCSANOW, &quiet);     // LCOV_EXCL_LINE
  }
  std::string line;
  std::getline(std::cin, line);
  if (terminal) {
    ::tcsetattr(STDIN_FILENO, TCSANOW, &before);  // LCOV_EXCL_LINE
    std::cerr << "\n";                            // LCOV_EXCL_LINE
  }
  if (!line.empty() && line.back() == '\r') line.pop_back();
  return line;
}

// manannan admin-password <username>: the password from standard input
// (asked twice at a terminal), hashed with Argon2id, left for the node.
int admin_password_command(const dannan::config::Settings& settings, const dannan::contract::WallClock& wall) {
  const auto& words = settings.positional;
  if (words.size() != 2) {
    std::cerr << "usage: manannan admin-password <username>   (the password is read from standard input)\n";
    return 2;
  }
  const std::string password = read_secret("password: ");
  if (::isatty(STDIN_FILENO) && read_secret("again: ") != password) {
    std::cerr << "the two passwords differ\n";  // LCOV_EXCL_LINE
    return 1;                                   // LCOV_EXCL_LINE
  }
  if (password.size() < 12) {
    std::cerr << "a password is at least 12 characters\n";
    return 1;
  }
  std::string record;
  try {
    dannan::crypto::openssl::SystemEntropy entropy;
    const dannan::crypto::openssl::Argon2id argon2id(entropy);
    const dannan::crypto::Secret secret({reinterpret_cast<const std::uint8_t*>(password.data()), password.size()});
    record = admin::encode_local_administrator(words[1], argon2id.hash(secret, admin::local_administrator_cost));
  } catch (const std::invalid_argument& error) {
    std::cerr << error.what() << "\n";
    return 1;
  }
  if (const int failed = leave_for_node(settings, wall, record); failed != 0) return failed;
  std::cout << "the local administrator " << words[1] << " is set for the node to take at its next start or reload (systemctl reload manannan)\n";
  return 0;
}

// manannan admin-remove <username>: that local administrator removed, left for the node as a password is.
int admin_remove_command(const dannan::config::Settings& settings, const dannan::contract::WallClock& wall) {
  const auto& words = settings.positional;
  if (words.size() != 2) {
    std::cerr << "usage: manannan admin-remove <username>\n";
    return 2;
  }
  if (const int failed = leave_for_node(settings, wall, boost::json::serialize(admin::json::object{{"remove", words[1]}})); failed != 0) return failed;
  std::cout << "the local administrator " << words[1] << " is to be removed by the node at its next start or reload (systemctl reload manannan)\n";
  return 0;
}

// The first eight octets of `path`, its format's magic; empty when it cannot be read.
std::string magic_of(const std::filesystem::path& path) {
  std::ifstream input(path, std::ios::binary);
  char magic[8] = {};
  if (!input.read(magic, sizeof(magic))) return {};
  return {magic, sizeof(magic)};
}

// manannan upgrade-custody: a 0.5 node's version 1 key custody rewritten as
// version 2, which Dannan 0.15 opens, with the node stopped (the package's
// postinst runs it). The seal root is kept, so every key derived from it
// stays; the node key is new (ML-DSA-65). The custody is the node's, as its
// settings name it (cluster.state, cluster.custody.*, or the packaged
// credential). Run again, it says the custody is version 2 and succeeds. A
// 0.5 revocation set, which a 0.15 node refuses, is kept aside first, as
// Dannan's dannan-custody does.
int upgrade_custody_command(const dannan::config::Settings& settings, const dannan::crypto::Suite& suite, dannan::storage::FileSystem& files,
                            const dannan::config::Environment& environment) {
  if (settings.positional.size() != 1) {
    std::cerr << "usage: manannan upgrade-custody   (with the node stopped)\n";
    return 2;
  }
  try {
    auto node = dannan::config::node_config(settings, environment, [&files](const std::filesystem::path& path) { return cluster_key_v2(files, path); });
    if (node.state_path.empty()) node.state_path = MANANNAN_DEFAULT_STATE;
    packaged_custody(node, files, environment);
    const auto identity = node.state_path / "identity";
    const auto magic = magic_of(identity / "custody");
    if (magic == "DNNKEY02") {
      std::cout << "the node's key custody in " << node.state_path.string() << " is version 2 already\n";
      return 0;
    }
    if (!node.custody) throw std::runtime_error("no key custody source: name cluster.custody.credential or cluster.custody.passphrase_env");
    if (magic_of(identity / "revocations") == "DNNREV01") {
      std::filesystem::rename(identity / "revocations", identity / "revocations.v1");
      std::cerr << "the 0.5 revocation set is kept as " << (identity / "revocations.v1").string() << "; the node starts with none\n";
    }
    // What version 1 was sealed and derived with, named here and nowhere else.
    const dannan::crypto::openssl::EvpHkdf sha256(dannan::crypto::algorithm::sha256);
    const dannan::crypto::openssl::EvpAead aes(dannan::crypto::algorithm::aes_256_gcm);
    dannan::identity::KeyCustody::upgrade(files, node.state_path, *node.custody, suite, dannan::identity::CustodyV1{sha256, aes});
    std::cout << "the node's key custody in " << node.state_path.string() << " is upgraded to version 2\n";
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "manannan upgrade-custody: " << error.what() << "\n";
    return 1;
  }
}

// The settings a registry kind describes, for the dashboard and for its secrets.
SettingsSchema registry_schema(const std::string& kind) {
  if (kind == "aws_route53") return aws::schema();
  throw std::runtime_error("unknown registry: " + kind + " (aws_route53)");
}

// The kinds' configuration: config.yaml with secrets.yaml merged over it,
// the environment's overrides applied, and the command line's for Manannan's
// own scalar settings (Dannan's reader has refused any other flag).
Config plugin_config(const dannan::config::Settings& settings, const dannan::config::Environment& environment) {
  if (settings.path.empty()) throw std::runtime_error("no configuration file: name one with --config or MANANNAN_CONFIG");
  Flags flags;
  for (const char* key : {"manannan.cadence", "manannan.source"}) {
    const auto* value = settings.find(key);
    if (value && value->source.starts_with("--") && value->items.size() == 1) flags.emplace_back(flag_name(key), value->items.front());
  }
  std::optional<std::filesystem::path> secrets;
  if (!settings.secrets_path.empty()) secrets = settings.secrets_path;
  auto config = load_config(settings.path, secrets, environment, flags);
  if (const auto registries = settings.list("manannan.registries"); !registries.empty()) config.registry_plugins = registries;
  return config;
}

// What runs once the node has started: the store, when there is custody to open
// it, and the service loop on its own thread. With the store open, the loop
// keeps the records the store binds to this node, once the store holds any
// target, and is built again whenever the targets change; until then, and
// without the store, it keeps the configuration's registries, as 0.4 did.
class Serving {
 public:
  // A node-local secret under `label` as 0.5 derived it (HKDF-SHA256), for
  // what was sealed or published under that derivation (Decision 47).
  using DeriveV1 = std::function<dannan::identity::Secret(std::string_view label)>;

  // `suite` and `derive_v1` outlive this; `derive_v1` is set whenever the
  // node has custody.
  Serving(dannan::supervise::Program& program, const dannan::crypto::Suite& suite, DeriveV1 derive_v1, dagda::Node* store, DnsServerSettings dns,
          std::optional<ResolverSettings> resolver, AdminSettings admin, RelaxationSettings relaxations, KeySettings keys,
          std::shared_ptr<dannan::agree::AcceptorStore> serials_store, Founding& founding, LatePort& late)
      : _program(program),
        _founding(founding),
        _late_port(late),
        _suite(suite),
        _derive_v1(std::move(derive_v1)),
        _store(store),
        _dns_settings(std::move(dns)),
        _resolver_settings(std::move(resolver)),
        _recursion_queue(std::make_shared<RecursionQueue>(_resolver_settings ? _resolver_settings->queue : 256)),
        _serials_store(std::move(serials_store)),
        _update_queue(std::make_shared<UpdateQueue>(_dns_settings.update_queue)),
        _admin_settings(std::move(admin)),
        _key_settings(keys) {
    _nsec3 = std::move(relaxations.dnssec_nsec3);
    _validate = std::move(relaxations.dnssec_validate);
    _sign = std::move(relaxations.dnssec_sign);
    _sealing_x25519 = std::move(relaxations.sealing_x25519);
    _sealing_custody_v1 = std::move(relaxations.sealing_custody_v1);
    _aws_checkip = std::move(relaxations.aws_checkip);
    _aws_route53 = std::move(relaxations.aws_route53);
    _cloudflare_trace = std::move(relaxations.cloudflare_trace);
    _admin_browser = std::move(relaxations.admin_browser);
    // Refused, no SHA-1 is built: NSEC alone is signed, served and accepted.
    if (!_nsec3.refuse) _sha1.emplace(dannan::crypto::algorithm::sha1);
  }

  void start() {
    const auto log = _program.logger("manannan");
    // Without the store, or until it holds zones, every query is answered REFUSED.
    if (!_dns_settings.listen.empty()) {
      _dns = std::make_unique<DnsServer>(_program.io(), _dns_settings, _entropy, _time, _wall);
      // Updates queue for a thread of their own; past the bound they go unanswered, as a full network would.
      // Each is timed from its arrival: its deadline (dns.change_deadline), by which a wait for its zone's reseed ends (Zones::change).
      _dns->on_update([queue = _update_queue, time = &_time](std::vector<std::uint8_t> message, std::vector<std::uint8_t>,
                                                             std::function<void(std::vector<std::uint8_t>)> reply) {
        // The reply is copied: a refused push drops its job, and the reply is still needed.
        if (!queue->push({std::move(message), reply, time->now()})) reply({});
      });
      // Transfers likewise, on a thread of their own, wherever zones are
      // served (the store and key custody): the zone's access list decides
      // (Decision 108), and without the handler the engine refuses them.
      if (_store && _program.context().identity().has_custody())
        _dns->on_transfer([queue = _transfer_queue](std::vector<std::uint8_t> query, std::vector<std::uint8_t> client, bool tcp,
                                                    std::shared_ptr<const dns::Catalog> catalog, std::string view,
                                                    std::function<void(std::vector<std::vector<std::uint8_t>>)> reply) {
          if (!queue->push({std::move(query), std::move(client), tcp, std::move(catalog), std::move(view), reply})) reply({});
        });
      _dns->start();
      for (const auto& bound : _dns->bound())
        log.info(std::string("answering DNS over ") + (bound.tcp ? "TCP" : "UDP") + " on " + bound.address + " port " + std::to_string(bound.port));
    }
    // The resolver for internal clients: the cluster's zones as above, every other name forwarded.
    if (_resolver_settings) {
      _resolver = std::make_unique<DnsServer>(_program.io(), _resolver_settings->server, _entropy, _time, _wall);
      if (!_resolver_settings->forwarder.servers.empty()) {
        _forwarder = std::make_unique<Forwarder>(_program.io(), _resolver_settings->forwarder, _entropy, _time);
        _resolver->on_resolve([forwarder = _forwarder.get()](std::vector<std::uint8_t> query, bool tcp, std::function<void(std::vector<std::uint8_t>)> reply) {
          forwarder->resolve(std::move(query), tcp, std::move(reply));
        });
      } else {
        // Full recursion from the roots, on four threads of its own, at most resolver.queue waiting.
        // Each signature verified is a use of the relaxation "dnssec.validate", WARN-logged (Decision 39).
        const auto relaxed = [&](const dannan::crypto::Verifier& verifier) -> const dannan::crypto::Verifier& {
          return *_relaxed_verifiers.emplace_back(std::make_unique<dannan::crypto::RelaxedVerifier>(verifier, _validate, log));
        };
        _recursor = std::make_unique<dns::Recursor>(
            dns::Recursor::root_hints(), network_exchange(53, std::chrono::milliseconds(1500)),
            dns::ValidatorPorts{relaxed(_rsa_sha256), relaxed(_rsa_sha512), relaxed(_ecdsa_p256), relaxed(_ecdsa_p384), relaxed(_ed25519), relaxed(_ed448),
                                _sha256, _sha384, nsec3_sha1(), [this](const dns::Name& zone) { return admit_nsec3(zone.to_text(), "an NSEC3 denial"); }},
            _entropy, _time, _wall, dns::RecursorLimits{.validate = _resolver_settings->validate});
        // A query here recurses from the real roots: never in a test (no network).
        // LCOV_EXCL_START
        _resolver->on_resolve([queue = _recursion_queue](std::vector<std::uint8_t> query, bool tcp, std::function<void(std::vector<std::uint8_t>)> reply) {
          auto fitted = [query, tcp, reply = std::move(reply)](std::vector<std::uint8_t> response) { reply(fit_for_client(std::move(response), query, tcp)); };
          if (!queue->push({query, fitted})) fitted({});
        });
        // LCOV_EXCL_STOP
        for (int i = 0; i < 4; ++i)
          _recursion_threads.emplace_back([this] {
            while (auto job = _recursion_queue->pop()) job->second(_recursor->resolve(job->first));
          });
      }
      _resolver->start();
      for (const auto& bound : _resolver->bound())
        log.info(std::string("resolving for internal clients over ") + (bound.tcp ? "TCP" : "UDP") + " on " + bound.address + " port " +
                 std::to_string(bound.port));
    }
    // Read before the zones' thread starts, which steps the update keys' rolls with the inis it names.
    _config = plugin_config(_program.settings(), _environment);
    _update_inis = update_key_inis(_config.document);
    if (_store) {
      // Followed from before the standing is first read, so no change is missed. The notice holds
      // what it wakes, not this.
      _founding.watch([wake = _wake, reload = _zone_reload] {
        wake->reconfigure();
        reload->request();
      });
      _store->open_store();
      // The store port, over this node's Dagda context: everything below reaches the store through it.
      _port.emplace(_store->context());
      _upstream = std::make_unique<Upstream>(*_port, _sha256);
      _upstream->open();
      _node_id = dannan::identity::to_string(_program.context().identity().id());
      log.info("the store is open");
      // Every member keeps the zones, for its part in the key-signing key and the admin API; only one with DNS serves them.
      serve_zones();
      open_admin_log();
      if (!_admin_settings.listen.empty()) serve_admin();
    } else {
      log.warn("no key custody: the store is not opened (make it with manannan --init-custody; see docs/running.md)");
      if (!_admin_settings.listen.empty()) log.warn("the admin API is not served: it needs the store");
      log_inis_unkept("the store is not opened");
    }
    _logger = std::make_shared<loggers::LoggerDannan>(log);
    _source = make_source(_config.source_plugin, _config.document);
    // Followed before the first load, so no change between the two is missed.
    // The notice holds the Wake, not this, since it may run after a stop.
    if (_upstream) {
      _upstream->watch(_program.io().get_executor(), [wake = _wake] { wake->reconfigure(); });
      // A configuration that cannot be read refuses the start; a store that will not take it yet does not.
      _start_writes.make("the configuration's registries cannot be put in the store", [this, own = own_targets()] { import_at_start(own); });
    }
    build();
    // The update thread, started once the store and its keys are set up: until
    // then updates wait in the queue.
    if (_dns)
      _update_thread = std::thread([this] {
        while (auto job = _update_queue->pop()) {
          std::vector<std::uint8_t> response;
          if (_updates) {
            const auto now = wall_seconds();
            try {
              response = _updates->handle(job->message, static_cast<std::uint64_t>(now), _zones->deadline_from(job->arrived));
            } catch (const std::exception& error) {                                                            // LCOV_EXCL_LINE
              _program.logger("manannan").warn(std::string("an update could not be taken: ") + error.what());  // LCOV_EXCL_LINE
            }
          }
          job->reply(std::move(response));
        }
      });
    if (_dns)
      _transfer_thread = std::thread([this] {
        while (auto job = _transfer_queue->pop()) {
          std::vector<std::vector<std::uint8_t>> messages;
          if (_transfers) {
            try {
              messages = _transfers->handle(job->query, job->client, job->tcp, *job->catalog, job->view, static_cast<std::uint64_t>(wall_seconds()));
            } catch (const std::exception& error) {                                                              // LCOV_EXCL_LINE
              _program.logger("manannan").warn(std::string("a transfer could not be served: ") + error.what());  // LCOV_EXCL_LINE
            }
          }
          job->reply(std::move(messages));
        }
      });
    log.info("Manannan " + std::string(version) + " started");
    _thread = std::thread([this] {
      try {
        serve();
        // The loop catches every plugin's errors itself; this guards the thread from the rest.
      } catch (const std::exception& error) {                                                        // LCOV_EXCL_LINE
        _program.logger("manannan").error(std::string("the service loop failed: ") + error.what());  // LCOV_EXCL_LINE
        _program.stop();                                                                             // LCOV_EXCL_LINE
      }  // LCOV_EXCL_LINE
    });
  }

  void reload() {
    _wake->retry();
    if (waiting()) return hold_password();
    // A password `manannan admin-password` has left, taken on a worker (the store is not read here).
    if (_admin_store) {
      const dannan::sched::WorkContext context(dannan::sched::FrameType::foreground, {}, nullptr, "manannan local administrator");
      (void)_program.context().workers().submit(context, [this](dannan::sched::WorkerPool::Turn&) {
        try {
          take_local_administrator();
        } catch (const std::exception& error) {
          _program.logger("manannan").warn(std::string("cannot take the local administrator: ") + error.what());  // LCOV_EXCL_LINE
        }
      });
    }
  }

  // On the program's main thread, before the node stops.
  void stop() {
    _founding.unwatch();
    stop_admin();
    if (_resolver) _resolver->stop();
    _recursion_queue->stop();
    for (auto& thread : _recursion_threads) thread.join();
    _recursion_threads.clear();
    _update_queue->stop();
    if (_update_thread.joinable()) _update_thread.join();
    _transfer_queue->stop();
    if (_transfer_thread.joinable()) _transfer_thread.join();
    if (_roster_watch) _program.context().nodes().unwatch(*_roster_watch);
    if (_upstream) _upstream->unwatch_nodes();
    if (_zones) _zones->unwatch();
    if (_threshold) _threshold->unwatch();
    _zone_reload->stop();
    if (_zone_thread.joinable()) _zone_thread.join();
    _zones.reset();
    if (_dns) _dns->stop();
    _wake->stop();
    if (_thread.joinable()) _thread.join();
    _service.reset();
    _registries.clear();
    _source.reset();
    _upstream.reset();
    if (_store) _store->stop();
  }

 private:
  // Work waiting for a thread of its own (updates, recursion, transfers), bounded.
  template <typename Job>
  class JobQueue {
   public:
    explicit JobQueue(std::size_t bound) : _bound(bound) {}
    bool push(Job job) {
      const std::lock_guard lock(_mutex);
      if (_stopping || _jobs.size() >= _bound) return false;
      _jobs.push_back(std::move(job));
      _ready.notify_one();
      return true;
    }
    std::optional<Job> pop() {
      std::unique_lock lock(_mutex);
      _ready.wait(lock, [this] { return _stopping || !_jobs.empty(); });
      if (_jobs.empty()) return std::nullopt;
      Job job = std::move(_jobs.front());
      _jobs.pop_front();
      return job;
    }
    void stop() {
      const std::lock_guard lock(_mutex);
      _stopping = true;
      _ready.notify_all();
    }

   private:
    std::size_t _bound;
    std::mutex _mutex;
    std::condition_variable _ready;
    std::deque<Job> _jobs;
    bool _stopping = false;
  };
  using RecursionQueue = JobQueue<std::pair<std::vector<std::uint8_t>, std::function<void(std::vector<std::uint8_t>)>>>;
  // An update as the DNS server hands it on, with its arrival: its deadline
  // is that and dns.change_deadline, waited in the queue included.
  struct UpdateJob {
    std::vector<std::uint8_t> message;
    std::function<void(std::vector<std::uint8_t>)> reply;
    dannan::contract::TimePoint arrived;
  };
  using UpdateQueue = JobQueue<UpdateJob>;
  // A transfer as the DNS server hands it on.
  struct TransferJob {
    std::vector<std::uint8_t> query;
    std::vector<std::uint8_t> client;
    bool tcp = false;
    std::shared_ptr<const dns::Catalog> catalog;
    std::string view;
    std::function<void(std::vector<std::vector<std::uint8_t>>)> reply;
  };
  using TransferQueue = JobQueue<TransferJob>;

  // Where the zones' watch asks for a reload, and the loader thread waits for
  // one. Shared with the watch, which may run after a stop.
  class ZoneReload {
   public:
    void request() {
      const std::lock_guard lock(_mutex);
      _pending = true;
      _changed.notify_all();
    }
    void stop() {
      const std::lock_guard lock(_mutex);
      _stopping = true;
      _changed.notify_all();
    }
    // Waits for a request, or a minute at most, since an address turns stale
    // with no change to tell of it; false once stopping.
    bool next() {
      std::unique_lock lock(_mutex);
      _changed.wait_for(lock, std::chrono::minutes(1), [this] { return _pending || _stopping; });
      _pending = false;
      return !_stopping;
    }

   private:
    std::mutex _mutex;
    std::condition_variable _changed;
    bool _pending = false;
    bool _stopping = false;
  };

  // Until the cluster is founded this node waits: its start's own writes and
  // every step a majority decides are left until it is a member.
  bool waiting() const { return _founding.standing() != Standing::member; }

  // How the node stands, in its log each time it changes and in its
  // readiness while it waits: a waiting node never reads as whole. On the zone thread.
  void say_standing(Standing standing) {
    if (_standing_said == standing) return;
    const auto log = _program.logger("manannan");
    auto& readiness = _program.context().readiness();
    if (standing == Standing::member) {
      if (_standing_said) log.info("the cluster is founded: this node is a member of it");
      readiness.set("manannan.founding", dannan::status::Health::ready);
    } else {
      const std::string why = "the cluster is not founded: run \"" + _founding.command() + "\" on one node";
      if (standing == Standing::not_founded) {
        log.warn(why + "; until then this node serves nothing");
        readiness.set("manannan.founding", dannan::status::Health::not_ready, why);
      } else {
        log.warn(why + "; until then this node serves the zones it holds, and a change made here stays on this node");
        readiness.set("manannan.founding", dannan::status::Health::degraded, why);
      }
    }
    _standing_said = standing;
  }

  // Where the zones say what a caller is only told. How long one of their
  // store operations may take is dns.change_deadline.
  // The agreement space the zones' serials are agreed in.
  static constexpr const char* serials_space = "manannan.serials";
  std::function<void(const std::string&)> zone_warnings() {
    return [this](const std::string& line) { _program.logger("manannan").warn(line); };
  }

  // Loads the store's zones from this node's replica at once, whether or
  // not the cluster can be reached, and again each time they change, on a
  // thread of its own (the store is not read on an io thread); with DNS, it
  // serves them. Without, it still holds its share of the key-signing key
  // when it is chosen (Decision 73), and nothing else: no zone-signing key,
  // no update key, no acknowledgement of a batch.
  // Founds the serials' space when this node is of the genesis set, by the
  // change deadline; true when it is founded or another member founds it.
  bool founded(const dannan::agree::ReplicaSet& genesis) {
    if (!genesis.contains(_program.context().identity().id())) return true;
    auto done = std::make_shared<std::promise<dannan::agree::Outcome>>();
    auto answer = done->get_future();
    _program.context().agreement().found(serials_space, _dns_settings.change_deadline, _program.io().get_executor(),
                                         [done](dannan::agree::Outcome outcome) { done->set_value(std::move(outcome)); });
    const auto outcome = answer.get();
    if (!outcome.committed) _journal_off = "the zone serials' agreement is not founded yet: " + outcome.why;
    return outcome.committed;
  }

  void serve_zones() {
    // Every node reads a record set stored in wire form, and says so; one is
    // written only while every member says it (Decision 88).
    _program.context().nodes().advertise(reads_wire_advert, dannan::net::Bytes{'1'});
    // A node whose agreement can agree (its slot table has a genesis set)
    // keeps a zone's changes in its journal under a serial the cluster agrees
    // on, and says so; changes are journalled only while every member says it
    // (design (f) C). Without one nothing can be agreed, and it says nothing.
    // A member of the genesis set founds the serials' space (repeatable, so
    // any of them may, and a founding left half done is finished by the next);
    // until it is founded this node does not say it keeps the journal. Off,
    // it says why, in its log and its status.
    // The space is served only from a durable acceptor store the root hands
    // in: an acceptor that forgets its promises across a restart could let
    // two serials be agreed for one change.
    Journal journal;
    const auto& genesis = _program.context().agreement().table().genesis;
    if (genesis.nodes.empty()) {
      _journal_off = "the agreement has no genesis set (cluster.genesis)";
    } else if (!_serials_store) {
      _journal_off = "no durable acceptor store for the zone serials' agreement (it comes with Dagda 0.9.0)";
    } else {
      _program.context().agreement().serve(serials_space, serials_space, _serials_store);
      _program.context().nodes().advertise(serials_space, {});
    }
    if (_journal_off.empty() && founded(genesis)) {
      _program.context().nodes().advertise(journal_advert, dannan::net::Bytes{'1'});
      _serials.emplace(_program.context().agreement(), serials_space, &_time);
      _agreed.emplace(*_serials, _program.io().get_executor());
      journal = Journal{&*_agreed,
                        &_sha256,
                        [this] { return every_member_advertises(advert_map(_program.context().nodes().snapshot()), journal_advert); },
                        &_wall,
                        _dns_settings.snapshot_entries,
                        _dns_settings.snapshot_octets,
                        _dns_settings.journal_octets,
                        _dns_settings.journal_depth};
    }
    // The time and the executor a change waiting for a zone's reseed keeps its deadline by.
    journal.time = &_time;
    journal.executor = _program.io().get_executor();
    // A plain change is accepted here whoever can be reached, and numbered by
    // whichever node can have an agreement (Decision 168): this one tries only
    // while it is a member of a founded cluster and hears a majority.
    journal.entropy = &_entropy;
    journal.may_decide = [this] { return _founding.standing() == Standing::member && majority().ok; };
    if (_journal_off.empty())
      _program.logger("manannan").info("zone changes are journalled under the serials the cluster agrees on");
    else
      _program.logger("manannan").warn("zone changes are not journalled: " + _journal_off);
    _zones = std::make_unique<Zones>(
        *_port, _dns_settings.change_deadline, zone_warnings(), [this] { return every_member_reads_wire(advert_map(_program.context().nodes().snapshot())); },
        _dns_settings.change_tries, std::move(journal));
    _zones->open();
    // This node's zone-signing key, derived from its custody, never stored or
    // sent: only its public half is published, for every zone's DNSKEY set.
    // It signs under the relaxation "dnssec.sign"; refused, there is none.
    if (_program.context().identity().has_custody()) {
      _signs = admit_relaxation(_sign, {}, _dns ? "this node's Ed25519 zone-signing key" : "this node's Ed25519 share of the key-signing key");
      // A new node's store cannot be read before the founding: taken up then (load_zones).
      if (_founding.standing() != Standing::not_founded) take_zone_signing();
      // Refusing, it is said in its roster record, so no coordinator chooses it to hold a share.
      if (!_signs) _program.context().nodes().advertise(refuses_signing_advert, dannan::net::Bytes{'1'});
      // Its sealing key (Decision 44), for its share of the threshold
      // key-signing key and the update keys: the Suite's KEM (X25519 +
      // ML-KEM-768), KDF and AEAD, the key pair from its custody. The same
      // pair as 0.5 derived it (Decision 47) opens what was sealed to it, so
      // it is sealed again, under the relaxation "sealing.custody_v1"; 0.5's
      // X25519 box, derived as 0.5 did, opens what 0.5 sealed in it, under
      // "sealing.x25519" (Decision 79).
      const auto& identity = _program.context().identity();
      _hybrid_sealer.emplace(_suite.exchange, _suite.kdf, _suite.frames, identity.derive_local(HybridSealer::custody_label));
      _previous_sealer.emplace(_suite.exchange, _suite.kdf, _suite.frames, _derive_v1(HybridSealer::custody_label));
      _box_sealer.emplace(BoxKeys::from_seed(_derive_v1(SodiumBoxSealer::custody_label).reveal().first(32)));
      _sealing.emplace(*_hybrid_sealer, *_previous_sealer, *_box_sealer, admit_under(_sealing_custody_v1, _sealing_x25519, _program.logger("manannan")));
      _threshold = std::make_unique<Threshold>(*_port, _node_id, *_sealing, _frost, _entropy, _sha256, _agreed ? &*_agreed : nullptr);
      // Signed dynamic updates, whose keys are sealed to the same sealing key: only where they are taken.
      if (_dns) _updates = std::make_unique<Updates>(*_zones, _node_id, *_sealing, _tsig, _dns_settings.update_records);
      // Transfers out, whose TSIG keys are the zones' keys sealed alike.
      if (_dns)
        _transfers = std::make_unique<Transfers>(*_zones, _node_id, *_sealing, _tsig, _dns_settings.engine.udp_payload,
                                                 [this](const std::string& line) { _program.logger("manannan").warn(line); });
      _threshold->open();
      if (_updates) check_inis();
      _zone_writes.make("this node's sealing key cannot be published", [this] { _threshold->publish_sealing_key(); });
      _threshold->watch(_program.io().get_executor(), [reload = _zone_reload] { reload->request(); });
    }
    if (!_updates && !_update_inis.empty()) {
      log_inis_unkept("this node does not serve DNS with key custody, so it holds no update key");
      _update_inis.clear();
    }
    _late = std::make_unique<LateInbox>(
        _late_port,
        LateFacts{_node_id,
                  // With no custody it reads no key to judge a share by.
                  [this](const std::string& key, const std::string& value) { return _threshold ? _threshold->late_share(key, value) : LateVerdict::ask; },
                  [this](const std::string& key) { return _zones->late_entry(key); }},
        [this](const std::string& line) { _program.logger("manannan").warn(line); });
    // A record set bound to nodes answers anew when a node's address, liveness or reachability changes.
    _zones->watch(_program.io().get_executor(), [reload = _zone_reload] { reload->request(); });
    _upstream->watch_nodes(_program.io().get_executor(), [reload = _zone_reload] { reload->request(); });
    _roster_watch = _program.context().nodes().watch(_program.io().get_executor(), [reload = _zone_reload](dannan::RosterChange) { reload->request(); });
    load_zones();
    // Its change batches' acknowledgements count from now on (spec 11.1).
    if (_dns) _program.context().nodes().advertise(serves_advert, dannan::net::Bytes{'1'});
    _zone_thread = std::thread([this] {
      while (_zone_reload->next()) {
        load_zones();
        check_administrators();
      }
    });
  }

  // The administrators and the change log are the cluster's: every node opens
  // and keeps their spaces, whether or not it serves the admin API.
  void open_admin_log() {
    auto administrators = std::make_unique<RegisterSpace>(*_port, spaces::administrators);
    administrators->open();
    auto changes = std::make_unique<AdminLog>(*_port);
    changes->open();
    {
      const std::lock_guard lock(_administrator_mutex);  // the zone thread runs already (check_administrators)
      _administrators = std::move(administrators);
      _admin_log = std::move(changes);
    }
    _program.logger("manannan").info(std::string("every space of the store is open, ") + AdminLog::space + " the last");
  }

  // The admin API (spec 11.2) over HTTPS on each admin.listen address: the
  // routes over the store, run on the node's workers, for the dashboard's
  // sessions (the local administrator's, until the authentication plugin).
  void serve_admin() {
    const auto log = _program.logger("manannan");
    // The zones the node loads: a space is opened once per node.
    Zones& zones = *_zones;
    admin::NodeSources sources;
    sources.majority = [this] { return majority(); };
    sources.nodes = [this] { return admin_nodes(); };
    sources.bindings = [this] { return bindings(); };
    sources.status = [this] {
      admin::ClusterStatus status;
      status.node = _node_id;
      status.version = version;
      status.waiting = _zones->waiting_changes();
      std::lock_guard lock(_repairs_mutex);
      status.repairs = _zone_repairs;
      status.sealed_custody_v1 = _older_forms.custody_v1;
      status.sealed_box = _older_forms.box;
      status.journal_off = _journal_off;
      const auto standing = _founding.standing();
      status.standing = standing == Standing::member ? "member" : standing == Standing::unfounded ? "unfounded" : "not_founded";
      if (standing != Standing::member) status.found_command = _founding.command();
      status.unbuilt = _zones->unbuilt();
      for (const auto& [zone, keys] : _zones->damaged()) status.damaged[zone].assign(keys.begin(), keys.end());
      status.tcp_refused = _dns ? _dns->refused_connections() : 0;
      status.reseed_waits_refused = _zones->reseed_waits_refused();
      status.materialised_writes = _zones->materialised_writes();
      status.materialised_restores = _zones->materialised_restores();
      status.expired_removed = _zones->expired_removed();
      status.materialised_unknown = _zones->materialised_unknown();
      status.materialised_absent = _zones->materialised_absent();
      status.keeps_absent = _zones->keeps_absent();
      status.materialise_failures = _zones->materialise_failures();
      status.refreshed_entries = _zones->refreshed_entries();
      status.refreshed_signatures = _zones->refreshed_signatures();
      status.unresolved_left_out = _transfers ? _transfers->unresolved_left_out() : 0;
      status.stored_build_failures = _transfers ? _transfers->stored_build_failures() : 0;
      status.dangling = _dangling;
      status.key_set_signatures_due = _zones->key_set_signatures_due();
      status.key_set_signatures_expired = _zones->key_set_signatures_expired();
      status.key_set_signatures = _key_set_signatures;
      return status;
    };
    sources.key = [this] { return _threshold ? _threshold->key() : std::nullopt; };
    sources.signed_set = [this](const std::string& origin) { return _threshold ? _threshold->signed_set(origin) : std::nullopt; };
    sources.sealing_keys = [this] { return serving_sealing_keys(); };
    sources.seal = [this](std::span<const std::uint8_t> secret, std::span<const std::uint8_t> to, const std::string& context) -> std::optional<std::string> {
      return _sealing ? seal_secret(*_sealing, secret, to, context) : std::nullopt;
    };
    sources.stage_roll = [this](const std::string& origin, const std::string& name, bool external) {
      if (!_sealing) throw std::runtime_error("this node has no sealing key: a node with key custody serving the zones stages a roll");
      return stage_roll(*_zones, origin, name, *_sealing, serving_sealing_keys(), _entropy, static_cast<std::uint64_t>(wall_seconds()), external);
    };
    sources.retired = [this] { return _threshold ? _threshold->retired() : std::set<std::string>{}; };
    // An ask stands for twice dnssec.retire_after: a holder asked about as it
    // goes away is gone, and answered for, with a window left to count.
    sources.ask_retire = [this](const std::string& node, std::uint64_t now) {
      if (!_threshold) throw Threshold::RetireRefused("no_key", "this node takes no part in the key: ask on one that signs");
      const auto stands = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(_key_settings.retire_after).count()) * 2;
      return _threshold->ask_retire(node, static_cast<std::uint32_t>(std::min<std::uint64_t>(now + stands, 0xffffffffu)));
    };
    sources.retire_asks = [this] { return _threshold ? _threshold->retire_asks() : std::vector<Threshold::RetireAsk>{}; };
    // Forgotten on the operator's word, here alone (Decision 138): unfenced, so
    // both sides of a split could each forget the other.
    sources.forget_member = [this](const std::string& node) {
      if (!_threshold) throw Threshold::RetireRefused("no_key", "this node takes no part in the key: ask on one that signs");
      std::map<std::string, dannan::identity::NodeId> ids;
      _threshold->forgettable(node, roster_now(ids));
      const bool forgotten = _program.context().nodes().retire(ids.at(node));
      _program.logger("manannan")
          .warn("forgot " + node + " from the agreed roster on the operator's word, unfenced: a node on the other side of a split may forget this one");
      return forgotten;
    };
    sources.roll_settings = _roll_settings;
    sources.upstreams = [this] {
      if (!_upstream) throw std::runtime_error("this node keeps no upstream records");  // LCOV_EXCL_LINE: the admin API runs on the store
      return admin::upstreams_of(_upstream->targets(), _upstream->records(), _upstream->removals());
    };
    sources.remove_upstream_record = [this](const std::string& plugin, const std::string& digest) {
      if (!_upstream) throw std::runtime_error("this node keeps no upstream records");  // LCOV_EXCL_LINE: the admin API runs on the store
      return _upstream->remove_record(plugin, digest);
    };
    sources.put_upstream = [this](const std::string& plugin, const std::string& text) {
      if (!_upstream) throw std::runtime_error("this node keeps no upstream records");  // LCOV_EXCL_LINE: the admin API runs on the store
      YAML::Node settings;
      std::vector<std::string> secrets;
      try {
        settings = YAML::Load(text);
        secrets = secret_keys(registry_schema(plugin));
        if (plugin == "aws_route53") aws::check_settings(settings);
      } catch (const std::runtime_error& refused) {
        throw std::invalid_argument(refused.what());
      }
      switch (_upstream->put_settings(plugin, settings, secrets)) {
        case SettingsPut::founded:
          return admin::PutUpstream::founded;
        case SettingsPut::replaced:
          return admin::PutUpstream::replaced;
        case SettingsPut::kept:
          break;
      }
      return admin::PutUpstream::kept;
    };
    sources.remove_upstream = [this](const std::string& plugin) {
      if (!_upstream) throw std::runtime_error("this node keeps no upstream records");  // LCOV_EXCL_LINE: the admin API runs on the store
      switch (_upstream->remove_registry(plugin)) {
        case RegistryRemoval::removed:
          return admin::RemovedUpstream::removed;
        case RegistryRemoval::has_records:
          return admin::RemovedUpstream::has_records;
        case RegistryRemoval::absent:
          break;
      }
      return admin::RemovedUpstream::absent;
    };
    sources.add_upstream_record = [this](const std::string& plugin, const std::string& node, const std::string& text) {
      if (!_upstream) throw std::runtime_error("this node keeps no upstream records");  // LCOV_EXCL_LINE: the admin API runs on the store
      YAML::Node record;
      try {
        record = YAML::Load(text);
      } catch (const YAML::Exception& error) {                                // LCOV_EXCL_LINE: the route gives JSON, which is YAML
        throw std::invalid_argument(std::string("record: ") + error.what());  // LCOV_EXCL_LINE
      }
      bool member = false;
      for (const auto& one : _program.context().nodes().snapshot().all) member = member || dannan::identity::to_string(one.id) == node;
      if (!member) throw std::invalid_argument("node " + node + " is not a member of the cluster");
      if (plugin == "aws_route53") {
        try {
          aws::check_record(record);
        } catch (const std::runtime_error& refused) {
          throw std::invalid_argument(refused.what());
        }
      }
      try {
        const auto added = _upstream->add_record(plugin, node, record);
        return admin::AddedUpstream{added.added ? admin::AddedUpstream::Outcome::added : admin::AddedUpstream::Outcome::kept, added.digest, "", added.cleared};
      } catch (const NoRegistry&) {
        return admin::AddedUpstream{admin::AddedUpstream::Outcome::no_registry, "", "", false};
      } catch (const RecordBound& bound) {
        return admin::AddedUpstream{admin::AddedUpstream::Outcome::bound, "", bound.holder, false};
      }
    };
    sources.late_data = [this] { return admin::LateData{_node_id, _late->asked()}; };
    sources.read_late = [this](const LateInbox::Item& item) { return _late->read(item); };
    sources.answer_late = [this](const LateInbox::Item& item, bool keep) {
      const auto answered = _late->answer(item, keep);
      _zone_reload->request();  // a batch with no question left goes then
      return answered;
    };
    const auto warn = [this](const std::string& line) { _program.logger("manannan").warn("admin API: " + line); };
    sources.warn = warn;
    _admin_backend = std::make_unique<admin::StoreBackend>(zones, *_admin_log, _sha256, _entropy, std::move(sources));

    const auto now_ns = [this] { return wall_ns(); };
    const auto run = [this](std::function<void()> job) {
      const dannan::sched::WorkContext context(dannan::sched::FrameType::foreground, {}, nullptr, "manannan admin API");
      return _program.context().workers().submit(context, [job = std::move(job)](dannan::sched::WorkerPool::Turn&) { job(); }).accepted;
    };
    _admin_store = std::make_unique<admin::KeyValue>(admin::key_value(*_administrators));
    _start_writes.make("the local administrator's password cannot be put in the store", [this] { take_local_administrator(); });
    if (!_admin_settings.local) log.info("the local administrator's sign-in is off (admin.local)");

    // The kit (Decisions 144 and 148): the local administrator's sessions (dss_), then admin.tokens.
    _admin_tokens = std::make_unique<ConfiguredTokens>(_admin_settings.tokens);
    _token_verifier = std::make_unique<dannan::admin::TokenVerifier>(*_admin_tokens, _sha3_256);
    _local_administrator = std::make_unique<admin::LocalAdministrator>(*_admin_store, _admin_settings.local, warn);
    _hashing = std::make_unique<boost::asio::thread_pool>(1);  // passwords are hashed here, never on the server's executor
    dannan::admin::SignOnOptions sign_on;
    sign_on.unknown_cost = admin::local_administrator_cost;
    {
      const std::lock_guard lock(_administrator_mutex);  // the users are read under it, as take_local_administrator writes them
      _sign_on = std::make_unique<dannan::admin::PasswordSignOn>(std::move(sign_on), *_local_administrator, _argon2id, _sha3_256, _entropy, _time, _wall,
                                                                 _hashing->get_executor(), _program.logger("manannan"));
    }
    _admin_verifier = std::make_unique<dannan::admin::FirstOf>(
        std::vector<dannan::admin::FirstOf::Entry>{{*_sign_on, std::string(dannan::admin::session_prefix)}, {*_token_verifier, {}}});
    dannan::admin::ApiOptions api_options;
    api_options.service = "manannan";
    api_options.version = manannan::version;
    api_options.cors_origins = _admin_settings.cors_origins;
    api_options.body_bytes = _admin_settings.body_limit;
    _admin_api =
        std::make_unique<dannan::admin::Api>(std::move(api_options), *_admin_verifier, _time, _wall, _program.io().get_executor(), _program.logger("manannan"));
    admin::MountOptions options;
    options.run = run;
    options.now_ns = now_ns;
    options.body_limit = _admin_settings.body_limit;
    options.batch_limit = _admin_settings.batch_limit;
    options.limits = _admin_settings.limits;
    options.step_up = _admin_settings.step_up;
    options.step_up_acr = _admin_settings.step_up_acr;
    admin::mount(*_admin_api, *_admin_backend, std::move(options));
    _sign_on->add_routes(*_admin_api);
    // Dannan's own view of the node (members, peers, partition, clock), at manannan:read.
    auto& context = _program.context();
    _dannan_routes = std::make_unique<dannan::admin::DannanRoutes>(
        *_admin_api, context.nodes(), context.hlc(), context.time().source(), _wall, [this] { return _program.node().votes(); },
        _admin_settings.clock_offset_bound);
    // The kit's fixed routes, and the screens as a Tir Admin plugin when they are installed.
    dannan::admin::CommonOptions common;
    common.cluster_id = _admin_settings.cluster_id;
    common.node_id = _node_id;
    common.version = manannan::version;
    const auto manifest_file = _admin_settings.plugin / "tir-admin.json";
    if (std::ifstream in{manifest_file, std::ios::binary}) {
      try {
        common.manifest = admin::plugin_manifest(std::string(std::istreambuf_iterator<char>(in), {}));
      } catch (const std::invalid_argument& error) {
        throw std::runtime_error(manifest_file.string() + ": " + error.what());
      }
      common.module_prefix = "/admin/";
      if (_admin_settings.local) common.manifest["password"] = "/session";  // where the page signs on
      dannan::http::StaticSiteOptions site;
      site.root = _admin_settings.plugin;
      site.immutable_prefix = "/plugin-";  // the module's names carry their content's hash
      _admin_module = std::make_unique<dannan::http::StaticSite>(std::move(site), _files);
    } else {
      log.info("no admin screens: " + manifest_file.string() + " cannot be read (admin.plugin)");
    }
    _cluster_members = std::make_unique<dannan::admin::VectorSource<dannan::admin::ClusterMember>>(
        _cluster_spec, [this] { return admin::cluster_members(admin_nodes(), _node_id, manannan::version); });
    _admin_common = std::make_unique<dannan::admin::Common>(
        std::move(common), *_admin_api, context.time().source(),
        [this] { return admin::readiness_of(_program.context().readiness().health(), _program.context().readiness().checks()); },
        [this] { return admin::checks_of(_program.context().readiness().checks()); }, *_cluster_members, _admin_module.get());
    dannan::http::Router router;
    _admin_api->install(router);
    _admin_common->install(router);

    // The operator's certificate, or one this node makes and keeps (never RSA: Dannan refuses it).
    dannan::listen::CertificatePaths paths{_admin_settings.certificate, _admin_settings.key, {}};
    if (paths.chain.empty()) {
      const auto made = _admin_certificates.ensure(_admin_settings.state / "admin", admin_names(_admin_settings.listen), wall_seconds());
      log.info(std::string(made.made ? "made" : "using") + " the admin API's self-signed certificate, SHA-256 fingerprint " + made.fingerprint);
      paths.chain = made.chain;
      paths.key = made.key;
    }
    const auto certificates = std::make_shared<dannan::listen::Certificates>(paths);
    dannan::http::ServerOptions server_options;
    server_options.error_body = admin::error_responses(_admin_api->error_body(), warn, now_ns);
    server_options.time = &_time;
    _admin_server = std::make_unique<dannan::http::Server>(_program.io().get_executor(), std::move(server_options), std::move(router), nullptr, log);
    // Not ready from before the first listener binds: ready means serving, on every address.
    _program.context().readiness().set("manannan.admin", dannan::status::Health::not_ready, "the admin API is not serving on every address yet");
    for (const auto& text : _admin_settings.listen) {
      const auto [host, port] = parse_listen(text);
      dannan::listen::ListenerConfig config;
      config.name = "admin";
      config.host = host;
      config.port = port;
      config.certificates = certificates;
      config.tls.alpn = {"http/1.1"};
      // Browsers take no ML-DSA certificate: the ECDSA one (the operator's or the made one) under
      // admin.browser, a WARN at each handshake. The key exchange stays the Suite's.
      config.tls.tuning = tls_tuning();
      config.tls.tuning.signature_algorithms += std::string(":") + ecdsa_signature_algorithms;
      config.tls.tuning.classical.certificate = _admin_browser;
      auto& listener = _admin_listeners.emplace_back(std::make_unique<dannan::listen::StreamListener>(_program.io(), std::move(config), &_time));
      try {
        _admin_server->serve(*listener);
      } catch (const std::exception& error) {
        throw std::runtime_error("cannot listen for the admin API on " + text + ": " + error.what());
      }
      log.info("serving the admin API over HTTPS on " + host + " port " + std::to_string(listener->port()));
    }
    _program.context().readiness().set("manannan.admin", dannan::status::Health::not_ready, "the admin API cannot read its store yet");
    {
      const std::lock_guard lock(_administrator_mutex);
      _admin_serving = true;
    }
    check_admin();  // ready now if the store could already be read
  }

  // What `manannan admin-password` and `admin-remove` left in the state
  // directory, into the store, and each file removed. One that cannot be read
  // is left for the operator and logged. Run by the start, the service's
  // thread and, on a reload, a worker, which may come after the API stopped.
  // What was given while the node waited is the founding's:
  // taken where the founding was made, and never carried into a cluster by
  // joining it. A later one is the operator's change, taken after it.
  void take_local_administrator() {
    const std::lock_guard lock(_administrator_mutex);
    if (!_admin_store || waiting()) return;
    if (_password_held) keep_password_waiting();
    _password_held = false;
    const auto waited = files_given(_admin_settings.state, waiting_password_file);
    const auto given = files_given(_admin_settings.state, admin_password_file);
    if (!waited.empty() || !given.empty()) carry_old_administrator();  // first, so that a password given now is the later
    for (const auto& held : waited) {
      if (_founding.founded_here())
        take_password(held);
      else
        _program.logger("manannan").warn(held.string() + " is not taken: this node joined a cluster, which has its own administrators; remove the file");
    }
    for (const auto& file : given) take_password(file);
  }

  // 0.5's administrator, into the space the administrators have now: by the node the cluster was
  // founded from, once a run at most. With _administrator_mutex held.
  void carry_old_administrator() {
    if (_administrator_carried || !_administrators || waiting() || !_founding.founded_here()) return;
    const auto log = _program.logger("manannan");
    if (admin::carry_administrator(admin::key_value(*_admin_log), admin::key_value(*_administrators), _sha256,
                                   [&](const std::string& line) { log.warn(line); })) {
      log.info("the local administrator is carried from the store of before");
      reload_sign_on();
    }
    _administrator_carried = true;
  }
  // After each load of the zones until it is done, on their thread: it may wait on the cluster's
  // newest head, which the DNS must not.
  void check_administrators() {
    const std::lock_guard lock(_administrator_mutex);
    try {
      carry_old_administrator();
    } catch (const std::exception& error) {
      _program.logger("manannan").warn(std::string("cannot carry the local administrator from the store of before yet: ") + error.what());
    }
  }

  // While the node waits: a password given is kept aside under its own name,
  // so one given before the founding is told from one given after it, however
  // the node is stopped between.
  void hold_password() {
    const std::lock_guard lock(_administrator_mutex);
    if (!waiting()) return;
    _password_held = true;
    keep_password_waiting();
  }
  // With _administrator_mutex held.
  void keep_password_waiting() {
    for (const auto& file : files_given(_admin_settings.state, admin_password_file)) {
      const auto given = file.filename().string().substr(std::string(admin_password_file).size());
      std::error_code failed;
      std::filesystem::rename(file, _admin_settings.state / (waiting_password_file + given), failed);
      if (failed)
        _program.logger("manannan").warn("cannot keep " + file.string() + " until the founding: " + failed.message());  // LCOV_EXCL_LINE
      else
        _program.logger("manannan").info("the local administrator's password is kept until the cluster is founded from this node");
    }
  }

  // With _administrator_mutex held.
  void take_password(const std::filesystem::path& file) {
    const auto log = _program.logger("manannan");
    std::ifstream in(file, std::ios::binary);
    const std::string record((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const auto parsed = admin::json::parse(record);
    const auto* removed = parsed && parsed->is_object() ? parsed->as_object().if_contains("remove") : nullptr;
    const auto set = admin::decode_local_administrator({}, record);
    std::string done;
    if (removed && removed->is_string()) {
      const std::string name(removed->as_string());
      done = admin::remove_local_administrator(*_admin_store, name) ? "the local administrator " + name + " is removed, for every node"
                                                                    : "there is no local administrator " + name + " to remove";
    } else if (set && dannan::identity::from_phc(set->phc)) {
      admin::set_local_administrator(*_admin_store, set->username, set->phc, wall_ns(), _entropy);
      done = "the local administrator " + set->username + " is set, for every node";
    } else {
      log.warn("cannot read " + file.string() + ": set it again with manannan admin-password");
      return;
    }
    std::filesystem::remove(file);
    reload_sign_on();
    log.info(done);
  }

  // The sign-on's users read again from the store, with _administrator_mutex held: a store that
  // cannot be read leaves the users it had.
  void reload_sign_on() {
    if (!_admin_store || !_sign_on) return;
    try {
      _sign_on->reload();
    } catch (const std::exception& error) {
      _program.logger("manannan").warn(std::string("cannot read the local administrator: ") + error.what());
    }
  }

  // The admin API listens before its store may be read (its space has no decoded head yet): until
  // a read of it succeeds, the sign-on has no user and answers 401. Nothing is read, and nothing
  // said ready, before every listener serves (the end of start_admin). Read at each load of the zones (a minute apart at
  // most) and after each cycle of the service until one succeeds, which is logged once;
  // "manannan.admin" in the node's readiness, not_ready from the listening, says which holds.
  void check_admin() {
    std::string why;
    {
      const std::lock_guard lock(_administrator_mutex);
      if (!_admin_store || !_admin_serving) return;
      const bool was_readable = _admin_readable;
      if (!_admin_readable) try {
          (void)_admin_store->list(admin::local_administrators_prefix, false);
          _admin_readable = true;
        } catch (const std::exception& error) {
          why = std::string("the admin API cannot read its store yet: ") + error.what();
        }
      // The local administrator read again, so a password set at another node signs on here too.
      if (_admin_readable) reload_sign_on();
      if (_admin_readable && !was_readable) _program.logger("manannan").info("the admin API is ready: its store can be read");
    }
    if (why.empty()) _program.context().readiness().set("manannan.admin", dannan::status::Health::ready);
  }

  void stop_admin() {
    if (_admin_server) {
      auto stopped = std::make_shared<std::promise<void>>();
      _admin_server->stop([stopped] { stopped->set_value(); });
      stopped->get_future().wait_for(std::chrono::seconds(5));
    }
    for (auto& listener : _admin_listeners) listener->stop();
    // No hash runs past here; the sign-on itself lives as long as the API it added routes to.
    if (_hashing) {
      _hashing->stop();
      _hashing->join();
    }
    _hashing.reset();
    _admin_server.reset();
    _admin_listeners.clear();
    _admin_backend.reset();
    {
      const std::lock_guard lock(_administrator_mutex);
      _admin_store.reset();
      _admin_readable = false;
      _administrators.reset();
      _admin_log.reset();
    }
  }

  // The cluster's nodes as the API shows them: the roster's, with the
  // addresses each last observed, and whether it serves the zones.
  std::vector<admin::NodeInfo> admin_nodes() {
    std::map<std::string, admin::NodeInfo> nodes;
    const auto roster = _program.context().nodes().snapshot();
    const auto said = adverts_of(roster);
    for (const auto& record : roster.all) {
      auto& node = nodes[dannan::identity::to_string(record.id)];
      node.id = dannan::identity::to_string(record.id);
      node.public_path = record.path_class == dannan::membership::PathClass::public_path;
      node.serves = said.serving.count(node.id) > 0;
      node.health = static_cast<std::uint8_t>(dannan::status::health_of(record));
    }
    for (const auto& record : roster.active) {
      auto& node = nodes[dannan::identity::to_string(record.id)];
      node.id = dannan::identity::to_string(record.id);
      node.active = true;
    }
    if (_upstream)
      for (const auto& [id, addresses] : _upstream->all_addresses()) {
        auto& node = nodes[id];
        node.id = id;
        node.ipv4 = addresses.ipv4;
        node.ipv6 = addresses.ipv6;
        node.observed_ns = addresses.observed_ns;
      }
    std::vector<admin::NodeInfo> out;
    for (auto& [id, node] : nodes) out.push_back(std::move(node));
    return out;
  }

  // What the record sets bound to nodes answer from: each node's last
  // observed addresses, with whether Dannan's roster has it active and its
  // reachability says it is on a public path (spec 5.1: a node behind NAT
  // is never in a node-bound answer).
  Bindings bindings() {
    Bindings out;
    out.now_ns = wall_ns();
    const auto roster = _program.context().nodes().snapshot();
    for (const auto& [id, addresses] : _upstream->all_addresses()) {
      NodeView view{addresses.ipv4, addresses.ipv6, addresses.observed_ns, false, false};
      for (const auto& record : roster.all) {
        if (dannan::identity::to_string(record.id) != id) continue;
        view.public_path = record.path_class == dannan::membership::PathClass::public_path;
        // Its adverts and health, for the service record sets (spec 8.4).
        for (const auto& [key, value] : record.adverts) view.adverts[key] = std::string(value.begin(), value.end());
        view.health = static_cast<std::uint8_t>(dannan::status::health_of(record));
      }
      for (const auto& record : roster.active)
        if (dannan::identity::to_string(record.id) == id) view.active = true;
      out.nodes[id] = view;
    }
    return out;
  }

  // The zone-signing key of `generation`, from custody's seal root: with
  // SHA-384 from the state's boundary on, as 0.5 derived it before
  // (Decision 47), so no key already published changes.
  std::shared_ptr<const dns::Ed25519Key> derived_key(std::uint64_t generation, const RolloverState& state) {
    const auto label = zone_signing_label(generation);
    const auto secret = generation >= state.sha384_from.value_or(0) ? _program.context().identity().derive_local(label) : _derive_v1(label);
    return std::make_shared<const dns::Ed25519Key>(dns::Ed25519Key::from_seed(_ed25519_signer, secret.reveal().first(32)));
  }

  // The zone-signing key this node signs with, as its rollover left it.
  void take_zone_signing() {
    if (_zone_signing || !_signs || !_dns) return;
    const auto state = take_up(rollover_keeping(), wall_seconds());
    _zone_signing = derived_key(state.generation, state);
    _zone_generation = state.generation;
  }

  // Where this node's rollover is kept: the store, and the counter sealed beside its custody.
  RolloverKeeping rollover_keeping() {
    auto& identity = _program.context().identity();
    return {[this] { return _zones->rollover(_node_id); }, [this](const std::string& state) { _zones->save_rollover(_node_id, state); },
            [&identity] { return identity.counter(zone_signing_counter); },
            [&identity](std::uint64_t generation) { identity.advance_counter(zone_signing_counter, generation); }};
  }

  // The wall clock's time since the epoch, as the store and the signatures date things.
  std::int64_t wall_seconds() const { return static_cast<std::int64_t>(_wall.unix_ms() / 1000); }
  std::int64_t wall_ns() const { return static_cast<std::int64_t>(_wall.unix_ms()) * 1000000; }

  // How long the threshold key signs a DNSKEY set for: the coordinator asks
  // again at half of it, and a load warns from then (Decision 118).
  static constexpr std::int64_t key_set_days = 30;

  // A signature window from an hour before the hour to `days` after it, so
  // builds within the hour sign alike.
  dns::SignatureWindow window_of(std::int64_t days) const {
    const auto now = wall_seconds();
    const auto hour = now - now % 3600;
    return {static_cast<std::uint32_t>(hour - 3600), static_cast<std::uint32_t>(hour + days * 24 * 3600)};
  }

  // What this node signs with now: its zone-signing key (fourteen-day
  // signatures, renewed by each rebuild), and the DNSKEY sets the threshold
  // key-signing key has signed (spec 6). No node holds that key.
  const dannan::crypto::Hash* nsec3_sha1() const { return _sha1 ? &*_sha1 : nullptr; }

  // One use of a relaxation (Decision 39): one WARN line naming it, what
  // was accepted from whom, and how to refuse it; false when it is refused
  // or that line cannot be written.
  bool admit_relaxation(const dannan::crypto::Relaxation& relaxation, std::string_view peer, std::string_view accepted) {
    try {
      return relaxation.admit(_program.logger("manannan"), peer, accepted);
    } catch (const std::exception&) {  // LCOV_EXCL_LINE
      return false;                    // LCOV_EXCL_LINE
    }
  }
  bool admit_nsec3(std::string_view peer, std::string_view accepted) { return admit_relaxation(_nsec3, peer, accepted); }

  // Every member's adverts, live or not: node id to key to value.
  static std::map<std::string, std::map<std::string, std::string>> advert_map(const dannan::RosterSnapshot& roster) {
    std::map<std::string, std::map<std::string, std::string>> adverts;
    for (const auto& record : roster.all) {
      auto& of = adverts[dannan::identity::to_string(record.id)];
      for (const auto& [key, value] : record.adverts) of[key] = std::string(value.begin(), value.end());
    }
    return adverts;
  }

  // What the members say in their roster records (threshold.h, said_of),
  // with this node serving at once when it has DNS. An advert that is not
  // what it should be counts as absent; its line is said whenever the set of
  // such lines changes, never thrown. The zone thread and the admin API's
  // workers both ask.
  Said adverts_of(const dannan::RosterSnapshot& roster) {
    auto said = said_of(advert_map(roster));
    if (_dns) said.serving.insert(_node_id);
    std::lock_guard lock(_advert_lines_mutex);
    if (said.lines != _advert_lines)
      for (const auto& line : said.lines) _program.logger("manannan").warn(line);
    _advert_lines = said.lines;
    return said;
  }

  // The sealing keys of the serving nodes: only they hold update keys (Decision 73).
  std::map<std::string, Sealer::Octets> serving_sealing_keys() {
    if (!_threshold) return {};
    auto keys = _threshold->sealing_keys();
    const auto said = adverts_of(_program.context().nodes().snapshot());
    std::erase_if(keys, [&](const auto& entry) { return !said.serving.count(entry.first); });
    return keys;
  }

  SigningKeys signing_keys() {
    SigningKeys keys;
    keys.nsec3_sha1 = nsec3_sha1();  // for serving too
    if (!_zone_signing) return keys;
    keys.zone_signing = _zone_signing;
    keys.sha256 = &_sha256;
    keys.window = window_of(14);
    keys.key_set_window = window_of(key_set_days);
    return keys;
  }

  // One step of this node's part in the threshold key's ceremony: as the
  // coordinator when it holds the lease, and as a member. The key's holders
  // are the agreed roster's members that have published a sealing key,
  // present or not (Decision 67); one unheard for longer than
  // dnssec.retire_after is reported gone, and retired for good only on an
  // operator's ask answered yes by more than half of the key's holders
  // (Decisions 132, 134), here and in Dannan's roster. Each signed zone's DNSKEY
  // set is every published zone-signing key and the key's own, signed for
  // thirty days and asked again at half that. A node refusing "dnssec.sign"
  // holds no zone-signing key and takes no part. The holders are the serving
  // nodes, topped up to three by the others in node-id order (Decision 73).
  // The agreed roster as this node sees it now: members, how long each absent
  // one has been gone, and who is reachable; `ids` gets each member's id by name.
  RosterView roster_now(std::map<std::string, dannan::identity::NodeId>& ids) {
    auto& nodes = _program.context().nodes();
    RosterView view;
    view.retire_after = _key_settings.retire_after;
    const auto now = _time.now();
    for (const auto& id : nodes.members()) {
      const auto name = dannan::identity::to_string(id);
      ids.emplace(name, id);
      view.members.push_back(name);
      if (const auto since = nodes.absent_since(id)) view.absent_for[name] = std::chrono::duration_cast<std::chrono::milliseconds>(now - *since);
    }
    for (const auto& record : nodes.active()) view.active.push_back(dannan::identity::to_string(record.id));
    return view;
  }

  void step_threshold() {
    if (!_threshold || !_signs) return;
    const auto log = _program.logger("manannan");
    auto& nodes = _program.context().nodes();
    std::map<std::string, dannan::identity::NodeId> ids;
    RosterView view = roster_now(ids);
    view.sealers = _threshold->sealers();
    const auto said = adverts_of(nodes.snapshot());
    view.serving.assign(said.serving.begin(), said.serving.end());
    view.refusing = said.refusing;
    view.retired = _threshold->retired();
    Threshold::Wanted wanted = wanted_from(view);
    wanted.majority = majority().ok;
    const auto lease = _port->acquire_lease(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(5));
    if (lease.lease && dannan::identity::to_string(lease.lease->holder) == _node_id &&
        (lease.outcome == dagda::lease::Acquisition::Outcome::held || lease.outcome == dagda::lease::Acquisition::Outcome::taken)) {
      wanted.coordinator_epoch = lease.lease->epoch;
      wanted.lease = lease.lease;
    }
    wanted.key_sets = _key_sets;
    wanted.ttls = _key_set_ttls;
    wanted.window = window_of(key_set_days);
    wanted.now = static_cast<std::uint32_t>(wall_seconds());
    auto lines = _threshold->step(wanted);
    // A holder the majority retired leaves Dannan's agreed roster too, so the partition reading no
    // longer counts it; seen to join again, it is a member again.
    for (const auto& gone : _threshold->retired()) {
      const auto id = ids.find(gone);
      if (id == ids.end() || gone == _node_id || std::find(view.active.begin(), view.active.end(), gone) != view.active.end()) continue;
      if (nodes.retire(id->second)) lines.push_back("retired " + gone + " from the agreed roster");
    }
    if (lines != _threshold_lines)
      for (const auto& line : lines) log.info("key-signing key: " + line);
    _threshold_lines = lines;
  }

  static constexpr const char* zone_signing_counter = "manannan/zone-signing";
  static std::string zone_signing_label(std::uint64_t generation) { return "manannan/zone-signing/" + std::to_string(generation); }

  // This node's zone-signing key rollover (Decision 30): the current key and
  // the next published, the switch once the period is over and the next key
  // is in every signed DNSKEY set long enough, the old key kept a while.
  void roll_zone_signing() {
    if (!_zone_signing) return;
    const auto kept = rollover_keeping();
    const auto now = wall_seconds();
    const RolloverState state = take_up(kept, now);
    const auto next = zone_signing_dnskey(*derived_key(state.generation + 1, state));
    bool next_in_sets = false;
    // In every signed zone's key state, as the last load read it (Decision 127).
    if (_threshold) {
      next_in_sets = !_key_sets.empty();
      for (const auto& [zone, keys] : _key_sets) {
        const auto set = _key_states.find(zone);
        next_in_sets =
            next_in_sets && set != _key_states.end() && std::find(set->second.dnskeys.begin(), set->second.dnskeys.end(), next) != set->second.dnskeys.end();
      }
    }
    const RolloverStep step = turn(kept, state, now, next_in_sets);
    // By the generation signed with, not by the counter: a counter whose write to disk failed still reads as moved.
    if (_zone_generation != step.state.generation) {
      _zone_signing = derived_key(step.state.generation, step.state);
      _zone_generation = step.state.generation;
      _program.logger("manannan")
          .info("this node's zone-signing key rolled to generation " + std::to_string(step.state.generation) + ", key tag " +
                std::to_string(dns::key_tag(zone_signing_dnskey(*_zone_signing))));
    }
    std::vector<std::vector<std::uint8_t>> published;
    for (const auto generation : step.publish) published.push_back(zone_signing_dnskey(*derived_key(generation, step.state)));
    _zones->publish_keys(_node_id, published);
    if (!_zone_key_published)
      _program.logger("manannan")
          .info("this node's zone-signing key is published, key tag " + std::to_string(dns::key_tag(zone_signing_dnskey(*_zone_signing))));
    _zone_key_published = true;
  }

  // The certbot inis of update_keys this node can keep through a roll: each
  // one it can read, as SecretFiles reads it, holding one dns_rfc2136_secret
  // line. Any other is said and not kept, so no roll waits on it.
  void check_inis() {
    const auto log = _program.logger("manannan");
    for (auto ini = _update_inis.begin(); ini != _update_inis.end();) {
      try {
        (void)rewrite_certbot_secret(_secret_files.read(ini->second), "checked");
        log.info("the certbot ini " + ini->second.string() + " is kept through the rolls of the update key " + ini->first);
        ++ini;
      } catch (const std::exception& error) {
        log.warn("the certbot ini " + ini->second.string() + " of the update key " + ini->first + " is not kept through its rolls: " + error.what());
        ini = _update_inis.erase(ini);
      }
    }
  }
  void log_inis_unkept(const std::string& why) {
    for (const auto& [name, path] : _update_inis)
      _program.logger("manannan").warn("the certbot ini " + path.string() + " of the update key " + name + " is not kept through its rolls: " + why);
  }

  void load_zones() {
    const auto log = _program.logger("manannan");
    const auto standing = _founding.standing();
    say_standing(standing);
    if (standing != Standing::member) hold_password();
    if (standing == Standing::not_founded) return;  // no store to read: every query stays REFUSED
    const bool member = standing == Standing::member;
    _zone_writes.retry();
    check_admin();
    if (member) step_keys();
    // Only a member can tell what the cluster has removed.
    if (member) _late->step();
    count_older_forms();
    // A change agreed and not yet applied here (its node lost on the way) is applied first.
    if (member)
      for (const auto& line : _zones->settle_pending()) log.warn(line);
    // Damage in a journal (an entry or snapshot not matching its name) is
    // never served; each damaged key is logged once, at ERROR.
    for (const auto& [zone, keys] : _zones->damaged())
      for (const auto& key : keys)
        if (_damage_logged.insert(key).second) log.error("the zone " + zone + "'s journal holds damage, not served: " + key);
    // A key a zone's acl rule or notify target names, removed since, matches
    // nothing (Decision 108): shown in the status, and logged once at WARN.
    try {
      auto dangling = dangling_keys(*_zones);
      for (const auto& [zone, keys] : dangling)
        for (const auto& key : keys)
          if (_dangling_logged.insert(zone + " " + key).second)
            log.warn("the zone " + zone + "'s transfer rules or notify targets name " + key + ", no key of the zone: it matches nothing");
      std::lock_guard lock(_repairs_mutex);
      _dangling = std::move(dangling);
    } catch (const std::exception& error) {                                                 // LCOV_EXCL_LINE: the store failing mid-read
      log.warn(std::string("the zones' rule keys could not be checked: ") + error.what());  // LCOV_EXCL_LINE
    }
    // Each zone's key state (Decision 127): the threshold's signed sets, each
    // written where it is later than what the zone holds, by any node.
    if (member && _threshold) {
      try {
        for (const auto& [zone, set] : _threshold->signed_sets()) _zones->put_key_state(zone, set);
      } catch (const std::exception& error) {
        log.warn(std::string("the zones' key states could not be written: ") + error.what());
      }
    }
    try {
      const auto bound = bindings();
      const auto snapshot = _zones->load(bound, signing_keys());
      // The step above went by the key sets as they were: changed, it is taken again with these.
      if (_follow_up.after(snapshot.key_sets)) _zone_reload->request();
      if (const auto zones = _follow_up.unsettled(); !zones.empty()) {
        std::string named;
        for (const auto& zone : zones) named += (named.empty() ? "" : ", ") + zone;
        log.warn("the zone-signing key sets kept changing over " + std::to_string(KeySetFollowUp::most_follow_ups) +
                 " loads in a row; no more loads are asked for them until they settle: " + named);
      }
      _key_sets = snapshot.key_sets;
      _key_set_ttls = snapshot.key_set_ttls;
      _key_states = snapshot.key_states;
      // Without DNS the snapshot is only for the key sets: nothing is served, acknowledged, counted or said of it.
      if (!_dns) return;
      // The threshold key's signatures over the DNSKEY sets of the zones served (Decision 118), counted and shown in the status.
      _zones->count_key_set_signatures(snapshot);
      {
        std::lock_guard lock(_repairs_mutex);
        _key_set_signatures = snapshot.key_set_signatures;
      }
      // One line a load for each signature due, at WARN, and for each run out, at ERROR: the zone is served with it still.
      for (const auto& line : snapshot.key_set_warnings) log.warn(line);
      for (const auto& line : snapshot.key_set_errors) log.error(line);
      std::vector<DnsServer::ViewCatalogs> views;
      for (const auto& [name, view] : snapshot.views) views.push_back({view.networks, view.catalog, view.internal, name});
      if (_resolver) _resolver->serve(snapshot.catalog, snapshot.internal, views);
      _dns->serve(snapshot.catalog, snapshot.internal, std::move(views));
      // The change batches this snapshot holds, now served here; a failure is retried at the next load.
      try {
        _zones->acknowledge(_node_id, snapshot.batches, wall_ns());
      } catch (const std::exception& error) {                                             // LCOV_EXCL_LINE
        log.warn(std::string("cannot acknowledge the change batches: ") + error.what());  // LCOV_EXCL_LINE
      }
      // The zones signed with NSEC3, each time they change: a use of SHA-1 apiece (Decision 40).
      if (snapshot.nsec3_zones != _nsec3_zones)
        for (const auto& zone : snapshot.nsec3_zones)
          if (std::find(_nsec3_zones.begin(), _nsec3_zones.end(), zone) == _nsec3_zones.end()) admit_nsec3({}, "zone " + zone + " signed with NSEC3");
      _nsec3_zones = snapshot.nsec3_zones;
      // And every zone signed, with Ed25519 (Decision 39).
      for (const auto& zone : snapshot.signed_zones)
        if (std::find(_signed_zones.begin(), _signed_zones.end(), zone) == _signed_zones.end())
          admit_relaxation(_sign, {}, "zone " + zone + " signed with Ed25519");
      _signed_zones = snapshot.signed_zones;
      // What the repair dropped, each time it changes.
      if (snapshot.repairs != _zone_repairs)
        for (const auto& repair : snapshot.repairs) log.warn("zone repair: " + repair);
      {
        std::lock_guard lock(_repairs_mutex);
        _zone_repairs = snapshot.repairs;
      }
      if (snapshot.origins != _zone_origins) {
        std::string names;
        for (const auto& origin : snapshot.origins) names += (names.empty() ? "" : ", ") + origin;
        log.info("serving " + std::to_string(snapshot.origins.size()) + " zones" + (names.empty() ? "" : ": " + names));
        _zone_origins = snapshot.origins;
      }
      if (!member) return;
      // The materialiser's pass (Decision 121): what this node resolves the
      // journalled zones' bound and service sets to, stored for transfers,
      // and the expired sets removed. Its own failure is its own: the zones loaded are served.
      try {
        _zones->materialise(bound, _time.now(), _dns_settings.materialise_interval);
      } catch (const std::exception& error) {
        log.error(std::string("the materialiser's pass failed: ") + error.what());  // LCOV_EXCL_LINE
      }
      // S4: the stored signatures due signed again, in counted changes.
      try {
        if (const auto signed_again = _zones->refresh(_node_id, _time.now(), _dns_settings.materialise_interval))
          log.info("refreshed " + std::to_string(signed_again) + " stored zone signatures");
      } catch (const std::exception& error) {
        log.error(std::string("the signatures' refresh failed: ") + error.what());  // LCOV_EXCL_LINE
      }
    } catch (const std::exception& error) {
      log.error(std::string("cannot load the zones: ") + error.what() + "; the last loaded are still served");  // LCOV_EXCL_LINE
    }
  }

  // This node's part in the keys' ceremonies and rolls: each takes a lease or
  // a decision, so only a member's.
  void step_keys() {
    const auto log = _program.logger("manannan");
    try {
      take_zone_signing();
      roll_zone_signing();
    } catch (const std::exception& error) {
      log.warn(std::string("this node's zone-signing keys cannot be published, and will be tried again: ") + error.what());
    }
    try {
      step_threshold();
    } catch (const std::exception& error) {
      log.warn(std::string("the key-signing key's ceremony could not take its step: ") + error.what());
    }
    // The update keys sealed to each node that has joined since they were
    // made, and again to each whose sealing is in an older form.
    // Only the serving nodes hold them: a node that stops serving has its sealings dropped (Decision 74).
    if (_updates && _threshold) {
      try {
        if (const auto sealed = _updates->reseal(serving_sealing_keys()))
          log.info("sealed the update keys to the nodes that joined since they were made, or held them in an older form: " + std::to_string(sealed) +
                   " sealings");
      } catch (const std::exception& error) {
        log.warn(std::string("the update keys could not be sealed to the nodes that need them: ") + error.what());
      }
      // Its part in each staged roll of an update key (Decision 74): the inis it keeps claimed, and each
      // rewritten to the next secret, or back on an abort; a roll every claimant has taken committed.
      try {
        std::set<std::string> kept;
        for (const auto& [name, path] : _update_inis) kept.insert(name);
        keep_claims(*_zones, kept, _node_id);
        for (const auto& line : step_rolls(*_zones, _node_id, *_sealing, _secret_files, _update_inis, _threshold->retired(),
                                           static_cast<std::uint64_t>(wall_seconds()), _roll_settings))
          log.info(line);
      } catch (const std::exception& error) {
        log.warn(std::string("the update keys' rolls could not take their step, and will again: ") + error.what());
      }
    }
  }

  // What is left sealed to this node in a fallback's form (Decision 79),
  // for the admin status, and a line each time it changes: both reach zero
  // once all is sealed again, and then both relaxations can be refused.
  void count_older_forms() {
    const auto log = _program.logger("manannan");
    if (_sealing && _threshold) {
      try {
        OlderForms counts;
        _threshold->count_forms(*_sealing, counts);
        count_forms(*_zones, _node_id, *_sealing, counts);
        std::lock_guard lock(_repairs_mutex);
        if (counts != _older_forms)
          log.info("values sealed to this node in an older form: " + std::to_string(counts.custody_v1) + " to custody version 1's key, " +
                   std::to_string(counts.box) + " in 0.5's X25519 box");
        _older_forms = counts;
      } catch (const std::exception& error) {
        log.warn(std::string("the values sealed in an older form could not be counted: ") + error.what());
      }
    }
  }

  // The names HTTP exchanges look their hosts up through: resolv.conf's servers.
  dannan::dns::Resolver& http_names() {
    if (!_http_names) {
      dannan::dns::ResolverOptions options;
      options.time = &_time;
      options.entropy = &_entropy;  // each query's ID (RFC 5452)
      options.files = &_files;      // resolv.conf
      _http_names = std::make_unique<dannan::dns::Resolver>(_program.io().get_executor(), std::move(options));
    }
    return *_http_names;
  }

  // What every TLS context starts from: the Suite's groups and signature
  // algorithms, with no classical fallback, and the logger each relaxation's
  // WARN goes to. Each connection that takes more adds it under its own name.
  dannan::listen::TlsTuning tls_tuning() const {
    dannan::listen::TlsTuning tuning;
    tuning.groups = _suite.tls.groups;
    tuning.signature_algorithms = _suite.tls.signature_algorithms;
    tuning.classical.logger.emplace(_program.logger("tls"));
    return tuning;
  }

  // The kind's block at `route` (source.<kind>, registry.<kind>); throws when there is none.
  static YAML::Node block_at(const YAML::Node& document, const std::string& route) {
    auto block = resolve_yaml_root(document, route);
    if (!block) throw std::runtime_error(route + " is missing from the configuration");
    return block;
  }

  // The source the configuration names, with its own client: each external
  // system's TLS is set for that connection alone.
  std::unique_ptr<SourcePlugin> make_source(const std::string& kind, const YAML::Node& document) {
    const auto executor = _program.io().get_executor();
    const auto block = block_at(document, "source." + kind);
    if (kind == "cloudflare_trace") {
      auto settings = trace::read_settings(block);
      _source_http = std::make_unique<ClientRequester>(executor, http_names(), trace::client_options(settings, tls_tuning(), _cloudflare_trace), _time);
      return std::make_unique<trace::CloudflareTrace>(std::move(settings), *_source_http, executor, _logger);
    }
    if (kind == "amazon_check_ip") {
      auto settings = check_ip::read_settings(block);
      _source_http = std::make_unique<ClientRequester>(executor, http_names(), check_ip::client_options(settings, tls_tuning(), _aws_checkip), _time);
      return std::make_unique<check_ip::AmazonCheckIp>(std::move(settings), *_source_http, executor, _logger);
    }
    throw std::runtime_error("unknown source: " + kind + " (amazon_check_ip or cloudflare_trace)");
  }

  // A registry of `kind`, from its block in `document`.
  std::unique_ptr<RegistryPlugin> make_registry(const std::string& kind, const YAML::Node& document) {
    const auto executor = _program.io().get_executor();
    if (kind == "aws_route53") {
      auto settings = aws::read_settings(block_at(document, "registry.aws_route53"), _environment);
      if (!_route53_http)
        _route53_http = std::make_unique<ClientRequester>(executor, http_names(), aws::client_options(settings, tls_tuning(), _aws_route53), _time);
      return std::make_unique<aws::AwsRoute53>(std::move(settings), *_route53_http, executor, _wall, aws::Signing{_sha256, _hmac_sha256}, _logger);
    }
    throw std::runtime_error("unknown registry: " + kind + " (aws_route53)");
  }

  // Builds the service loop. Without the store, from the configuration's
  // registries, as 0.4 did. With it, from the records the store binds to
  // this node: the configuration's registries went into the store at the
  // import.
  void build() {
    const auto log = _program.logger("manannan");
    std::vector<Registry> registries;
    const auto add = [&](const std::string& name, const YAML::Node& document) {
      auto& registry = *_registries.emplace_back(make_registry(name, document));
      for (const auto& record : registry.records()) log.info("managing " + name + ":" + record);
      registries.push_back({name, &registry});
      return &registry;
    };
    // Without the store a node must keep some registry of its own; a node
    // joining a cluster's store may keep only what the store binds to it.
    if (!_upstream && _config.registry_plugins.empty()) throw std::runtime_error("manannan.registries must list at least one registry plugin");
    for (const auto& name : _config.registry_plugins) {
      if (_upstream) continue;
      if (add(name, _config.document)->records().empty()) throw std::runtime_error("registry " + name + " has no records configured");
    }
    _kept_records.clear();
    const bool readable = _founding.standing() != Standing::not_founded;
    if (_upstream && !readable) log.info("no upstream record is kept until the cluster is founded");
    if (_upstream && readable) {
      const auto targets = _upstream->targets();
      log.info("the upstream targets in the store: " + std::to_string(targets.size()));
      for (const auto& target : targets) {
        for (const auto& record : target.records)
          if (record.node == _node_id) _kept_records.insert(record_key(_sha256, target.plugin, record.record));
        const auto bound = std::count_if(target.records.begin(), target.records.end(), [&](const BoundRecord& record) { return record.node == _node_id; });
        if (bound == 0) {
          log.info("no record of " + target.plugin + " is bound to this node");
          continue;
        }
        add(target.plugin, document_for(target, _node_id, _config.document));
      }
    }
    _service = std::make_unique<Service>(*_source, std::move(registries), _config.cadence, _clock, _logger);
    // A loop that stops cycling reads as not ready once three cadences pass.
    auto& readiness = _program.context().readiness();
    const auto valid_for = std::chrono::duration_cast<std::chrono::milliseconds>(_config.cadence * 3);
    _service->on_cycle([this, &readiness, valid_for] {
      _start_writes.retry();
      check_admin();
      // A client whose DNS connections over TCP were closed past the bounds, once a cycle (Decision 106).
      if (_dns)
        for (const auto& client : _dns->take_refused_clients())
          _program.logger("manannan").warn("DNS connections over TCP from " + client + " were closed past dns.tcp_connections or dns.tcp_per_client");
      settle_removals();
      readiness.set("manannan.service", dannan::status::Health::ready, {}, valid_for);
    });
    // What this node sees of its own addresses, for the cluster.
    if (_upstream)
      _service->on_observed([this](const std::string& ipv4, const std::string& ipv6) {
        if (_founding.standing() == Standing::not_founded) return;
        const auto now = wall_ns();
        _upstream->record(_node_id, {ipv4, ipv6, now});
      });
  }

  // Which side of a split this node is on, for the majority gate (Decision 139).
  Majority majority() { return majority_of(_program.context().nodes().partition()); }

  // Each removed record's deletion at its registry, owed by this node: only
  // the records bound to it, never another node's, gone or not (Decision
  // 148). One this node's running service still keeps waits for the rebuild
  // that drops it, so the service does not write it back.
  void settle_removals() {
    if (!_upstream || _founding.standing() == Standing::not_founded) return;
    const auto remover = [this](const Target& one, const NodeAddresses& maintained) {
      const auto& bound = one.records.at(0);
      if (_kept_records.contains(record_key(_sha256, one.plugin, bound.record)))
        throw std::runtime_error("this node's service still keeps the record: it is deleted once the service is built again");
      const auto registry = make_registry(one.plugin, document_for(one, _node_id, _config.document));
      const auto names = registry->records();
      if (names.size() != 1) throw std::runtime_error("the removed record is not one record of " + one.plugin);
      std::map<manannan::AddressFamily, std::string> kept;
      if (!maintained.ipv4.empty()) kept[manannan::AddressFamily::ipv4] = maintained.ipv4;
      if (!maintained.ipv6.empty()) kept[manannan::AddressFamily::ipv6] = maintained.ipv6;
      return registry->remove(names.front(), kept);
    };
    try {
      if (const auto settled = _upstream->settle(_node_id, remover))
        _program.logger("manannan").info("settled " + std::to_string(settled) + " removed records at their registries");
    } catch (const std::exception& error) {
      _program.logger("manannan").warn("cannot settle the removed records: " + std::string(error.what()));
    }
  }

  // The configuration's registries as targets, each record bound to this
  // node. Their secrets, as each kind's settings schema marks them, stay in
  // the node's files.
  std::vector<Target> own_targets() {
    const auto log = _program.logger("manannan");
    std::vector<Target> own;
    for (const auto& name : _config.registry_plugins) {
      log.info("registry " + name + " is kept in the store: its block in the configuration only lends its secrets");
      own.push_back(found_target(name, _config.document["registry"][name], secret_keys(registry_schema(name)), _node_id));
    }
    return own;
  }

  // At each start: a registry the store lacks is founded from the
  // configuration's settings. Records are added through the admin API alone;
  // one listed here and not kept there by this node is said, once a start.
  void import_at_start(const std::vector<Target>& own) {
    const auto log = _program.logger("manannan");
    for (const auto& result : _upstream->import(_node_id, own))
      for (const auto& record : result.ignored)
        log.warn("record " + record + " of " + result.plugin +
                 " is in the configuration but not in the store for this node, so it is not published: add it with POST " + "/api/v1/upstreams/" +
                 result.plugin + "/records, or remove it from the configuration");
  }

  // On the loop's thread: runs the service until a stop, and builds it again
  // whenever the upstream targets change.
  void serve() {
    const auto log = _program.logger("manannan");
    while (true) {
      if (_service)
        _service->run(*_wake);
      else
        while (!_wake->stopping() && !_wake->reconfiguring()) _clock.wait_until(_clock.now() + std::chrono::hours(1), *_wake);
      if (_wake->stopping()) return;
      _wake->take_reconfigure();
      log.info("the upstream targets changed: loading them again");
      _service.reset();
      _registries.clear();
      try {
        build();
      } catch (const std::exception& error) {
        _service.reset();
        _registries.clear();
        log.error(std::string("cannot load the upstream targets: ") + error.what() + "; nothing is published until they change again");
      }
    }
  }

  dannan::supervise::Program& _program;
  Founding& _founding;   // the root's, outliving this
  LatePort& _late_port;  // likewise
  const dannan::crypto::Suite& _suite;
  DeriveV1 _derive_v1;
  dagda::Node* _store;
  std::optional<DagdaStore> _port;  // over _store's context, once it is open
  // The system's random octets: signing's, the query and request IDs, the
  // cookie secret. Declared first, so it outlives everything drawing on it.
  dannan::crypto::openssl::SystemEntropy _entropy;
  // The clocks every server, listener, resolver and client is handed; likewise declared first.
  dannan::contract::SystemWallClock _wall;
  dannan::contract::SteadyTimeSource _time;
  // The local administrator's password check (Argon2id, RFC 9106).
  dannan::crypto::openssl::Argon2id _argon2id{_entropy};
  // SHA-256 and HMAC-SHA256, which the protocols using them fix: SigV4's
  // (AWS, for Route 53 alone) and TSIG's (RFC 8945, the updates), with
  // HMAC-SHA384 and HMAC-SHA512, TSIG's other algorithms. Declared before
  // everything that holds them.
  dannan::crypto::openssl::EvpHash _sha256{dannan::crypto::algorithm::sha256};
  dannan::crypto::openssl::EvpHash _sha3_256{dannan::crypto::algorithm::sha3_256};  // admin.tokens' digests
  dannan::crypto::openssl::EvpHmac _hmac_sha256{dannan::crypto::algorithm::sha256};
  dannan::crypto::openssl::EvpHmac _hmac_sha384{dannan::crypto::algorithm::sha384};
  dannan::crypto::openssl::EvpHmac _hmac_sha512{dannan::crypto::algorithm::sha512};
  dns::TsigMacs _tsig{_hmac_sha256, _hmac_sha384, _hmac_sha512};
  // SHA-1, for NSEC3 alone (RFC 5155): the relaxation "dnssec.nsec3"
  // (Decision 40); none when it is refused.
  // Its relaxation, "dnssec.nsec3": admitted (WARN) at each use, or refused.
  dannan::crypto::Relaxation _nsec3;
  std::optional<dannan::crypto::openssl::EvpHash> _sha1;
  // DNSSEC signing: this node's zone-signing keys, derived from custody's
  // seal root (Ed25519, RFC 8080), and SHA-256 above for the CDS digests.
  dannan::crypto::openssl::EvpSigner _ed25519_signer{dannan::crypto::algorithm::ed25519, _entropy};
  // The threshold key-signing key's scheme, FROST(Ed25519, SHA-512): used
  // only where "dnssec.sign" is admitted. Declared before the Threshold.
  frost::FrostEd25519 _frost{_entropy};
  // The admin listener's own certificate when the operator names none: ECDSA P-256 (ES256), the
  // browser-facing exception in Dannan's table of external systems, made through the Certificates
  // port.
  dannan::crypto::openssl::EvpSigner _es256_signer{dannan::crypto::algorithm::es256, _entropy};
  dannan::crypto::openssl::X509Certificates _x509;
  // The disk the admin listener's certificate is kept on.
  dannan::storage::PosixFileSystem _files;
  AdminCertificates _admin_certificates{_files, _entropy, _es256_signer, _x509, _sha256};
  // DNSSEC validation (the resolver): a verifier per algorithm the zones of
  // the internet sign with, RSA among them because they force it (Decision
  // 31), and SHA-384 for DS digest 4.
  dannan::crypto::openssl::EvpHash _sha384{dannan::crypto::algorithm::sha384};
  dannan::crypto::openssl::EvpVerifier _rsa_sha256{dannan::crypto::algorithm::rs256};
  dannan::crypto::openssl::EvpVerifier _rsa_sha512{dannan::crypto::algorithm::rs512};
  dannan::crypto::openssl::EvpVerifier _ecdsa_p256{dannan::crypto::algorithm::es256};
  dannan::crypto::openssl::EvpVerifier _ecdsa_p384{dannan::crypto::algorithm::es384};
  dannan::crypto::openssl::EvpVerifier _ed25519{dannan::crypto::algorithm::ed25519};
  dannan::crypto::openssl::EvpVerifier _ed448{dannan::crypto::algorithm::ed448};
  // Every one of them is classical: the relaxation "dnssec.validate", each
  // above under it, as the recursor holds them; they outlive it.
  dannan::crypto::Relaxation _validate;
  // Its signing, the relaxation "dnssec.sign".
  dannan::crypto::Relaxation _sign;
  std::vector<std::unique_ptr<dannan::crypto::RelaxedVerifier>> _relaxed_verifiers;
  DnsServerSettings _dns_settings;
  std::optional<ResolverSettings> _resolver_settings;
  std::unique_ptr<DnsServer> _dns;
  std::unique_ptr<Forwarder> _forwarder;
  std::unique_ptr<DnsServer> _resolver;
  std::unique_ptr<dns::Recursor> _recursor;
  std::shared_ptr<RecursionQueue> _recursion_queue;
  std::vector<std::thread> _recursion_threads;
  // The zones' agreed serials, over the node's agreement and served from
  // the store the root hands in (none: no journal); before the zones, which hold them.
  std::shared_ptr<dannan::agree::AcceptorStore> _serials_store;
  std::string _journal_off;  // why zone changes are not journalled; set once, before the admin API serves
  std::optional<dannan::agree::Registers> _serials;
  std::optional<DannanAgreedRegisters> _agreed;
  std::unique_ptr<Zones> _zones;
  std::shared_ptr<ZoneReload> _zone_reload = std::make_shared<ZoneReload>();
  std::thread _zone_thread;
  std::optional<std::uint64_t> _roster_watch;
  std::shared_ptr<const dns::Ed25519Key> _zone_signing;
  std::uint64_t _zone_generation = 0;      // the generation of _zone_signing
  bool _zone_key_published = false;        // said once
  KeySetFollowUp _follow_up;               // the zone thread's
  std::vector<std::string> _advert_lines;  // the malformed adverts last said
  std::mutex _advert_lines_mutex;
  bool _signs = false;  // "dnssec.sign" admitted: it takes part in the key-signing key
  // What the start still owes the store: tried again at each load of the zones, on their thread, and after each cycle of the service, on its own.
  // Held while the node waits to be founded.
  OwedWrites _zone_writes{[this](const std::string& line) { _program.logger("manannan").warn(line); }, [this] { return !waiting(); }};
  OwedWrites _start_writes{[this](const std::string& line) { _program.logger("manannan").warn(line); }, [this] { return !waiting(); }};
  std::optional<Standing> _standing_said;  // the zone thread's
  // Sealing (Decision 44): this node's sealers once it has custody, the
  // previous hybrid key, and 0.5's box under its relaxation
  // "sealing.x25519". Declared before what holds them.
  dannan::crypto::Relaxation _sealing_x25519;
  dannan::crypto::Relaxation _sealing_custody_v1;
  // TLS (Decision 39), each connection's own: the external systems' chains,
  // and the admin listener's ECDSA certificate for browsers.
  dannan::crypto::Relaxation _aws_checkip;
  dannan::crypto::Relaxation _aws_route53;
  dannan::crypto::Relaxation _cloudflare_trace;
  dannan::crypto::Relaxation _admin_browser;
  std::optional<HybridSealer> _hybrid_sealer;
  std::optional<HybridSealer> _previous_sealer;
  std::optional<SodiumBoxSealer> _box_sealer;
  std::optional<Sealing> _sealing;
  std::unique_ptr<Threshold> _threshold;
  std::unique_ptr<Updates> _updates;
  std::unique_ptr<Transfers> _transfers;
  std::unique_ptr<LateInbox> _late;  // asks _threshold and _zones: declared after them
  // The certbot inis kept through an update key's roll (update_keys), read and replaced only when the
  // service's own user owns them and their directory, and no one else can write them.
  std::map<std::string, std::filesystem::path> _update_inis;
  PosixSecretFiles _secret_files{::geteuid()};
  RollSettings _roll_settings;
  std::shared_ptr<UpdateQueue> _update_queue;
  std::thread _update_thread;
  // Transfers wait as updates do, under the same bound.
  std::shared_ptr<TransferQueue> _transfer_queue = std::make_shared<TransferQueue>(_dns_settings.update_queue);
  std::thread _transfer_thread;
  std::vector<std::string> _threshold_lines;
  std::map<std::string, std::vector<std::vector<std::uint8_t>>> _key_sets;
  std::map<std::string, std::uint32_t> _key_set_ttls;  // as the last load read them, on the zone thread
  std::map<std::string, SignedKeySet> _key_states;     // likewise: each signed zone's key state (Decision 127)
  std::vector<std::string> _zone_repairs;
  std::vector<std::string> _nsec3_zones;                                 // as the last load signed them, on the zone thread
  std::vector<std::string> _signed_zones;                                // likewise
  OlderForms _older_forms;                                               // as the last load counted them
  std::set<std::string> _damage_logged;                                  // damaged journal keys logged at ERROR, on the zone thread
  std::map<std::string, std::vector<std::string>> _dangling;             // keys zones' rules name that are no key of theirs, as the last load found them
  std::set<std::string> _dangling_logged;                                // "zone key" pairs logged at WARN, on the zone thread
  std::map<std::string, Snapshot::KeySetSignature> _key_set_signatures;  // each zone's key-set signature, as the last load served it; none without DNS
  std::mutex _repairs_mutex;                              // _zone_repairs, _older_forms, _dangling and _key_set_signatures, read by the admin API's workers
  std::optional<std::vector<std::string>> _zone_origins;  // none before the first load
  AdminSettings _admin_settings;
  KeySettings _key_settings;
  std::unique_ptr<AdminLog> _admin_log;
  std::unique_ptr<admin::StoreBackend> _admin_backend;
  std::mutex _administrator_mutex;  // the password file, and _admin_store and its spaces against a stop
  std::unique_ptr<RegisterSpace> _administrators;
  bool _administrator_carried = false;  // under _administrator_mutex: 0.5's administrator, or that there is none to carry
  std::unique_ptr<admin::KeyValue> _admin_store;
  bool _password_held = false;   // under _administrator_mutex: this run has waited, and not yet taken what it was given meanwhile
  bool _admin_readable = false;  // under _administrator_mutex: a read of _admin_store has succeeded
  bool _admin_serving = false;   // under _administrator_mutex: every admin listener serves
  // The admin API's verifiers and the kit, declared before the server that calls them.
  std::unique_ptr<ConfiguredTokens> _admin_tokens;
  std::unique_ptr<dannan::admin::TokenVerifier> _token_verifier;
  std::unique_ptr<admin::LocalAdministrator> _local_administrator;  // reads _admin_store, under _administrator_mutex
  std::unique_ptr<dannan::admin::PasswordSignOn> _sign_on;
  std::unique_ptr<boost::asio::thread_pool> _hashing;  // the sign-on's: stopped and joined before it goes
  std::unique_ptr<dannan::admin::FirstOf> _admin_verifier;
  std::unique_ptr<dannan::admin::Api> _admin_api;
  std::unique_ptr<dannan::admin::DannanRoutes> _dannan_routes;  // holds _admin_api: declared after it
  const dannan::admin::ListSpec<dannan::admin::ClusterMember> _cluster_spec = dannan::admin::cluster_spec();
  std::unique_ptr<dannan::http::StaticSite> _admin_module;  // the screens; none when not installed
  std::unique_ptr<dannan::admin::VectorSource<dannan::admin::ClusterMember>> _cluster_members;
  std::unique_ptr<dannan::admin::Common> _admin_common;  // holds the three above and _admin_api: declared after them
  std::unique_ptr<dannan::http::Server> _admin_server;
  std::vector<std::unique_ptr<dannan::listen::StreamListener>> _admin_listeners;
  std::unique_ptr<Upstream> _upstream;
  std::string _node_id;
  Config _config;
  std::shared_ptr<loggers::Logger> _logger;
  // The ports the kinds are built on, declared before the kinds, which hold them.
  const dannan::config::ProcessEnvironment _environment{};
  std::unique_ptr<dannan::dns::Resolver> _http_names;
  std::unique_ptr<ClientRequester> _source_http;
  std::unique_ptr<ClientRequester> _route53_http;
  std::unique_ptr<SourcePlugin> _source;
  std::vector<std::unique_ptr<RegistryPlugin>> _registries;
  // The record keys of the records the running service keeps (on the loop's thread).
  std::set<std::string> _kept_records;
  SystemClock _clock;
  std::shared_ptr<Wake> _wake = std::make_shared<Wake>();
  std::unique_ptr<Service> _service;
  std::thread _thread;
};

}  // namespace

int run_node(int argc, char** argv, NodePorts ports) {
  dannan::supervise::ProgramSpec spec;
  spec.name = "manannan";
  spec.prefix = "MANANNAN";
  spec.version = version;
  spec.default_config = MANANNAN_DEFAULT_CONFIG;
  spec.settings = add_settings;
  // The stack's Suite, made once: the node signs, seals and derives through it (ML-DSA-65,
  // X25519MLKEM768, HKDF-SHA384, AES-256-GCM, SHA-384), and the store's wrap (Dagda's wrap/2) is
  // the same primitives, its verifier the node identities'.
  const dannan::crypto::openssl::StandardSuite crypto;
  const auto& suite = crypto.suite();
  // The disk and the environment the root reads the keys, the custody and the credential through.
  dannan::storage::PosixFileSystem files;
  const dannan::config::ProcessEnvironment environment{};
  // The store's wall clock and its local files (Dagda 0.9's NodeOptions), declared before the store so they outlive it.
  const dannan::contract::SystemWallClock store_wall;
  dagda::store::PosixLocalStoreFiles store_files;
  spec.commands["migrate"] = migrate_command;
  spec.commands["admin-password"] = [&](const dannan::config::Settings& settings) { return admin_password_command(settings, store_wall); };
  spec.commands["admin-remove"] = [&](const dannan::config::Settings& settings) { return admin_remove_command(settings, store_wall); };
  spec.commands["upgrade-custody"] = [&](const dannan::config::Settings& settings) { return upgrade_custody_command(settings, suite, files, environment); };
  const dagda::domain::WrapSuite store_wrap{suite.exchange, suite.kdf, suite.frames, suite.entropy, suite.verifier, suite.hash};
  std::optional<dagda::NodeOptions> store_options;
  std::shared_ptr<const dagda::domain::StorageKey> store_key;
  DnsServerSettings dns;
  std::optional<ResolverSettings> resolver;
  AdminSettings admin;
  RelaxationSettings relaxations;
  KeySettings keys;
  // The node's custody, opened again here (Program and Context do not hand
  // it out) for 0.5's derivation, HKDF-SHA256 (Decision 47): a passphrase
  // source is asked a second time.
  std::optional<std::pair<std::filesystem::path, dannan::identity::KeySource>> custody_at;
  const dannan::crypto::openssl::EvpHkdf hkdf_v1{dannan::crypto::algorithm::sha256};
  std::optional<dannan::identity::KeyCustody> custody;
  spec.configure = [&](const dannan::config::Settings& settings, dannan::NodeConfig& node) {
    relaxations = relaxation_settings(settings);
    keys = key_settings(settings);
    dns = dns_settings(settings);
    resolver = resolver_settings(settings, dns);
    admin = admin_settings(settings);
    if (node.state_path.empty()) node.state_path = MANANNAN_DEFAULT_STATE;
    admin.state = node.state_path;
    admin.clock_offset_bound = node.clock_offset_bound;
    auto key_file = cluster_of_one(settings, node);
    node.agreement_genesis = agreement_genesis(settings, node, key_file.has_value(), files, suite.entropy);
    if (key_file) {
      node.key = cluster_key_v2(files, *key_file);
    } else {
      key_file = settings.path_of("cluster.key");
    }
    // One cluster key, or one CA, is one cluster: its id is the one the handshake proves.
    if (node.key) {
      admin.cluster_id = dannan::encoding::hex(node.key->cluster_id());
    } else if (node.ca_certificate) {
      admin.cluster_id =
          dannan::encoding::hex(dannan::identity::cluster_id_of(*node.ca_certificate, dannan::crypto::openssl::EvpHash(dannan::crypto::algorithm::sha384)));
    }
    packaged_custody(node, files, environment);
    if (node.custody) custody_at.emplace(node.state_path, *node.custody);
    // The store needs key custody and the cluster key its storage key derives from.
    if (node.custody && key_file) {
      dagda::NodeOptions options;
      options.state = node.state_path / "store";
      options.wall = &store_wall;
      options.files = &files;
      options.store_files = &store_files;
      store_key = storage_key_v1(files, *key_file);
      store_options = std::move(options);
    }
  };
  std::unique_ptr<dagda::Node> store;
  spec.prepare = [&](dannan::Node& node) {
    // Dagda registers its message types here, before the node starts; it opens later.
    if (store_options) store = std::make_unique<dagda::Node>(node.context(), store_wrap, store_key, std::move(*store_options), dagda::Node::OpenLater{});
    // The node has made or opened its custody by now.
    if (custody_at) custody.emplace(dannan::identity::KeyCustody::open(files, custody_at->first, custody_at->second, suite));
  };
  const Serving::DeriveV1 derive_v1 = [&](std::string_view label) {
    if (!custody) throw std::logic_error("this node has no key custody");  // LCOV_EXCL_LINE: Serving derives only with custody
    return custody->derive(hkdf_v1, label);
  };

  FoundedAlready founded_already;
  NoLateData no_late_data;
  Founding& founding = ports.founding ? *ports.founding : founded_already;
  LatePort& late = ports.late ? *ports.late : no_late_data;
  std::unique_ptr<Serving> serving;
  return dannan::supervise::run_node_program(argc, argv, suite, std::move(spec), [&](dannan::supervise::Program& program) {
    std::shared_ptr<dannan::agree::AcceptorStore> serials_store;
    if (ports.serials_store) serials_store = ports.serials_store(program.io().get_executor());
    serving =
        std::make_unique<Serving>(program, suite, derive_v1, store.get(), dns, resolver, admin, relaxations, keys, std::move(serials_store), founding, late);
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
