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
#include <dannan/config/config.h>
#include <dannan/config/node_settings.h>
#include <dannan/context.h>
#include <dannan/contract/time_source.h>
#include <dannan/crypto/algorithm.h>
#include <dannan/crypto/openssl/adapters.h>
#include <dannan/crypto/openssl/standard.h>
#include <dannan/crypto/relaxation.h>
#include <dannan/dns/resolver.h>
#include <dannan/http/client.h>
#include <dannan/http/server.h>
#include <dannan/identity/cluster_key.h>
#include <dannan/identity/key_custody.h>
#include <dannan/identity/node_id.h>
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
#include <vector>

#include "amazon_check_ip.h"
#include "aws_route53.h"
#include "cloudflare_trace.h"
#include "manannan/admin/mount.h"
#include "manannan/admin/store_backend.h"
#include "manannan/daemon/admin_certificate.h"
#include "manannan/daemon/admin_log.h"
#include "manannan/daemon/clock.h"
#include "manannan/daemon/config.h"
#include "manannan/daemon/dns_server.h"
#include "manannan/daemon/forwarder.h"
#include "manannan/daemon/migrate.h"
#include "manannan/daemon/rollover.h"
#include "manannan/daemon/service.h"
#include "manannan/daemon/threshold.h"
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
  add(reader, "manannan.cadence", Kind::value, "an interval: a number with ms, s, m or h");
  add(reader, "manannan.source", Kind::value, "the source: amazon_check_ip or cloudflare_trace");
  add(reader, "manannan.registries", Kind::list, "the registries: aws_route53");
  // Read before 0.6.0 built the kinds in; taken so that an older configuration loads, and unused.
  add(reader, "manannan.plugin_directories", Kind::list, "unused since 0.6.0");
  add(reader, "dns.listen", Kind::list, "addresses to answer DNS on, ADDRESS:PORT or [ADDRESS]:PORT");
  add(reader, "dns.rate_limit", Kind::value, "responses a second to one client prefix over UDP, 0 for no limit");
  add(reader, "dns.internal_networks", Kind::list, "networks answered the internal record sets, ADDRESS/PREFIX");
  add(reader, "resolver.listen", Kind::list, "internal addresses a resolver answers on, ADDRESS:PORT or [ADDRESS]:PORT");
  add(reader, "resolver.forwarders", Kind::list, "the resolvers it forwards to, ADDRESS:PORT or [ADDRESS]:PORT");
  add(reader, "resolver.validate", Kind::toggle, "whether recursion validates DNSSEC from the root's trust anchors (default true)");
  add(reader, "admin.listen", Kind::list, "addresses the admin API answers HTTPS on, ADDRESS:PORT or [ADDRESS]:PORT");
  add(reader, "admin.public", Kind::toggle, "whether admin.listen may name public addresses (default false)");
  add(reader, "admin.certificate", Kind::value, "the admin listener's certificate chain, PEM, leaf first (default: one the node makes)");
  add(reader, "admin.key", Kind::value, "the admin listener's private key, PEM");
  add(reader, "admin.local", Kind::toggle, "whether the local administrator may sign in (default true until an authentication plugin is configured)");
  // Each relaxation of external security for compatibility (Decision 39) can be refused.
  add(reader, "relaxations.dnssec.nsec3.refuse", Kind::toggle,
      "refuse NSEC3's SHA-1: sign zones with NSEC and accept only NSEC denials (default false; Decision 40)");
  add(reader, "relaxations.dnssec.sign.refuse", Kind::toggle,
      "refuse classical DNSSEC signing: this node signs nothing and serves its zones unsigned (default false; Decision 39)");
  add(reader, "relaxations.dnssec.validate.refuse", Kind::toggle,
      "refuse classical DNSSEC signatures when validating: every signed zone fails validation (default false; Decision 39)");
  add(reader, "relaxations.sealing.x25519.refuse", Kind::toggle,
      "refuse opening what 0.5 sealed with X25519 alone: those update keys and shares are not read (default false; Decision 44)");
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
};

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

// A cluster of one, when the operator names no cluster: no cluster.key and no
// cluster.bootstrap. Its key is the node's own, made at the first start in the
// state directory (0600), and it listens on loopback on a port of its own
// choosing, since there is no peer to reach it (as Lugh's does). Naming a
// cluster later is a configuration change.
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

void packaged_custody(dannan::storage::FileSystem& files, dannan::NodeConfig& node) {
  if (node.custody) return;
  const char* directory = std::getenv("CREDENTIALS_DIRECTORY");
  if (!directory || !std::filesystem::exists(std::filesystem::path(directory) / packaged_credential)) return;
  if (!dannan::identity::KeyCustody::exists(files, node.state_path)) return;
  node.custody = dannan::identity::KeySource::systemd_credential(packaged_credential);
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

// Where `manannan admin-password` leaves the local administrator's record
// for the node to take into the store (Decision 34): the command cannot
// open the store a running node holds, so the node takes the file at its
// start and at each reload, and removes it.
constexpr const char* admin_password_file = "admin-password";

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
// (asked twice at a terminal), hashed with Argon2id, left in the state
// directory for the node, owned as the directory is and readable by it alone.
int admin_password_command(const dannan::config::Settings& settings) {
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
  namespace fs = std::filesystem;
  const fs::path state = settings.path_of("cluster.state").value_or(MANANNAN_DEFAULT_STATE);
  const fs::path file = state / admin_password_file;
  {
    std::ofstream out(file, std::ios::binary | std::ios::trunc);
    if (!out) {
      std::cerr << "cannot write " << file.string() << "\n";
      return 1;
    }
    fs::permissions(file, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
    out << record;
  }
  // The node's user, not root, must read it.
  struct stat owner{};
  if (::stat(state.c_str(), &owner) == 0 && ::chown(file.c_str(), owner.st_uid, owner.st_gid) != 0) {
    std::cerr << "cannot give " << file.string() << " to the state directory's owner\n";  // LCOV_EXCL_LINE
    return 1;                                                                             // LCOV_EXCL_LINE
  }
  std::cout << "the local administrator " << words[1] << " is set for the node to take at its next start or reload (systemctl reload manannan)\n";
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
int upgrade_custody_command(const dannan::config::Settings& settings, const dannan::crypto::Suite& suite, dannan::storage::FileSystem& files) {
  if (settings.positional.size() != 1) {
    std::cerr << "usage: manannan upgrade-custody   (with the node stopped)\n";
    return 2;
  }
  try {
    auto node = dannan::config::node_config(settings, [&files](const std::filesystem::path& path) { return cluster_key_v2(files, path); });
    if (node.state_path.empty()) node.state_path = MANANNAN_DEFAULT_STATE;
    packaged_custody(files, node);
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

  // `suite`, `files` and `derive_v1` outlive this; `derive_v1` is set
  // whenever the node has custody.
  Serving(dannan::supervise::Program& program, const dannan::crypto::Suite& suite, dannan::storage::FileSystem& files, DeriveV1 derive_v1, dagda::Node* store,
          DnsServerSettings dns, std::optional<ResolverSettings> resolver, AdminSettings admin, RelaxationSettings relaxations)
      : _program(program),
        _suite(suite),
        _files(files),
        _derive_v1(std::move(derive_v1)),
        _store(store),
        _dns_settings(std::move(dns)),
        _resolver_settings(std::move(resolver)),
        _admin_settings(std::move(admin)) {
    _nsec3 = std::move(relaxations.dnssec_nsec3);
    _validate = std::move(relaxations.dnssec_validate);
    _sign = std::move(relaxations.dnssec_sign);
    _sealing_x25519 = std::move(relaxations.sealing_x25519);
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
      _dns->on_update(
          [queue = _update_queue](std::vector<std::uint8_t> message, std::vector<std::uint8_t>, std::function<void(std::vector<std::uint8_t>)> reply) {
            // The reply is copied: a refused push drops its job, and the reply is still needed.
            if (!queue->push({std::move(message), reply})) reply({});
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
        // Full recursion from the roots, on four threads of its own, at most 256 waiting.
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
    if (_store) {
      _store->open_store();
      _upstream = std::make_unique<Upstream>(_store->context(), _sha256);
      _upstream->open();
      _node_id = dannan::identity::to_string(_program.context().identity().id());
      log.info("the store is open");
      if (_dns) serve_zones();
      if (!_admin_settings.listen.empty()) serve_admin();
    } else {
      log.warn("no key custody: the store is not opened (make it with manannan --init-custody; see docs/running.md)");
      if (!_admin_settings.listen.empty()) log.warn("the admin API is not served: it needs the store");
    }
    _config = plugin_config(_program.settings(), _environment);
    _logger = std::make_shared<loggers::LoggerDannan>(log);
    _source = make_source(_config.source_plugin, _config.document);
    // Followed before the first load, so no change between the two is missed.
    // The notice holds the Wake, not this, since it may run after a stop.
    if (_upstream) {
      _upstream->watch(_program.io().get_executor(), [wake = _wake] { wake->reconfigure(); });
      import_once();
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
              response = _updates->handle(job->first, static_cast<std::uint64_t>(now));
            } catch (const std::exception& error) {                                                            // LCOV_EXCL_LINE
              _program.logger("manannan").warn(std::string("an update could not be taken: ") + error.what());  // LCOV_EXCL_LINE
            }
          }
          job->second(std::move(response));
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
    stop_admin();
    if (_resolver) _resolver->stop();
    _recursion_queue->stop();
    for (auto& thread : _recursion_threads) thread.join();
    _recursion_threads.clear();
    _update_queue->stop();
    if (_update_thread.joinable()) _update_thread.join();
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
  // Work waiting for a thread of its own (updates, recursion), bounded.
  class UpdateQueue {
   public:
    using Job = std::pair<std::vector<std::uint8_t>, std::function<void(std::vector<std::uint8_t>)>>;
    explicit UpdateQueue(std::size_t bound = 64) : _bound(bound) {}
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

  // Serves the store's zones from this node's replica at once, whether or
  // not the cluster can be reached, and again each time they change, on a
  // thread of its own (the store is not read on an io thread).
  void serve_zones() {
    _zones = std::make_unique<Zones>(_store->context());
    _zones->open();
    // This node's zone-signing key, derived from its custody, never stored or
    // sent: only its public half is published, for every zone's DNSKEY set.
    // It signs under the relaxation "dnssec.sign"; refused, there is none.
    if (_program.context().identity().has_custody()) {
      if (admit_relaxation(_sign, {}, "this node's Ed25519 zone-signing key")) {
        const auto state = rollover_state();
        _zone_signing = derived_key(state.generation, state);
        roll_zone_signing();
        _program.logger("manannan")
            .info("this node's zone-signing key is published, key tag " + std::to_string(dns::key_tag(zone_signing_dnskey(*_zone_signing))));
      }
      // Its sealing key (Decision 44), for its share of the threshold
      // key-signing key and the update keys: the Suite's KEM (X25519 +
      // ML-KEM-768), KDF and AEAD, the key pair from its custody. The same
      // pair as 0.5 derived it (Decision 47) opens what was sealed to it, so
      // it is sealed again; 0.5's X25519 box, derived as 0.5 did, opens what
      // 0.5 sealed in it, under the relaxation "sealing.x25519".
      const auto& identity = _program.context().identity();
      _hybrid_sealer.emplace(_suite.exchange, _suite.kdf, _suite.frames, identity.derive_local(HybridSealer::custody_label));
      _previous_sealer.emplace(_suite.exchange, _suite.kdf, _suite.frames, _derive_v1(HybridSealer::custody_label));
      _box_sealer.emplace(BoxKeys::from_seed(_derive_v1(SodiumBoxSealer::custody_label).reveal().first(32)));
      _sealing.emplace(*_hybrid_sealer, *_previous_sealer, *_box_sealer, [this](std::string_view context) {
        return admit_relaxation(_sealing_x25519, context, "a value 0.5 sealed with X25519 alone, to be sealed again");
      });
      _threshold = std::make_unique<Threshold>(_store->context(), _node_id, *_sealing, _frost, _entropy);
      // Signed dynamic updates, whose keys are sealed to the same sealing key.
      _updates = std::make_unique<Updates>(*_zones, _node_id, *_sealing, _hmac_sha256);
      _threshold->open();
      _threshold->watch(_program.io().get_executor(), [reload = _zone_reload] { reload->request(); });
    }
    // A record set bound to nodes answers anew when a node's address, liveness or reachability changes.
    _zones->watch(_program.io().get_executor(), [reload = _zone_reload] { reload->request(); });
    _upstream->watch_nodes(_program.io().get_executor(), [reload = _zone_reload] { reload->request(); });
    _roster_watch = _program.context().nodes().watch(_program.io().get_executor(), [reload = _zone_reload](dannan::RosterChange) { reload->request(); });
    load_zones();
    // Its change batches' acknowledgements count from now on (spec 11.1).
    _program.context().nodes().advertise(serves_advert, dannan::net::Bytes{'1'});
    _zone_thread = std::thread([this] {
      while (_zone_reload->next()) load_zones();
    });
  }

  // The admin API (spec 11.2) over HTTPS on each admin.listen address: the
  // routes over the store, run on the node's workers, for the dashboard's
  // sessions (the local administrator's, until the authentication plugin).
  void serve_admin() {
    const auto log = _program.logger("manannan");
    // The zones the DNS server reads, when it runs: a space is opened once per node.
    if (!_zones) {
      _admin_zones = std::make_unique<Zones>(_store->context());
      _admin_zones->open();
    }
    Zones& zones = _zones ? *_zones : *_admin_zones;
    _admin_log = std::make_unique<AdminLog>(_store->context());
    _admin_log->open();
    admin::NodeSources sources;
    sources.nodes = [this] { return admin_nodes(); };
    sources.status = [this] {
      admin::ClusterStatus status;
      status.node = _node_id;
      status.version = version;
      std::lock_guard lock(_repairs_mutex);
      status.repairs = _zone_repairs;
      return status;
    };
    sources.key = [this] { return _threshold ? _threshold->key() : std::nullopt; };
    sources.signed_set = [this](const std::string& origin) { return _threshold ? _threshold->signed_set(origin) : std::nullopt; };
    sources.sealing_keys = [this] { return _threshold ? _threshold->sealing_keys() : std::map<std::string, Sealer::Octets>{}; };
    sources.seal = [this](std::span<const std::uint8_t> secret, std::span<const std::uint8_t> to, const std::string& context) -> std::optional<std::string> {
      return _sealing ? seal_secret(*_sealing, secret, to, context) : std::nullopt;
    };
    sources.warn = [this](const std::string& line) { _program.logger("manannan").warn("admin API: " + line); };
    _admin_backend = std::make_unique<admin::StoreBackend>(zones, *_admin_log, _sha256, _entropy, std::move(sources));

    const auto now_ns = [this] { return wall_ns(); };
    const auto run = [this](std::function<void()> job) {
      const dannan::sched::WorkContext context(dannan::sched::FrameType::foreground, {}, nullptr, "manannan admin API");
      return _program.context().workers().submit(context, [job = std::move(job)](dannan::sched::WorkerPool::Turn&) { job(); }).accepted;
    };
    _admin_store = std::make_unique<admin::KeyValue>(admin::key_value(*_admin_log));
    _sessions = std::make_unique<admin::Sessions>(*_admin_store, now_ns, _entropy, _sha256);
    take_local_administrator();
    if (!_admin_settings.local) log.info("the local administrator's sign-in is off (admin.local)");

    dannan::http::Router router;
    admin::MountOptions options;
    options.authenticate = admin::session_authentication(*_sessions, nullptr);
    options.run = run;
    options.now_ns = now_ns;
    admin::mount(router, *_admin_backend, std::move(options));
    admin::SessionOptions session_options;
    session_options.sessions = _sessions.get();
    session_options.local = _admin_store.get();
    session_options.passwords = &_argon2id;
    session_options.local_enabled = [local = _admin_settings.local] { return local; };
    session_options.run = run;
    session_options.now_ns = now_ns;
    session_options.warn = [this](const std::string& line) { _program.logger("manannan").warn(line); };
    admin::mount_sessions(router, std::move(session_options));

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
    server_options.error_body = admin::error_response;
    server_options.time = &_time;
    _admin_server = std::make_unique<dannan::http::Server>(_program.io().get_executor(), std::move(server_options), std::move(router));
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
  }

  // The record `manannan admin-password` left in the state directory, into
  // the store (Decision 34), and the file removed. One that cannot be read
  // is left for the operator and logged.
  void take_local_administrator() {
    const auto log = _program.logger("manannan");
    const auto file = _admin_settings.state / admin_password_file;
    std::error_code missing;
    if (!std::filesystem::exists(file, missing)) return;
    std::ifstream in(file, std::ios::binary);
    const std::string record((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const auto parsed = admin::json::parse(record);
    const auto* name = parsed && parsed->is_object() ? parsed->as_object().if_contains("username") : nullptr;
    const auto* phc = parsed && parsed->is_object() ? parsed->as_object().if_contains("password") : nullptr;
    if (!name || !name->is_string() || !phc || !phc->is_string() || !dannan::identity::from_phc(std::string_view(phc->as_string()))) {
      log.warn("cannot read " + file.string() + ": set it again with manannan admin-password");
      return;
    }
    _admin_store->put(admin::local_administrator_key, record, 0);
    std::filesystem::remove(file);
    log.info("the local administrator is now " + std::string(name->as_string()) + ", for every node");
  }

  void stop_admin() {
    if (_admin_server) {
      auto stopped = std::make_shared<std::promise<void>>();
      _admin_server->stop([stopped] { stopped->set_value(); });
      stopped->get_future().wait_for(std::chrono::seconds(5));
    }
    for (auto& listener : _admin_listeners) listener->stop();
    _admin_server.reset();
    _admin_listeners.clear();
    _admin_backend.reset();
    _sessions.reset();
    _admin_store.reset();
    _admin_log.reset();
    _admin_zones.reset();
  }

  // The cluster's nodes as the API shows them: the roster's, with the
  // addresses each last observed, and whether it serves the zones.
  std::vector<admin::NodeInfo> admin_nodes() {
    std::map<std::string, admin::NodeInfo> nodes;
    const auto roster = _program.context().nodes().snapshot();
    for (const auto& record : roster.all) {
      auto& node = nodes[dannan::identity::to_string(record.id)];
      node.id = dannan::identity::to_string(record.id);
      node.public_path = record.path_class == dannan::membership::PathClass::public_path;
      node.serves = record.adverts.find(serves_advert) != record.adverts.end();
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

  // The rollover as kept, its generation the sealed counter's (the truth),
  // with the SHA-384 boundary: a state 0.5 kept has its current and next
  // keys published under HKDF-SHA256, so the boundary is the generation
  // after them, reached by an ordinary roll; with no state, none is
  // published, and every key is SHA-384.
  RolloverState rollover_state() {
    RolloverState state;
    const auto saved = _zones->rollover(_node_id);
    if (saved) state = decode_rollover(*saved);
    state.generation = _program.context().identity().counter(zone_signing_counter);
    if (!state.sha384_from) state.sha384_from = saved ? state.generation + 2 : state.generation;
    return state;
  }

  // The wall clock's time since the epoch, as the store and the signatures date things.
  std::int64_t wall_seconds() const { return static_cast<std::int64_t>(_wall.unix_ms() / 1000); }
  std::int64_t wall_ns() const { return static_cast<std::int64_t>(_wall.unix_ms()) * 1000000; }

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

  SigningKeys signing_keys() {
    SigningKeys keys;
    keys.nsec3_sha1 = nsec3_sha1();  // for serving too
    if (!_zone_signing) return keys;
    keys.zone_signing = _zone_signing;
    keys.sha256 = &_sha256;
    keys.window = window_of(14);
    if (_threshold)
      for (auto& [zone, set] : _threshold->signed_sets()) keys.signed_sets[zone] = {set.dnskeys, set.rrsig};
    return keys;
  }

  // One step of this node's part in the threshold key's ceremony: as the
  // coordinator when it holds the lease, and as a member. The key's holders
  // are the active nodes that have published a sealing key; each signed
  // zone's DNSKEY set is every published zone-signing key and the key's own,
  // signed for thirty days and asked again at half that. A node refusing
  // "dnssec.sign" holds no zone-signing key and takes no part.
  void step_threshold() {
    if (!_threshold || !_zone_signing) return;
    const auto log = _program.logger("manannan");
    Threshold::Wanted wanted;
    const auto lease = _store->context().leases().acquire(Threshold::lease_scope, Threshold::lease_name, std::chrono::seconds(5));
    if (lease.lease && dannan::identity::to_string(lease.lease->holder) == _node_id &&
        (lease.outcome == dagda::lease::Acquisition::Outcome::held || lease.outcome == dagda::lease::Acquisition::Outcome::taken))
      wanted.coordinator_epoch = lease.lease->epoch;
    std::set<std::string> active;
    for (const auto& record : _program.context().nodes().active()) active.insert(dannan::identity::to_string(record.id));
    for (const auto& node : _threshold->sealers())
      if (active.count(node)) wanted.holders.push_back(node);
    wanted.key_sets = _key_sets;
    wanted.window = window_of(30);
    wanted.now = static_cast<std::uint32_t>(wall_seconds());
    const auto lines = _threshold->step(wanted);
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
    auto& identity = _program.context().identity();
    const RolloverState state = rollover_state();
    const auto next = zone_signing_dnskey(*derived_key(state.generation + 1, state));
    bool next_in_sets = false;
    if (_threshold) {
      const auto sets = _threshold->signed_sets();
      next_in_sets = !_key_sets.empty();
      for (const auto& [zone, keys] : _key_sets) {
        const auto set = sets.find(zone);
        next_in_sets =
            next_in_sets && set != sets.end() && std::find(set->second.dnskeys.begin(), set->second.dnskeys.end(), next) != set->second.dnskeys.end();
      }
    }
    const auto now = wall_seconds();
    const RolloverStep step = roll(state, now, next_in_sets);
    if (step.advanced) {
      identity.advance_counter(zone_signing_counter, step.state.generation);
      _zone_signing = derived_key(step.state.generation, step.state);
      _program.logger("manannan")
          .info("this node's zone-signing key rolled to generation " + std::to_string(step.state.generation) + ", key tag " +
                std::to_string(dns::key_tag(zone_signing_dnskey(*_zone_signing))));
    }
    std::vector<std::vector<std::uint8_t>> published;
    for (const auto generation : step.publish) published.push_back(zone_signing_dnskey(*derived_key(generation, step.state)));
    _zones->publish_keys(_node_id, published);
    const std::string encoded = encode_rollover(step.state);
    if (_zones->rollover(_node_id) != encoded) _zones->save_rollover(_node_id, encoded);
  }

  void load_zones() {
    const auto log = _program.logger("manannan");
    try {
      roll_zone_signing();
      step_threshold();
    } catch (const std::exception& error) {
      log.warn(std::string("the key-signing key's ceremony could not take its step: ") + error.what());
    }
    // The update keys sealed to each node that has joined since they were
    // made, and again to each whose sealing is in an older form.
    if (_updates && _threshold) {
      try {
        if (const auto sealed = _updates->reseal(_threshold->sealing_keys()))
          log.info("sealed the update keys to the nodes that joined since they were made, or held them in an older form: " + std::to_string(sealed) +
                   " sealings");
      } catch (const std::exception& error) {
        log.warn(std::string("the update keys could not be sealed to the nodes that need them: ") + error.what());
      }
    }
    try {
      const auto snapshot = _zones->load(bindings(), signing_keys());
      _key_sets = snapshot.key_sets;
      std::vector<DnsServer::ViewCatalogs> views;
      for (const auto& [name, view] : snapshot.views) views.push_back({view.networks, view.catalog, view.internal});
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
    } catch (const std::exception& error) {
      log.error(std::string("cannot load the zones: ") + error.what() + "; the last loaded are still served");  // LCOV_EXCL_LINE
    }
  }

  // The names HTTP exchanges look their hosts up through: resolv.conf's servers.
  dannan::dns::Resolver& http_names() {
    if (!_http_names) {
      dannan::dns::ResolverOptions options;
      options.time = &_time;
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
      _source_http = std::make_unique<dannan::http::Client>(executor, http_names(), &_time, trace::client_options(settings, tls_tuning(), _cloudflare_trace));
      return std::make_unique<trace::CloudflareTrace>(std::move(settings), *_source_http, executor, _logger);
    }
    if (kind == "amazon_check_ip") {
      auto settings = check_ip::read_settings(block);
      _source_http = std::make_unique<dannan::http::Client>(executor, http_names(), &_time, check_ip::client_options(settings, tls_tuning(), _aws_checkip));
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
        _route53_http = std::make_unique<dannan::http::Client>(executor, http_names(), &_time, aws::client_options(settings, tls_tuning(), _aws_route53));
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
    if (_upstream) {
      const auto targets = _upstream->targets();
      log.info("the upstream targets in the store: " + std::to_string(targets.size()));
      for (const auto& target : targets) {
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
    _service->on_cycle([&readiness, valid_for] { readiness.set("manannan.service", dannan::status::Health::ready, {}, valid_for); });
    // What this node sees of its own addresses, for the cluster.
    if (_upstream)
      _service->on_observed([this](const std::string& ipv4, const std::string& ipv6) {
        const auto now = wall_ns();
        _upstream->record(_node_id, {ipv4, ipv6, now});
      });
  }

  // Once per node, founding the cluster's targets or joining them: the
  // configuration's registries go into the store, each record bound to this
  // node. Their secrets, as each kind's settings schema marks them, stay in
  // the node's files. After the import the configuration's blocks only lend
  // their secrets.
  void import_once() {
    const auto log = _program.logger("manannan");
    std::vector<Target> own;
    for (const auto& name : _config.registry_plugins) {
      log.info("registry " + name + " is kept in the store: its block in the configuration only lends its secrets");
      own.push_back(found_target(name, _config.document["registry"][name], secret_keys(registry_schema(name)), _node_id));
    }
    if (_upstream->imported(_node_id)) return;
    for (const auto& result : _upstream->import(_node_id, own)) {
      log.info("put " + std::to_string(result.added) + " records of " + result.plugin + " in the store, bound to this node");
      for (const auto& [record, holder] : result.clashes)
        log.warn("record " + record + " of " + result.plugin + " is bound to node " + holder + " already, so it is not imported");
    }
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
  const dannan::crypto::Suite& _suite;
  // The disk, the root's: the admin certificate is kept on it.
  dannan::storage::FileSystem& _files;
  DeriveV1 _derive_v1;
  dagda::Node* _store;
  // The system's random octets: signing's, the query and request IDs, the
  // cookie secret. Declared first, so it outlives everything drawing on it.
  dannan::crypto::openssl::SystemEntropy _entropy;
  // The clocks every server, listener, resolver and client is handed; likewise declared first.
  dannan::contract::SystemWallClock _wall;
  dannan::contract::SteadyTimeSource _time;
  // The local administrator's password check (Argon2id, RFC 9106).
  dannan::crypto::openssl::Argon2id _argon2id{_entropy};
  // SHA-256 and HMAC-SHA256, which the protocols using them fix: SigV4's
  // (AWS, for Route 53 alone) and TSIG's (RFC 8945, the updates). Declared
  // before everything that holds them.
  dannan::crypto::openssl::EvpHash _sha256{dannan::crypto::algorithm::sha256};
  dannan::crypto::openssl::EvpHmac _hmac_sha256{dannan::crypto::algorithm::sha256};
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
  std::shared_ptr<UpdateQueue> _recursion_queue = std::make_shared<UpdateQueue>(256);
  std::vector<std::thread> _recursion_threads;
  std::unique_ptr<Zones> _zones;
  std::shared_ptr<ZoneReload> _zone_reload = std::make_shared<ZoneReload>();
  std::thread _zone_thread;
  std::optional<std::uint64_t> _roster_watch;
  std::shared_ptr<const dns::Ed25519Key> _zone_signing;
  // Sealing (Decision 44): this node's sealers once it has custody, the
  // previous hybrid key, and 0.5's box under its relaxation
  // "sealing.x25519". Declared before what holds them.
  dannan::crypto::Relaxation _sealing_x25519;
  std::optional<HybridSealer> _hybrid_sealer;
  std::optional<HybridSealer> _previous_sealer;
  std::optional<SodiumBoxSealer> _box_sealer;
  std::optional<Sealing> _sealing;
  // TLS: each external system's connection under its own relaxation, and the admin listener's
  // browser certificate under admin.browser.
  dannan::crypto::Relaxation _aws_checkip;
  dannan::crypto::Relaxation _aws_route53;
  dannan::crypto::Relaxation _cloudflare_trace;
  dannan::crypto::Relaxation _admin_browser;
  std::unique_ptr<Threshold> _threshold;
  std::unique_ptr<Updates> _updates;
  std::shared_ptr<UpdateQueue> _update_queue = std::make_shared<UpdateQueue>();
  std::thread _update_thread;
  std::vector<std::string> _threshold_lines;
  std::map<std::string, std::vector<std::vector<std::uint8_t>>> _key_sets;
  std::vector<std::string> _zone_repairs;
  std::vector<std::string> _nsec3_zones;                  // as the last load signed them, on the zone thread
  std::vector<std::string> _signed_zones;                 // likewise
  std::mutex _repairs_mutex;                              // _zone_repairs, read by the admin API's workers
  std::optional<std::vector<std::string>> _zone_origins;  // none before the first load
  AdminSettings _admin_settings;
  std::unique_ptr<Zones> _admin_zones;
  std::unique_ptr<AdminLog> _admin_log;
  std::unique_ptr<admin::StoreBackend> _admin_backend;
  std::unique_ptr<admin::KeyValue> _admin_store;
  std::unique_ptr<admin::Sessions> _sessions;
  std::unique_ptr<dannan::http::Server> _admin_server;
  std::vector<std::unique_ptr<dannan::listen::StreamListener>> _admin_listeners;
  std::unique_ptr<Upstream> _upstream;
  std::string _node_id;
  Config _config;
  std::shared_ptr<loggers::Logger> _logger;
  // The ports the kinds are built on, declared before the kinds, which hold them.
  const dannan::config::Environment& _environment = dannan::config::process_environment();
  std::unique_ptr<dannan::dns::Resolver> _http_names;
  std::unique_ptr<dannan::http::Client> _source_http;
  std::unique_ptr<dannan::http::Client> _route53_http;
  std::unique_ptr<SourcePlugin> _source;
  std::vector<std::unique_ptr<RegistryPlugin>> _registries;
  SystemClock _clock;
  std::shared_ptr<Wake> _wake = std::make_shared<Wake>();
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
  // The stack's Suite, made once: the node signs, seals and derives through it (ML-DSA-65,
  // X25519MLKEM768, HKDF-SHA384, AES-256-GCM, SHA-384), and the store's wrap (Dagda's wrap/2) is
  // the same primitives, its verifier the node identities'.
  const dannan::crypto::openssl::StandardSuite crypto;
  const auto& suite = crypto.suite();
  // The disk every key, custody and certificate file is read and written through.
  dannan::storage::PosixFileSystem files;
  spec.commands["migrate"] = migrate_command;
  spec.commands["admin-password"] = admin_password_command;
  spec.commands["upgrade-custody"] = [&suite, &files](const dannan::config::Settings& settings) { return upgrade_custody_command(settings, suite, files); };
  const dagda::domain::WrapSuite store_wrap{suite.exchange, suite.kdf, suite.frames, suite.entropy, suite.verifier, suite.hash};
  std::optional<dagda::NodeOptions> store_options;
  std::shared_ptr<const dagda::domain::StorageKey> store_key;
  DnsServerSettings dns;
  std::optional<ResolverSettings> resolver;
  AdminSettings admin;
  RelaxationSettings relaxations;
  // The node's custody, opened again here (Program and Context do not hand
  // it out) for 0.5's derivation, HKDF-SHA256 (Decision 47): a passphrase
  // source is asked a second time.
  std::optional<std::pair<std::filesystem::path, dannan::identity::KeySource>> custody_at;
  const dannan::crypto::openssl::EvpHkdf hkdf_v1{dannan::crypto::algorithm::sha256};
  std::optional<dannan::identity::KeyCustody> custody;
  spec.configure = [&](const dannan::config::Settings& settings, dannan::NodeConfig& node) {
    relaxations = relaxation_settings(settings);
    dns = dns_settings(settings);
    resolver = resolver_settings(settings, dns);
    admin = admin_settings(settings);
    if (node.state_path.empty()) node.state_path = MANANNAN_DEFAULT_STATE;
    admin.state = node.state_path;
    auto key_file = cluster_of_one(settings, node);
    if (key_file) {
      node.key = cluster_key_v2(files, *key_file);
    } else {
      key_file = settings.path_of("cluster.key");
    }
    packaged_custody(files, node);
    if (node.custody) custody_at.emplace(node.state_path, *node.custody);
    // The store needs key custody and the cluster key its storage key derives from.
    if (node.custody && key_file) {
      dagda::NodeOptions options;
      options.state = node.state_path / "store";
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

  std::unique_ptr<Serving> serving;
  return dannan::supervise::run_node_program(argc, argv, suite, std::move(spec), [&](dannan::supervise::Program& program) {
    serving = std::make_unique<Serving>(program, suite, files, derive_v1, store.get(), dns, resolver, admin, relaxations);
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
