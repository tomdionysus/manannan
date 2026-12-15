//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// manannan-keycheck: what 0.6 reads of a node's store. It opens the store and
// this node's sealing as the daemon does (node.cpp's run_node and
// serve_zones), and prints, never a value:
//   - each record of the key-signing key's space (manannan/keys): its kind,
//     its name, and whether 0.6 reads that kind;
//   - the key-signing key as 0.6 decodes it (generation, t, holders), whether
//     this node's own share opens, the nodes with a sealing key published,
//     the signed DNSKEY sets and the retired nodes;
//   - each update key, and whether this node's sealing of its secret opens.
// Each value opened with a fallback (the relaxations "sealing.x25519", 0.5's
// box, and "sealing.custody_v1", custody version 1's key) is admitted and
// named. Exit 0 when everything this node should open opens, 3
// when something does not, 1 when the store cannot be read.
//
// Meant for a copy of a node's state directory, after 0.6's upgrade-custody
// on that copy, in a network namespace of its own so the node it starts as
// reaches no peer: systemd-run with PrivateNetwork=yes and the unit's
// credential directive, with --cluster-state (the copy), --config (a copy of
// the node's configuration naming cluster.key) and
// --cluster-custody-credential manannan-custody. It calls nothing that
// writes; whatever opening the store writes goes to the copy.
//
// The composition root of its own; not installed (MANANNAN_BUILD_KEYCHECK).

#include <dagda/domain/storage_key.h>
#include <dagda/domain/wrap.h>
#include <dagda/node.h>
#include <dagda/store/local_store_files.h>
#include <dannan/context.h>
#include <dannan/contract/time_source.h>
#include <dannan/crypto/openssl/adapters.h>
#include <dannan/crypto/openssl/standard.h>
#include <dannan/identity/cluster_key.h>
#include <dannan/identity/key_custody.h>
#include <dannan/identity/node_id.h>
#include <dannan/storage/file_system.h>
#include <dannan/supervise/node_program.h>

#include <algorithm>
#include <chrono>
#include <iostream>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "manannan/daemon/sealing.h"
#include "manannan/daemon/threshold.h"
#include "manannan/daemon/updates.h"
#include "manannan/daemon/zones.h"
#include "manannan/frost/frost_ed25519.h"

namespace {

using namespace manannan::daemon;

constexpr auto deadline = std::chrono::seconds(30);

// The kinds of manannan/keys 0.6 reads; any other is 0.5's, left alone.
const std::set<std::string> read_by_0_6 = {"ceremony", "ksk", "deal", "held", "kem", "sign", "round1", "round2", "rrsig", "gone", "retired", "fence"};

// As node.cpp's storage_key_v1: Dagda's storage key from the cluster key file, loaded as version 1.
std::shared_ptr<const dagda::domain::StorageKey> storage_key_v1(dannan::storage::FileSystem& files, const std::filesystem::path& path) {
  const dannan::crypto::openssl::EvpHash hash(dannan::crypto::algorithm::sha256);
  const auto v1 = dannan::identity::load_cluster_key(
      files, path, hash, std::make_shared<const dannan::crypto::openssl::EvpHkdf>(dannan::crypto::algorithm::sha256), dannan::identity::cluster_key_v1);
  return std::make_shared<const dagda::domain::StorageKey>(v1.derive(dagda::domain::storage_key_label_v1, 32));
}

// Lists the key-signing key's space, a line per record.
bool list_keys(dagda::Context& store, const dagda::heads::SpaceId& space) {
  int records = 0;
  int left = 0;
  dannan::sched::Cursor<std::string> from;
  while (true) {
    const auto listed = store.registers().list(space, "", from, 256, deadline);
    if (!listed.finished) {
      std::cerr << "manannan-keycheck: cannot list " << Threshold::space << ": " << listed.why << "\n";
      return false;
    }
    for (const auto& [key, held] : listed.page.items) {
      if (held.tombstone) continue;
      ++records;
      const std::string kind = key.substr(0, key.find('/'));
      const bool read = read_by_0_6.count(kind) > 0;
      if (!read) ++left;
      std::cout << "record\t" << kind << "\t" << key << "\t" << (read ? "a kind 0.6 reads" : "0.5's kind, left alone by 0.6") << "\n";
    }
    if (listed.page.complete()) break;
    from = listed.page.next;
  }
  std::cout << "records\t" << records << " in " << Threshold::space << ", " << left << " of 0.5's kinds\n";
  return true;
}

std::string joined(const std::vector<std::string>& names) {
  std::string out;
  for (const auto& name : names) out += (out.empty() ? "" : ",") + name;
  return out.empty() ? "-" : out;
}

// What 0.6 reads: 0 when all this node should open opens, 3 when not.
int check(dagda::Context& store, const std::string& node, const Sealer& sealing, const std::vector<std::pair<Sealing::Form, std::string>>& admitted) {
  int result = 0;
  dannan::crypto::openssl::SystemEntropy entropy;
  manannan::frost::FrostEd25519 frost{entropy};
  const dannan::crypto::openssl::EvpHash sha256{dannan::crypto::algorithm::sha256};
  Threshold threshold(store, node, sealing, frost, entropy, sha256);
  threshold.open();
  if (!list_keys(store, threshold.space_id())) return 1;
  const auto key = threshold.key();
  if (key) {
    std::cout << "ksk\treadable: generation " << key->generation << ", " << key->t << " of " << key->holders.size() << ", holders " << joined(key->holders)
              << "\n";
    const bool holder = std::find(key->holders.begin(), key->holders.end(), node) != key->holders.end();
    const bool opens = threshold.holds_share();
    std::cout << "share\t" << (holder ? "a holder" : "not a holder") << "; its share " << (opens ? "opens" : "does not open") << "\n";
    if (holder && !opens) result = 3;
  } else {
    std::cout << "ksk\tnone 0.6 decodes\n";
  }
  std::cout << "sealers\t" << joined(threshold.sealers()) << "\n";
  std::vector<std::string> signed_zones;
  for (const auto& [zone, set] : threshold.signed_sets()) signed_zones.push_back(zone);
  std::cout << "signed\t" << joined(signed_zones) << "\n";
  const auto retired = threshold.retired();
  std::cout << "retired\t" << joined(std::vector<std::string>(retired.begin(), retired.end())) << "\n";

  Zones zones(store, deadline, [](const std::string& line) { std::cout << "zones-warning\t" << line << "\n"; });
  zones.open();
  const auto keys = read_update_keys(zones);
  int opened = 0;
  for (const auto& [name, update] : keys) {
    const auto mine = update.sealed.find(node);
    std::string verdict;
    if (mine == update.sealed.end()) {
      verdict = "not sealed to this node";
    } else if (open_secret(sealing, mine->second, update_key_context(name, node))) {
      verdict = "opens";
      ++opened;
    } else {
      verdict = "does NOT open";
      result = 3;
    }
    std::vector<std::string> to;
    for (const auto& [sealed_to, sealed] : update.sealed) to.push_back(sealed_to);
    std::cout << "update-key\t" << name << "\tzone " << update.zone << "\t" << (update.id.empty() ? "0.5's" : "0.6's") << "\tsealed to " << joined(to) << "\t"
              << verdict << "\n";
  }
  std::cout << "update-keys\t" << keys.size() << ", " << opened << " open here\n";
  for (const auto& [form, relaxation] :
       {std::pair{Sealing::Form::box, "0.5's box (sealing.x25519)"}, std::pair{Sealing::Form::custody_v1, "custody version 1's key (sealing.custody_v1)"}}) {
    std::vector<std::string> named;
    for (const auto& [used, context] : admitted)
      if (used == form) named.push_back(context);
    std::cout << "relaxed\t" << named.size() << " values opened with " << relaxation << ":";
    for (const auto& context : named) std::cout << " " << context;
    std::cout << "\n";
  }
  return result;
}

}  // namespace

int main(int argc, char** argv) {
  const dannan::crypto::openssl::StandardSuite crypto;
  const auto& suite = crypto.suite();
  dannan::storage::PosixFileSystem files;
  // The store's wall clock and its local files (Dagda 0.9's NodeOptions), declared before the store so they outlive it.
  const dannan::contract::SystemWallClock store_wall;
  dagda::store::PosixLocalStoreFiles store_files;
  dannan::supervise::ProgramSpec spec;
  spec.name = "manannan-keycheck";
  spec.prefix = "MANANNAN_KEYCHECK";
  spec.version = "2";

  const dagda::domain::WrapSuite store_wrap{suite.exchange, suite.kdf, suite.frames, suite.entropy, suite.verifier, suite.hash};
  std::optional<dagda::NodeOptions> store_options;
  std::shared_ptr<const dagda::domain::StorageKey> store_key;
  std::optional<std::pair<std::filesystem::path, dannan::identity::KeySource>> custody_at;
  const dannan::crypto::openssl::EvpHkdf hkdf_v1{dannan::crypto::algorithm::sha256};
  std::optional<dannan::identity::KeyCustody> custody;
  spec.configure = [&](const dannan::config::Settings& settings, dannan::NodeConfig& node) {
    if (node.state_path.empty()) throw std::runtime_error("name the copy of the state directory with --cluster-state");
    // No peer to reach: it listens on loopback alone.
    node.listen_host = "127.0.0.1";
    node.advertise_host = "127.0.0.1";
    node.port = 0;
    if (!node.custody) throw std::runtime_error("no key custody: name it as the node's (--cluster-custody-credential manannan-custody)");
    custody_at.emplace(node.state_path, *node.custody);
    const auto key_file = settings.path_of("cluster.key");
    if (!key_file) throw std::runtime_error("the configuration names no cluster.key");
    store_key = storage_key_v1(files, *key_file);
    dagda::NodeOptions options;
    options.state = node.state_path / "store";
    options.wall = &store_wall;
    options.files = &files;
    options.store_files = &store_files;
    store_options = std::move(options);
  };
  std::unique_ptr<dagda::Node> store;
  spec.prepare = [&](dannan::Node& node) {
    store = std::make_unique<dagda::Node>(node.context(), store_wrap, store_key, std::move(*store_options), dagda::Node::OpenLater{});
    custody.emplace(dannan::identity::KeyCustody::open(files, custody_at->first, custody_at->second, suite));
  };

  int result = 1;
  std::thread worker;
  const int ran = dannan::supervise::run_node_program(argc, argv, suite, std::move(spec), [&](dannan::supervise::Program& program) {
    // The store opens and is read off the io threads, then the program stops itself.
    worker = std::thread([&] {
      try {
        store->open_store();
        const auto& identity = program.context().identity();
        const auto derive_v1 = [&](std::string_view label) { return custody->derive(hkdf_v1, label); };
        // As serve_zones builds them.
        const HybridSealer hybrid(suite.exchange, suite.kdf, suite.frames, identity.derive_local(HybridSealer::custody_label));
        const HybridSealer previous(suite.exchange, suite.kdf, suite.frames, derive_v1(HybridSealer::custody_label));
        const SodiumBoxSealer box(BoxKeys::from_seed(derive_v1(SodiumBoxSealer::custody_label).reveal().first(32)));
        std::vector<std::pair<Sealing::Form, std::string>> admitted;
        const Sealing sealing(hybrid, previous, box, [&](Sealing::Form fallback, std::string_view context) {
          admitted.emplace_back(fallback, context);
          return true;
        });
        const std::string node = dannan::identity::to_string(identity.id());
        std::cout << "node\t" << node << "\n";
        result = check(store->context(), node, sealing, admitted);
      } catch (const std::exception& error) {
        std::cerr << "manannan-keycheck: " << error.what() << "\n";
        result = 1;
      }
      program.stop();
    });
    program.on_stop([&] {
      if (worker.joinable()) worker.join();
      store.reset();
    });
  });
  if (worker.joinable()) worker.join();
  return ran != 0 ? ran : result;
}
