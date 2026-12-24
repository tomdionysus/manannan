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
// The composition root of its own, over manannan::daemon::keycheck (the
// report, tested with the suite); not installed. Every gate builds it
// (MANANNAN_BUILD_KEYCHECK, Decision 141).

#include "manannan/daemon/keycheck.h"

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

#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "manannan/daemon/dagda_store.h"
#include "manannan/daemon/sealing.h"
#include "manannan/frost/frost_ed25519.h"

namespace {

using namespace manannan::daemon;

// As node.cpp's storage_key_v1: Dagda's storage key from the cluster key file, loaded as version 1.
std::shared_ptr<const dagda::domain::StorageKey> storage_key_v1(dannan::storage::FileSystem& files, const std::filesystem::path& path) {
  const dannan::crypto::openssl::EvpHash hash(dannan::crypto::algorithm::sha256);
  const auto v1 = dannan::identity::load_cluster_key(
      files, path, hash, std::make_shared<const dannan::crypto::openssl::EvpHkdf>(dannan::crypto::algorithm::sha256), dannan::identity::cluster_key_v1);
  return std::make_shared<const dagda::domain::StorageKey>(v1.derive(dagda::domain::storage_key_label_v1, 32));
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
        DagdaStore port(store->context());
        dannan::crypto::openssl::SystemEntropy entropy;
        const manannan::frost::FrostEd25519 frost{entropy};
        const dannan::crypto::openssl::EvpHash sha256{dannan::crypto::algorithm::sha256};
        result = keycheck(port, node, sealing, frost, entropy, sha256, admitted, std::cout, std::cerr);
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
