//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

// manannan-keycheck: reads every record of the key-signing key in a node's
// store (the register space manannan/keys) through the readers the daemon
// uses, and prints one line per record: its kind, its name and "accepted",
// or "refused:" and why. It never prints a value. Exit 0 when every record
// is accepted, 3 when one is refused, 1 when the store cannot be read.
//
// It is meant for a copy of a stopped or running node's state directory,
// never the live one, in a network namespace of its own, so that the node it
// starts as reaches no peer: systemd-run with PrivateNetwork=yes and the unit's
// credential directive, and --cluster-state (the copy), --cluster-key and
// --cluster-custody-credential manannan-custody as the node's.
//
// It writes nothing it is not made to by opening the store; whatever that
// writes goes to the copy.
//
// The composition root of its own: it builds the node as the daemon's does
// (node.cpp's run_node: the store at <state>/store, its key derived from the
// cluster key, custody from the packaged credential) and nothing else.

#include <dagda/domain/storage_key.h>
#include <dagda/node.h>
#include <dannan/context.h>
#include <dannan/supervise/node_program.h>

#include <chrono>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <thread>

#include "manannan/daemon/key_records.h"
#include "manannan/daemon/threshold.h"

namespace {

using namespace manannan::daemon;

constexpr auto deadline = std::chrono::seconds(30);

// Why a record cannot be read, by its kind; empty when it can. A kind no
// reader knows is reported as such.
std::string verdict(const std::string& kind, const std::string& value) {
  if (kind == "ceremony") return read_ceremony(value).why;
  if (kind == "ksk") return read_key(value).why;
  if (kind == "dkg") return read_dealing(value).why;
  if (kind == "sign") return read_request(value).why;
  if (kind == "commit") return read_commit(value).why;
  if (kind == "part") return read_part(value).why;
  if (kind == "rrsig") return read_signed(value).why;
  if (kind == "box") return read_box(value).why;
  if (kind == "gone") return read_gone(value).why;
  if (kind == "retired") return read_retired(value).why;
  if (kind == "abandoned") return read_id(value).why;
  if (kind == "fence") return "";       // Dagda's lease, encoded and read by Dagda
  if (kind == "quarantine") return "";  // set aside; never read again
  if (kind == "held") {
    const auto held = read_held(value);
    if (held.value && !held.value->previous_why.empty()) return "its previous: " + held.value->previous_why;
    return held.why;
  }
  return "a kind no reader knows";
}

// Lists the space through the store's API, as the daemon does, and prints a line per record.
int check(dagda::Context& store) {
  const auto opened = store.registers().open(Threshold::space, dagda::Context::Registers::defaults(), deadline);
  if (!opened.opened) {
    std::cerr << "manannan-keycheck: cannot open " << Threshold::space << ": " << opened.why << "\n";
    return 1;
  }
  (void)store.heads().read(opened.space, dagda::HeadRead::local, deadline);
  int refused = 0;
  int records = 0;
  dannan::sched::Cursor<std::string> from;
  while (true) {
    const auto listed = store.registers().list(opened.space, "", from, 256, deadline);
    if (!listed.finished) {
      std::cerr << "manannan-keycheck: cannot list " << Threshold::space << ": " << listed.why << "\n";
      return 1;
    }
    for (const auto& [key, held] : listed.page.items) {
      if (held.tombstone) continue;
      ++records;
      const std::string kind = key.substr(0, key.find('/'));
      const std::string why = verdict(kind, std::string(held.value.begin(), held.value.end()));
      if (!why.empty()) ++refused;
      std::cout << kind << "\t" << key << "\t" << (why.empty() ? "accepted" : "refused: " + why) << "\n";
    }
    if (listed.page.complete()) break;
    from = listed.page.next;
  }
  std::cout << records << " records, " << refused << " refused\n";
  return refused == 0 ? 0 : 3;
}

}  // namespace

int main(int argc, char** argv) {
  dannan::supervise::ProgramSpec spec;
  spec.name = "manannan-keycheck";
  spec.prefix = "MANANNAN_KEYCHECK";
  spec.version = "1";

  std::optional<dagda::NodeOptions> store_options;
  spec.configure = [&](const dannan::config::Settings&, dannan::NodeConfig& node) {
    if (node.state_path.empty()) throw std::runtime_error("name the copy of the state directory with --cluster-state");
    // No peer to reach: it listens on loopback alone.
    node.listen_host = "127.0.0.1";
    node.advertise_host = "127.0.0.1";
    node.port = 0;
    if (!node.custody) throw std::runtime_error("no key custody: name it as the node's (--cluster-custody-credential manannan-custody)");
    dagda::NodeOptions options;
    options.state = node.state_path / "store";
    options.key = std::make_shared<const dagda::domain::StorageKey>(dagda::domain::StorageKey::derive_v1(node.key));
    store_options = std::move(options);
  };
  std::unique_ptr<dagda::Node> store;
  spec.prepare = [&](dannan::Node& node) { store = std::make_unique<dagda::Node>(node.context(), std::move(*store_options), dagda::Node::OpenLater{}); };

  int result = 1;
  std::thread worker;
  const int ran = dannan::supervise::run_node_program(argc, argv, std::move(spec), [&](dannan::supervise::Program& program) {
    // The store opens and is read off the io threads, then the program stops itself.
    worker = std::thread([&] {
      try {
        store->open_store();
        result = check(store->context());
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
