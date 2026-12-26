//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// One register space of the store, read and written a key at a time: the
// administrators' (spaces::administrators), and the change log's (admin_log.h).
#pragma once
#include <dagda/context.h>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "manannan/daemon/store.h"

namespace manannan::daemon {

class RegisterSpace {
 public:
  // `store` and `named`, an entry of spaces.h, outlive it.
  RegisterSpace(Store& store, const Space& named, std::chrono::milliseconds deadline = std::chrono::seconds(30));

  // Opens or joins the space; it does not wait for the cluster. Every call
  // waits on the store and must not run on an io thread; each throws
  // std::runtime_error with the store's reason when it cannot be done.
  void open();

  // Reads this replica, and when the key is not there, the cluster's newest
  // head, so one made on another node is found.
  std::optional<std::string> get(const std::string& key);
  // Expiring at `expires_ns` (wall nanoseconds); 0: never.
  void put(const std::string& key, const std::string& value, std::int64_t expires_ns = 0);
  // For good where the space's removals are final (spaces.h): there, never a
  // key that is to be written again.
  void remove(const std::string& key);
  // Those under `prefix`, each key and value, in the order of their keys:
  // this replica's, and the cluster's newest head's when it holds none or
  // `newest` asks for it. A head that cannot be had soon is done without.
  std::vector<std::pair<std::string, std::string>> list(const std::string& prefix, bool newest);

 protected:
  static constexpr std::size_t page_operations = 256;

  // Reads the cluster's newest head, or does without one that cannot be had soon.
  void converge();

  Store& _store;
  const std::chrono::milliseconds _deadline;
  dagda::heads::SpaceId _space{};

 private:
  const Space& _named;
};

}  // namespace manannan::daemon
