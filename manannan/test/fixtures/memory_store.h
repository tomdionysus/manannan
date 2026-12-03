//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin space's registers in memory, for the sessions' tests: what is
// put, with its expiry, and a switch that makes every call fail.
#pragma once
#include <dannan/identity/password.h>

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#include "manannan/admin/sessions.h"

namespace manannan::test {

struct MemoryStore {
  std::mutex mutex;
  std::map<std::string, std::pair<std::string, std::int64_t>> held;  // value, expiry
  bool unreachable = false;

  admin::KeyValue key_value() {
    return {[this](const std::string& key) -> std::optional<std::string> {
              std::lock_guard lock(mutex);
              if (unreachable) throw std::runtime_error("the store is not answering");
              const auto found = held.find(key);
              if (found == held.end()) return std::nullopt;
              return found->second.first;
            },
            [this](const std::string& key, const std::string& value, std::int64_t expires_ns) {
              std::lock_guard lock(mutex);
              if (unreachable) throw std::runtime_error("the store is not answering");
              held[key] = {value, expires_ns};
            },
            [this](const std::string& key) {
              std::lock_guard lock(mutex);
              if (unreachable) throw std::runtime_error("the store is not answering");
              held.erase(key);
            }};
  }

  // The local administrator `username` with `password`, hashed at the least cost (tests only).
  void local_administrator(const std::string& username, const std::string& password) {
    const auto hash = dannan::identity::make_password({reinterpret_cast<const std::uint8_t*>(password.data()), password.size()}, {64, 1, 1});
    std::lock_guard lock(mutex);
    held[admin::local_administrator_key] = {admin::encode_local_administrator(username, dannan::identity::to_phc(hash)), 0};
  }
};

}  // namespace manannan::test
