//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The administrators' registers in memory, for the sessions' tests: what is
// put, with its expiry, and a switch that makes every call fail.
#pragma once
#include <dannan/crypto/ports.h>

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "manannan/admin/local_administrator.h"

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
            },
            [this](const std::string& prefix, bool) {
              std::lock_guard lock(mutex);
              if (unreachable) throw std::runtime_error("the store is not answering");
              std::vector<std::pair<std::string, std::string>> found;
              for (const auto& [key, value] : held)
                if (key.starts_with(prefix)) found.emplace_back(key, value.first);
              return found;
            }};
  }

  // The local administrator `username` with `password`, hashed through `passwords` at the least cost (tests only).
  void local_administrator(const std::string& username, const std::string& password, const dannan::crypto::PasswordHash& passwords) {
    const auto phc = passwords.hash(dannan::crypto::Secret({reinterpret_cast<const std::uint8_t*>(password.data()), password.size()}), {64, 1, 1});
    std::lock_guard lock(mutex);
    held[admin::local_administrators_prefix + std::string(32, '0')] = {admin::encode_local_administrator(username, phc), 0};
  }
};

}  // namespace manannan::test
