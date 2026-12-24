//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The local administrator (spec 11.4, Decision 34): one username and an
// Argon2id form of its password, kept in the admin space of the store so one
// password serves the cluster, and signed on through the kit's password
// sign-on (dannan::admin::PasswordSignOn), whose sessions are the node's own.
#pragma once
#include <dannan/admin/sign_on.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "dannan/crypto/ports.h"

namespace manannan::daemon {
class AdminLog;
}

namespace manannan::admin {

inline constexpr const char* local_administrator_key = "local/administrator";

// The registers of the admin space: get, put (expiring at wall nanoseconds,
// 0 never) and remove. Each may block and may throw.
struct KeyValue {
  std::function<std::optional<std::string>(const std::string& key)> get;
  std::function<void(const std::string& key, const std::string& value, std::int64_t expires_ns)> put;
  std::function<void(const std::string& key)> remove;
};
// Over the admin space; `log` must outlive what is returned.
KeyValue key_value(daemon::AdminLog& log);

// What the local administrator's password is hashed at: Argon2id, 64 MiB,
// three passes, four lanes. The sign-on checks an unknown username at the
// same cost, so timing tells no name.
inline constexpr dannan::crypto::PasswordCost local_administrator_cost{64 * 1024, 3, 4};

// The local administrator's record: {"username", "password": an Argon2id PHC
// string}. Throws std::invalid_argument for a username that is empty, past
// 64 bytes or not printable ASCII without spaces.
std::string encode_local_administrator(const std::string& username, const std::string& phc);

// The local administrator as the kit's sign-on reads it: the store's record
// as one user, subject "local:<username>", with every scope (roles.h). No
// user while admin.local is off or when no record is there, and none while
// the store has never yet been read (a node listens before its admin space
// has a head).
//
// users() reads the store, and so blocks. Not thread-safe: its caller
// serialises the calls. `store` must outlive it.
class LocalAdministrator final : public dannan::admin::UserStore {
 public:
  LocalAdministrator(KeyValue& store, bool enabled);

  // Once the store has been read, throws what the store throws; and
  // std::invalid_argument for a record that is not one
  // encode_local_administrator() makes. The sign-on then keeps the users it
  // had.
  std::vector<dannan::admin::User> users() override;

 private:
  KeyValue& _store;
  const bool _enabled;
  bool _read = false;  // whether a read of the store has succeeded
};

}  // namespace manannan::admin
