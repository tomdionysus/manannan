//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The dashboard's sessions and the local administrator (spec 11.4, Decisions
// 33 and 34), kept in the admin space of the store so a session works on any
// node and one password serves the cluster.
//
// A session is a random token in a same-origin cookie (__Host-, Secure,
// HttpOnly, SameSite=Strict); the store holds only its SHA-256, so a copy of
// the store signs no one in. Each session has a CSRF token the dashboard
// sends back in X-CSRF-Token on every change. It ends after 30 minutes idle
// or 12 hours in all.
#pragma once
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>

#include "dannan/crypto/ports.h"
#include "manannan/admin/roles.h"

namespace manannan::daemon {
class AdminLog;
}

namespace manannan::admin {

inline constexpr std::chrono::minutes session_idle{30};
inline constexpr std::chrono::hours session_lifetime{12};
inline constexpr const char* session_cookie = "__Host-manannan";
inline constexpr const char* csrf_header = "X-CSRF-Token";
inline constexpr const char* local_administrator_key = "local/administrator";

// The registers sessions are kept in: get, put (expiring at wall
// nanoseconds, 0 never) and remove. Each may block and may throw.
struct KeyValue {
  std::function<std::optional<std::string>(const std::string& key)> get;
  std::function<void(const std::string& key, const std::string& value, std::int64_t expires_ns)> put;
  std::function<void(const std::string& key)> remove;
};
// Over the admin space; `log` must outlive what is returned.
KeyValue key_value(daemon::AdminLog& log);

struct Session {
  Identity identity;
  std::string csrf;  // 64 hex digits
  std::int64_t created_ns = 0;
  std::int64_t seen_ns = 0;
};

class Sessions {
 public:
  // Tokens are drawn from `entropy` and kept by their `sha256` (SHA-256:
  // the store's keys are its digests); both must outlive the sessions.
  Sessions(KeyValue store, std::function<std::int64_t()> now_ns, dannan::crypto::Entropy& entropy, const dannan::crypto::Hash& sha256);

  // A new session for `identity`: its token (64 hex digits, for the cookie
  // alone) and the session.
  std::pair<std::string, Session> open(const Identity& identity);
  // The session a token names, while it lasts. One idle past session_idle,
  // or older than session_lifetime, is removed and not found. Its use is
  // recorded at most once every five minutes, to keep writes few.
  std::optional<Session> find(const std::string& token);
  void close(const std::string& token);

 private:
  KeyValue _store;
  std::function<std::int64_t()> _now_ns;
  dannan::crypto::Entropy& _entropy;
  const dannan::crypto::Hash& _sha256;
};

// What the local administrator's password is hashed at: Argon2id, 64 MiB,
// three passes, four lanes (the records made before the port carry these).
inline constexpr dannan::crypto::PasswordCost local_administrator_cost{64 * 1024, 3, 4};

// The local administrator's record: {"username", "password": an Argon2id PHC
// string}. Throws std::invalid_argument for a username that is empty, past
// 64 bytes or not printable ASCII without spaces.
std::string encode_local_administrator(const std::string& username, const std::string& phc);

// "local:<username>", administrator over every zone, when the store's local
// administrator has `username` and `password`, checked through `passwords`
// (Argon2id). When there is none, or the name differs, the same work is
// spent (on a decoy at local_administrator_cost), so timing tells nothing.
// Waits on Argon2id: a worker's call.
std::optional<Identity> sign_in_locally(KeyValue& store, const dannan::crypto::PasswordHash& passwords, const std::string& username,
                                        const std::string& password);

}  // namespace manannan::admin
