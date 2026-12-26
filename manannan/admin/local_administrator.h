//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The local administrators (spec 11.4, Decisions 34 and 167): each a username
// and an Argon2id form of its password, kept in a space of their own in the
// store (spaces::administrators), so one password serves the cluster, and
// signed on through the kit's password sign-on (dannan::admin::PasswordSignOn), whose sessions are the
// node's own. Each is a record under a random identity, its username an
// attribute, so two made on two sides of a partition are both there after it.
#pragma once
#include <dannan/admin/sign_on.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "dannan/crypto/ports.h"

namespace manannan::daemon {
class RegisterSpace;
}

namespace manannan::admin {

// The one administrator's key up to 0.5, in the change log's space (spaces::admin).
inline constexpr const char* local_administrator_key = "local/administrator";
// Before the 32 hex digits of a record's identity.
inline constexpr const char* local_administrators_prefix = "local/administrators/";
// There once the administrators have been seeded, for good: nothing seeds them again.
inline constexpr const char* local_seeded_key = "local/seeded";

// The registers of a space: get, put (expiring at wall nanoseconds,
// 0 never), remove, and list, those under a prefix in the order of their
// keys, from the cluster's newest head first when `newest`. Each may block
// and may throw.
struct KeyValue {
  std::function<std::optional<std::string>(const std::string& key)> get;
  std::function<void(const std::string& key, const std::string& value, std::int64_t expires_ns)> put;
  std::function<void(const std::string& key)> remove;
  std::function<std::vector<std::pair<std::string, std::string>>(const std::string& prefix, bool newest)> list;
};
// `space` must outlive what is returned.
KeyValue key_value(daemon::RegisterSpace& space);

// What the local administrator's password is hashed at: Argon2id, 64 MiB,
// three passes, four lanes. The sign-on checks an unknown username at the
// same cost, so timing tells no name.
inline constexpr dannan::crypto::PasswordCost local_administrator_cost{64 * 1024, 3, 4};

// A local administrator's record: {"username", "password": an Argon2id PHC
// string, "made_ns": when it was made, by the wall clock; left out at 0}.
// Throws std::invalid_argument for a username that is empty, past 64 bytes or
// not printable ASCII without spaces.
std::string encode_local_administrator(const std::string& username, const std::string& phc, std::int64_t made_ns = 0);

struct StoredAdministrator {
  std::string key;
  std::string username;
  std::string phc;
  std::int64_t made_ns = 0;
};
// The record `value` holds, under `key`; none when it is not one
// encode_local_administrator() makes.
std::optional<StoredAdministrator> decode_local_administrator(const std::string& key, const std::string& value);

// Gives `username` this password: the first made of the records of that name
// is changed, and any other of that name removed; with none, one is made
// under a random identity. No other name's record is touched. Reads the
// cluster's newest head when it can be had soon. Done again, it changes
// nothing more. Throws as encode_local_administrator() and the store do.
void set_local_administrator(const KeyValue& store, const std::string& username, const std::string& phc, std::int64_t now_ns, dannan::crypto::Entropy& entropy);
// Removes every record of that name; whether there was one.
bool remove_local_administrator(const KeyValue& store, const std::string& username);

// Carries 0.5's one administrator from `before`, the change log's space, to
// `store`, the administrators' own, once for the cluster: under an identity
// made from the record (`sha256`), so a carrying broken off and done again
// makes no second one; not at all when `store` has that name already, set
// since; and never again once the store says it was seeded, since a record
// that came back late would sign in with a password long changed. The old
// record is removed last. One that cannot be read is left there, and `warn`
// told. With no such record nothing is written, the mark included: this node may
// only not have it yet. Whether one was carried. Throws as the store does; done
// again, it goes on from there. For the node that founded the cluster, before
// it takes a password.
bool carry_administrator(const KeyValue& before, const KeyValue& store, const dannan::crypto::Hash& sha256,
                         const std::function<void(const std::string&)>& warn);

// The local administrators as the kit's sign-on reads them: each record in
// the store as a user, subject "local:<username>", with every scope
// (roles.h). Of two records of one name, the first made (then the lower key)
// is the user; the other is kept, and cannot sign in until an administrator
// sets or removes that name. A record that cannot be read is left out, the
// rest still served. `warn` is told of either when it is first seen. No user
// while admin.local is off, and none while the store has never yet been read
// (a node listens before their space has a head).
//
// users() reads the store, and so blocks. Not thread-safe: its caller
// serialises the calls. `store` must outlive it.
class LocalAdministrator final : public dannan::admin::UserStore {
 public:
  LocalAdministrator(KeyValue& store, bool enabled, std::function<void(const std::string&)> warn);

  // Once the store has been read, throws what the store throws. The sign-on
  // then keeps the users it had.
  std::vector<dannan::admin::User> users() override;

 private:
  KeyValue& _store;
  const bool _enabled;
  const std::function<void(const std::string&)> _warn;
  bool _read = false;           // whether a read of the store has succeeded
  std::set<std::string> _told;  // what the last read warned of
};

}  // namespace manannan::admin
