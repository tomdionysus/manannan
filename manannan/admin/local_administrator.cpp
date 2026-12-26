//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/local_administrator.h"

#include <dannan/encoding/base.h>

#include <algorithm>
#include <array>
#include <boost/json/serialize.hpp>
#include <stdexcept>
#include <tuple>

#include "manannan/admin/reader.h"
#include "manannan/admin/roles.h"
#include "manannan/daemon/register_space.h"

namespace manannan::admin {
namespace {

bool valid_username(const std::string& username) {
  if (username.empty() || username.size() > 64) return false;
  for (const unsigned char c : username)
    if (c <= 0x20 || c >= 0x7f) return false;
  return true;
}

// Every record in the store that can be read, the first made first (then by key), and the keys of those that cannot.
struct Held {
  std::vector<StoredAdministrator> administrators;
  std::vector<std::string> unreadable;
};
Held held_in(const KeyValue& store, bool newest) {
  Held held;
  for (const auto& [key, value] : store.list(local_administrators_prefix, newest)) {
    if (auto administrator = decode_local_administrator(key, value))
      held.administrators.push_back(std::move(*administrator));
    else
      held.unreadable.push_back(key);
  }
  std::ranges::sort(held.administrators, {}, [](const StoredAdministrator& administrator) { return std::tie(administrator.made_ns, administrator.key); });
  return held;
}

}  // namespace

KeyValue key_value(daemon::RegisterSpace& space) {
  return {[&space](const std::string& key) { return space.get(key); },
          [&space](const std::string& key, const std::string& value, std::int64_t expires_ns) { space.put(key, value, expires_ns); },
          [&space](const std::string& key) { space.remove(key); }, [&space](const std::string& prefix, bool newest) { return space.list(prefix, newest); }};
}

std::string encode_local_administrator(const std::string& username, const std::string& phc, std::int64_t made_ns) {
  if (!valid_username(username)) throw std::invalid_argument("a username is 1 to 64 printable ASCII characters, no spaces");
  json::object record{{"username", username}, {"password", phc}};
  if (made_ns != 0) record["made_ns"] = made_ns;
  return boost::json::serialize(record);
}

std::optional<StoredAdministrator> decode_local_administrator(const std::string& key, const std::string& value) {
  const auto parsed = json::parse(value);
  if (!parsed || !parsed->is_object()) return std::nullopt;
  const auto& object = parsed->as_object();
  const auto* name = object.if_contains("username");
  const auto* phc = object.if_contains("password");
  const auto* made = object.if_contains("made_ns");
  if (!name || !name->is_string() || !phc || !phc->is_string() || (made && !made->is_int64())) return std::nullopt;
  StoredAdministrator out{key, std::string(name->as_string()), std::string(phc->as_string()), made ? made->as_int64() : 0};
  if (!valid_username(out.username)) return std::nullopt;
  return out;
}

void set_local_administrator(const KeyValue& store, const std::string& username, const std::string& phc, std::int64_t now_ns,
                             dannan::crypto::Entropy& entropy) {
  std::vector<StoredAdministrator> same = held_in(store, true).administrators;
  std::erase_if(same, [&](const StoredAdministrator& administrator) { return administrator.username != username; });
  if (same.empty()) {
    std::array<std::uint8_t, 16> identity{};
    entropy.fill(identity);
    store.put(local_administrators_prefix + dannan::encoding::hex(identity), encode_local_administrator(username, phc, now_ns), 0);
    return;
  }
  store.put(same.front().key, encode_local_administrator(username, phc, same.front().made_ns), 0);
  for (std::size_t other = 1; other < same.size(); ++other) store.remove(same[other].key);
}

bool remove_local_administrator(const KeyValue& store, const std::string& username) {
  bool found = false;
  for (const auto& administrator : held_in(store, true).administrators) {
    if (administrator.username != username) continue;
    store.remove(administrator.key);
    found = true;
  }
  return found;
}

bool carry_administrator(const KeyValue& before, const KeyValue& store, const dannan::crypto::Hash& sha256,
                         const std::function<void(const std::string&)>& warn) {
  if (store.get(local_seeded_key)) return false;
  std::optional<std::string> record;
  for (auto& [key, value] : before.list(local_administrator_key, true))
    if (key == local_administrator_key) record = std::move(value);
  if (!record) return false;
  const auto old = decode_local_administrator(local_administrator_key, *record);
  if (!old) {
    warn("the local administrator's record of before cannot be read, and signs nobody in: set the password again with manannan admin-password");
    return false;
  }
  const auto held = held_in(store, true).administrators;
  const bool carried = std::ranges::none_of(held, [&](const StoredAdministrator& administrator) { return administrator.username == old->username; });
  if (carried) {
    const auto digest = sha256.digest({reinterpret_cast<const std::uint8_t*>(record->data()), record->size()});
    store.put(local_administrators_prefix + dannan::encoding::hex(digest).substr(0, 32), *record, 0);
  }
  store.put(local_seeded_key, "{}", 0);
  before.remove(local_administrator_key);
  return carried;
}

LocalAdministrator::LocalAdministrator(KeyValue& store, bool enabled, std::function<void(const std::string&)> warn)
    : _store(store), _enabled(enabled), _warn(std::move(warn)) {}

std::vector<dannan::admin::User> LocalAdministrator::users() {
  if (!_enabled) return {};
  Held held;
  try {
    held = held_in(_store, false);
  } catch (const std::exception&) {
    if (!_read) return {};
    throw;
  }
  _read = true;
  std::set<std::string> problems;
  for (const auto& key : held.unreadable) problems.insert("the local administrator's record " + key + " cannot be read, and signs nobody in");
  std::vector<dannan::admin::User> users;
  std::set<std::string> names;
  for (auto& administrator : held.administrators) {
    if (!names.insert(administrator.username).second) {
      problems.insert("there is more than one local administrator named " + administrator.username +
                      ", made on nodes cut off from each other: the first made signs in, and " + administrator.key +
                      " is kept and does not; set the password again with manannan admin-password " + administrator.username + " to keep one");
      continue;
    }
    dannan::admin::User user;
    user.username = administrator.username;
    user.subject = "local:" + user.username;
    user.name = user.username;
    user.stored = std::move(administrator.phc);
    user.scopes = {scopes::read, scopes::records_write, scopes::keys_write, scopes::admin};
    users.push_back(std::move(user));
  }
  for (const auto& problem : problems)
    if (!_told.contains(problem)) _warn(problem);
  _told = std::move(problems);
  return users;
}

}  // namespace manannan::admin
