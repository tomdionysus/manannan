//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/local_administrator.h"

#include <boost/json/serialize.hpp>
#include <optional>
#include <stdexcept>
#include <utility>

#include "manannan/admin/reader.h"
#include "manannan/admin/roles.h"
#include "manannan/daemon/admin_log.h"

namespace manannan::admin {
namespace {

bool valid_username(const std::string& username) {
  if (username.empty() || username.size() > 64) return false;
  for (const unsigned char c : username)
    if (c <= 0x20 || c >= 0x7f) return false;
  return true;
}

}  // namespace

KeyValue key_value(daemon::AdminLog& log) {
  return {[&log](const std::string& key) { return log.get(key); },
          [&log](const std::string& key, const std::string& value, std::int64_t expires_ns) { log.put(key, value, expires_ns); },
          [&log](const std::string& key) { log.remove(key); }};
}

std::string encode_local_administrator(const std::string& username, const std::string& phc) {
  if (!valid_username(username)) throw std::invalid_argument("a username is 1 to 64 printable ASCII characters, no spaces");
  return boost::json::serialize(json::object{{"username", username}, {"password", phc}});
}

LocalAdministrator::LocalAdministrator(KeyValue& store, bool enabled) : _store(store), _enabled(enabled) {}

std::vector<dannan::admin::User> LocalAdministrator::users() {
  if (!_enabled) return {};
  std::optional<std::string> value;
  try {
    value = _store.get(local_administrator_key);
  } catch (const std::exception&) {
    if (!_read) return {};
    throw;
  }
  _read = true;
  if (!value) return {};
  const auto parsed = json::parse(*value);
  const auto* object = parsed && parsed->is_object() ? &parsed->as_object() : nullptr;
  const auto* name = object ? object->if_contains("username") : nullptr;
  const auto* phc = object ? object->if_contains("password") : nullptr;
  if (!name || !name->is_string() || !phc || !phc->is_string() || !valid_username(std::string(name->as_string())))
    throw std::invalid_argument("the local administrator's record in the store cannot be read: set it again with manannan admin-password");
  dannan::admin::User user;
  user.username = std::string(name->as_string());
  user.subject = "local:" + user.username;
  user.name = user.username;
  user.stored = std::string(phc->as_string());
  user.scopes = {scopes::read, scopes::records_write, scopes::keys_write, scopes::admin};
  return {std::move(user)};
}

}  // namespace manannan::admin
