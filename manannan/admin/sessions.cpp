//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/sessions.h"

#include <dannan/identity/crypto.h>

#include <array>
#include <boost/json/serialize.hpp>
#include <span>
#include <stdexcept>

#include "manannan/admin/reader.h"
#include "manannan/daemon/admin_log.h"

namespace manannan::admin {
namespace {

// Whether two strings hold the same octets, in time that depends on their
// lengths alone.
bool same_octets(std::string_view a, std::string_view b) {
  return dannan::identity::constant_time_equal({reinterpret_cast<const std::uint8_t*>(a.data()), a.size()},
                                               {reinterpret_cast<const std::uint8_t*>(b.data()), b.size()});
}

std::string hex(const unsigned char* octets, std::size_t size) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out;
  for (std::size_t i = 0; i < size; ++i) {
    out += digits[octets[i] >> 4];
    out += digits[octets[i] & 0x0f];
  }
  return out;
}  // LCOV_EXCL_LINE: unwound only by bad_alloc

// A well-formed PHC string at local_administrator_cost that no password
// matches: verified in place of a record that is not there.
const std::string decoy = "$argon2id$v=19$m=65536,t=3,p=4$" + std::string(22, 'A') + "$" + std::string(43, 'A');

std::string random_hex(dannan::crypto::Entropy& entropy) {
  std::array<unsigned char, 32> octets{};
  entropy.fill(octets);
  return hex(octets.data(), octets.size());
}

bool is_token(const std::string& token) { return token.size() == 64 && token.find_first_not_of("0123456789abcdef") == std::string::npos; }

std::string session_key(const dannan::crypto::Hash& sha256, const std::string& token) {
  const auto digest = sha256.digest({reinterpret_cast<const std::uint8_t*>(token.data()), token.size()});
  return "session/" + hex(digest.data(), digest.size());
}

std::int64_t nanoseconds(std::chrono::nanoseconds span) { return span.count(); }

std::string encode(const Session& session) {
  json::array grants;
  for (const auto& grant : session.identity.grants) {
    json::array zones;
    for (const auto& zone : grant.zones) zones.emplace_back(zone);
    grants.push_back(json::object{{"role", role_name(grant.role)}, {"zones", std::move(zones)}});
  }
  return boost::json::serialize(json::object{{"subject", session.identity.subject},  // LCOV_EXCL_LINE: its unwinding, only by bad_alloc
                                             {"name", session.identity.name},
                                             {"grants", std::move(grants)},
                                             {"csrf", session.csrf},
                                             {"created_ns", session.created_ns},
                                             {"seen_ns", session.seen_ns}});
}

// What the store holds, as written by encode(); none for anything else.
std::optional<Session> decode(const std::string& value) {
  try {
    const auto parsed = json::parse(value);
    if (!parsed || !parsed->is_object()) return std::nullopt;
    const auto& object = parsed->as_object();
    Session session;
    session.identity.subject = std::string(object.at("subject").as_string());
    session.identity.name = std::string(object.at("name").as_string());
    for (const auto& grant : object.at("grants").as_array()) {
      const auto role = role_from_name(std::string(grant.at("role").as_string()));
      if (!role) return std::nullopt;
      Grant out{*role};
      for (const auto& zone : grant.at("zones").as_array()) out.zones.emplace_back(zone.as_string());
      session.identity.grants.push_back(std::move(out));
    }
    session.csrf = std::string(object.at("csrf").as_string());
    session.created_ns = object.at("created_ns").as_int64();
    session.seen_ns = object.at("seen_ns").as_int64();
    return session;
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

std::span<const std::uint8_t> octets(const std::string& text) { return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()}; }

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

Sessions::Sessions(KeyValue store, std::function<std::int64_t()> now_ns, dannan::crypto::Entropy& entropy, const dannan::crypto::Hash& sha256)
    : _store(std::move(store)), _now_ns(std::move(now_ns)), _entropy(entropy), _sha256(sha256) {}

std::pair<std::string, Session> Sessions::open(const Identity& identity) {
  const auto now = _now_ns();
  Session session{identity, random_hex(_entropy), now, now};
  std::string token = random_hex(_entropy);
  _store.put(session_key(_sha256, token), encode(session), now + nanoseconds(session_lifetime));
  return {std::move(token), std::move(session)};
}

std::optional<Session> Sessions::find(const std::string& token) {
  if (!is_token(token)) return std::nullopt;
  const auto key = session_key(_sha256, token);
  const auto value = _store.get(key);
  if (!value) return std::nullopt;
  auto session = decode(*value);
  const auto now = _now_ns();
  if (!session || now - session->seen_ns > nanoseconds(session_idle) || now - session->created_ns > nanoseconds(session_lifetime)) {
    _store.remove(key);
    return std::nullopt;
  }
  if (now - session->seen_ns > nanoseconds(std::chrono::minutes(5))) {
    session->seen_ns = now;
    _store.put(key, encode(*session), session->created_ns + nanoseconds(session_lifetime));
  }
  return session;
}

void Sessions::close(const std::string& token) {
  if (is_token(token)) _store.remove(session_key(_sha256, token));
}

std::string encode_local_administrator(const std::string& username, const std::string& phc) {
  if (!valid_username(username)) throw std::invalid_argument("a username is 1 to 64 printable ASCII characters, no spaces");
  return boost::json::serialize(json::object{{"username", username}, {"password", phc}});
}

std::optional<Identity> sign_in_locally(KeyValue& store, const dannan::crypto::PasswordHash& passwords, const std::string& username,
                                        const std::string& password) {
  std::string held_name;
  std::string held = decoy;
  if (const auto value = store.get(local_administrator_key)) {
    const auto parsed = json::parse(*value);
    if (parsed && parsed->is_object()) {
      const auto& object = parsed->as_object();
      const auto* name = object.if_contains("username");
      const auto* phc = object.if_contains("password");
      if (name && name->is_string() && phc && phc->is_string()) {
        held_name = std::string(name->as_string());
        held = std::string(phc->as_string());
      }
    }
  }
  // The name is compared after the work, in constant time, so neither tells.
  const bool matched = passwords.verify(dannan::crypto::Secret(octets(password)), held) && held != decoy;
  const bool same_name = same_octets(held_name, username);
  if (!matched || !same_name) return std::nullopt;
  return Identity{"local:" + username, username, {{Role::administrator}}};
}

}  // namespace manannan::admin
