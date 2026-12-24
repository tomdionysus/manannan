//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The local administrator's sessions (spec 11.4, Decisions 33, 34 and 144):
// the store holds a token's hash, never the token; a session holds the
// principal it was opened for and ends idle or old; the local administrator
// signs in by name and password alone, with every scope.

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <string>

#include "fixtures/crypto.h"
#include "fixtures/memory_store.h"
#include "manannan/admin/roles.h"
#include "manannan/admin/sessions.h"

namespace {
using namespace manannan::admin;
using manannan::test::MemoryStore;

constexpr std::int64_t minute = std::int64_t{60} * 1'000'000'000;

TEST(AdminSessions, AreFoundByTheirTokenUntilIdleOrOld) {
  MemoryStore store;
  manannan::test::CountingEntropy entropy;
  const manannan::test::Sha256Ports crypto;
  std::int64_t now = 1000 * minute;
  Sessions sessions(store.key_value(), [&] { return now; }, entropy, crypto.sha256);
  const dannan::admin::Principal who{"lugh:e", std::string("E"), {scopes::read, scopes::records_write}, std::nullopt, std::nullopt};
  const auto [token, made] = sessions.open(who);
  EXPECT_EQ(token.size(), 64u);
  EXPECT_EQ(made.created_ns, now);
  // Only the token's hash is a key, and the token is nowhere in the store.
  ASSERT_EQ(store.held.size(), 1u);
  const auto& [key, held] = *store.held.begin();
  EXPECT_EQ(key.rfind("session/", 0), 0u);
  EXPECT_EQ(key.find(token), std::string::npos);
  EXPECT_EQ(held.first.find(token), std::string::npos);
  EXPECT_EQ(held.second, now + 12 * 60 * minute);

  auto found = sessions.find(token);
  ASSERT_TRUE(found);
  EXPECT_EQ(found->principal.subject, "lugh:e");
  EXPECT_EQ(found->principal.name, "E");
  EXPECT_EQ(found->principal.scopes, who.scopes);
  for (const auto* bad : {"", "nothex", "00"}) EXPECT_FALSE(sessions.find(bad)) << bad;
  EXPECT_FALSE(sessions.find(std::string(64, 'a')));

  // Used within five minutes: not written again; past that, its use is recorded.
  now += 4 * minute;
  ASSERT_TRUE(sessions.find(token));
  EXPECT_EQ(sessions.find(token)->seen_ns, 1000 * minute);
  now += 2 * minute;
  EXPECT_EQ(sessions.find(token)->seen_ns, now);
  // Idle past thirty minutes: ended and removed.
  now += 31 * minute;
  EXPECT_FALSE(sessions.find(token));
  EXPECT_TRUE(store.held.empty());

  // Used every twenty minutes, it still ends at twelve hours.
  const auto [second, unused] = sessions.open(who);
  for (int i = 0; i < 35; ++i) {
    now += 20 * minute;
    ASSERT_TRUE(sessions.find(second)) << i;
  }
  now += 25 * minute;  // 12 hours and 5 minutes in, 25 idle
  EXPECT_FALSE(sessions.find(second));

  // Closed, it is gone; a record that is not a session is none.
  const auto [third, also] = sessions.open(who);
  sessions.close(third);
  sessions.close("not a token");
  EXPECT_FALSE(sessions.find(third));
  const auto [fourth, more] = sessions.open(who);
  for (auto& [k, v] : store.held) v.first = "{}";
  EXPECT_FALSE(sessions.find(fourth));
}

TEST(AdminSessions, TheLocalAdministratorSignsInByNameAndPassword) {
  MemoryStore store;
  auto key_value = store.key_value();
  manannan::test::PasswordPorts ports;
  const auto& passwords = ports.argon2id;
  // None set: nobody, at the same cost.
  EXPECT_FALSE(sign_in_locally(key_value, passwords, "admin", "correct horse battery"));
  store.local_administrator("admin", "correct horse battery", passwords);
  const auto signed_in = sign_in_locally(key_value, passwords, "admin", "correct horse battery");
  ASSERT_TRUE(signed_in);
  EXPECT_EQ(signed_in->subject, "local:admin");
  EXPECT_EQ(signed_in->name, "admin");
  EXPECT_EQ(signed_in->scopes, (std::vector<std::string>{scopes::read, scopes::records_write, scopes::keys_write, scopes::admin}));
  EXPECT_FALSE(sign_in_locally(key_value, passwords, "admin", "wrong horse battery"));
  EXPECT_FALSE(sign_in_locally(key_value, passwords, "root", "correct horse battery"));
  EXPECT_FALSE(sign_in_locally(key_value, passwords, "admi", "correct horse battery"));
  // A record that cannot be read signs no one in.
  store.held[local_administrator_key].first = R"({"username":"admin","password":"not a phc"})";
  EXPECT_FALSE(sign_in_locally(key_value, passwords, "admin", "correct horse battery"));
  store.held[local_administrator_key].first = "[]";
  EXPECT_FALSE(sign_in_locally(key_value, passwords, "admin", "correct horse battery"));

  for (const auto* bad : {"", "two words", "tab\tname"}) EXPECT_THROW(encode_local_administrator(bad, "$argon2id$x"), std::invalid_argument) << bad;
  EXPECT_THROW(encode_local_administrator(std::string(65, 'a'), "$argon2id$x"), std::invalid_argument);
  EXPECT_NO_THROW(encode_local_administrator(std::string(64, 'a'), "$argon2id$x"));
}

}  // namespace
