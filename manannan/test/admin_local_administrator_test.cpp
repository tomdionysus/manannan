//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The local administrators (spec 11.4, Decisions 34, 148 and 167): each a
// record of its own in the store, and those records as the users of the kit's
// password sign-on, with every scope; two of one name told apart; nobody
// while admin.local is off, and nobody while the store has never been read.

#include <gtest/gtest.h>

#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "fixtures/crypto.h"
#include "fixtures/memory_store.h"
#include "manannan/admin/local_administrator.h"
#include "manannan/admin/roles.h"

namespace {
using namespace manannan::admin;
using manannan::test::MemoryStore;

const auto unsaid = [](const std::string& line) { ADD_FAILURE() << line; };

// Each user's name and stored form, in the order the sign-on is given them.
std::vector<std::pair<std::string, std::string>> signing_on(LocalAdministrator& local) {
  std::vector<std::pair<std::string, std::string>> out;
  for (const auto& user : local.users()) out.emplace_back(user.username, user.stored);
  return out;
}
using Users = std::vector<std::pair<std::string, std::string>>;

TEST(AdminLocalAdministrator, IsARecordOfItsOwnForEachName) {
  MemoryStore store;
  auto key_value = store.key_value();
  manannan::test::CountingEntropy entropy;
  LocalAdministrator local(key_value, true, unsaid);
  set_local_administrator(key_value, "ana", "$argon2id$1", 10, entropy);
  set_local_administrator(key_value, "ben", "$argon2id$2", 20, entropy);
  EXPECT_EQ(signing_on(local), (Users{{"ana", "$argon2id$1"}, {"ben", "$argon2id$2"}}));
  // Set again, the same record holds the new password, and the other name's is untouched.
  set_local_administrator(key_value, "ana", "$argon2id$3", 30, entropy);
  EXPECT_EQ(store.held.size(), 2u);
  EXPECT_EQ(signing_on(local), (Users{{"ana", "$argon2id$3"}, {"ben", "$argon2id$2"}}));
  EXPECT_TRUE(remove_local_administrator(key_value, "ana"));
  EXPECT_FALSE(remove_local_administrator(key_value, "ana"));
  EXPECT_EQ(signing_on(local), (Users{{"ben", "$argon2id$2"}}));
}

TEST(AdminLocalAdministrator, OfTwoOfOneNameTheFirstMadeSignsInUntilTheNameIsSet) {
  MemoryStore store;
  auto key_value = store.key_value();
  manannan::test::CountingEntropy entropy;
  // Made on two sides of a partition, then merged: the later one's key sorts first.
  const std::string later = std::string(local_administrators_prefix) + std::string(32, '0');
  const std::string first = std::string(local_administrators_prefix) + std::string(32, 'f');
  store.held[later] = {encode_local_administrator("ana", "$argon2id$later", 20), 0};
  store.held[first] = {encode_local_administrator("ana", "$argon2id$first", 10), 0};
  std::vector<std::string> warnings;
  LocalAdministrator local(key_value, true, [&](const std::string& line) { warnings.push_back(line); });
  EXPECT_EQ(signing_on(local), (Users{{"ana", "$argon2id$first"}}));
  EXPECT_EQ(signing_on(local).size(), 1u);
  ASSERT_EQ(warnings.size(), 1u);  // said once
  EXPECT_NE(warnings[0].find(later), std::string::npos) << warnings[0];
  EXPECT_EQ(store.held.size(), 2u);  // the other kept
  // The administrator's act: one record, the first, with the password given.
  set_local_administrator(key_value, "ana", "$argon2id$new", 30, entropy);
  ASSERT_EQ(store.held.size(), 1u);
  EXPECT_EQ(store.held.begin()->first, first);
  EXPECT_EQ(signing_on(local), (Users{{"ana", "$argon2id$new"}}));
}

TEST(AdminLocalAdministrator, KeepsTheOneRecordOfBeforeWhereItIs) {
  MemoryStore store;
  auto key_value = store.key_value();
  manannan::test::CountingEntropy entropy;
  LocalAdministrator local(key_value, true, unsaid);
  store.held[local_administrator_key] = {encode_local_administrator("admin", "$argon2id$old"), 0};
  set_local_administrator(key_value, "ana", "$argon2id$1", 10, entropy);
  EXPECT_EQ(signing_on(local), (Users{{"admin", "$argon2id$old"}, {"ana", "$argon2id$1"}}));
  set_local_administrator(key_value, "admin", "$argon2id$new", 20, entropy);
  EXPECT_EQ(store.held.at(local_administrator_key).first, encode_local_administrator("admin", "$argon2id$new"));
  EXPECT_EQ(store.held.size(), 2u);
  EXPECT_TRUE(remove_local_administrator(key_value, "admin"));
  EXPECT_FALSE(store.held.contains(local_administrator_key));
}

TEST(AdminLocalAdministrator, IsTheStoresRecordAsOneUserWithEveryScope) {
  MemoryStore store;
  auto key_value = store.key_value();
  manannan::test::PasswordPorts ports;
  LocalAdministrator local(key_value, true, unsaid);
  // None set: no user.
  EXPECT_TRUE(local.users().empty());
  store.local_administrator("admin", "correct horse battery", ports.argon2id);
  const auto users = local.users();
  ASSERT_EQ(users.size(), 1u);
  EXPECT_EQ(users[0].username, "admin");
  EXPECT_EQ(users[0].subject, "local:admin");
  EXPECT_EQ(users[0].name, "admin");
  EXPECT_TRUE(users[0].stored.starts_with("$argon2id$"));
  EXPECT_EQ(users[0].scopes, (std::vector<std::string>{scopes::read, scopes::records_write, scopes::keys_write, scopes::admin}));
  // admin.local off: no user, the record unread.
  store.unreachable = true;
  LocalAdministrator off(key_value, false, unsaid);
  EXPECT_TRUE(off.users().empty());
}

TEST(AdminLocalAdministrator, IsNobodyUntilTheStoreIsReadThenLeavesOutWhatItCannotRead) {
  MemoryStore store;
  auto key_value = store.key_value();
  manannan::test::PasswordPorts ports;
  store.local_administrator("admin", "correct horse battery", ports.argon2id);
  std::vector<std::string> warnings;
  LocalAdministrator local(key_value, true, [&](const std::string& line) { warnings.push_back(line); });
  // A node listens before its admin space can be read: no user yet, and no error.
  store.unreachable = true;
  EXPECT_TRUE(local.users().empty());
  store.unreachable = false;
  EXPECT_EQ(local.users().size(), 1u);
  // Once read, a store that does not answer is the sign-on's to know, so it keeps its users.
  store.unreachable = true;
  EXPECT_THROW(local.users(), std::runtime_error);
  store.unreachable = false;
  // A record that cannot be read locks out nobody else, and is told of.
  const std::string other = std::string(local_administrators_prefix) + std::string(32, '1');
  for (const auto* bad : {"[]", "not json", R"({"username":"admin"})", R"({"username":"two words","password":"$argon2id$x"})",
                          R"({"username":1,"password":"x"})", R"({"username":"ana","password":"x","made_ns":"1"})"}) {
    store.held[other] = {bad, 0};
    EXPECT_EQ(signing_on(local).size(), 1u) << bad;
    ASSERT_EQ(warnings.size(), 1u) << bad;
    EXPECT_NE(warnings[0].find(other + " cannot be read"), std::string::npos) << warnings[0];
    // Gone, then back: told of again.
    store.held.erase(other);
    EXPECT_EQ(signing_on(local).size(), 1u);
    warnings.clear();
  }
}

TEST(AdminLocalAdministrator, IsNamedByPrintableAsciiWithoutSpaces) {
  for (const auto* bad : {"", "two words", "tab\tname"}) EXPECT_THROW(encode_local_administrator(bad, "$argon2id$x"), std::invalid_argument) << bad;
  EXPECT_THROW(encode_local_administrator(std::string(65, 'a'), "$argon2id$x"), std::invalid_argument);
  EXPECT_NO_THROW(encode_local_administrator(std::string(64, 'a'), "$argon2id$x"));
}

}  // namespace
