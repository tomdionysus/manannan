//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The local administrator (spec 11.4, Decisions 34 and 148): its record in
// the store, and that record as the one user of the kit's password sign-on,
// with every scope; nobody while admin.local is off, and nobody while the
// store has never been read.

#include <gtest/gtest.h>

#include <stdexcept>
#include <string>
#include <vector>

#include "fixtures/crypto.h"
#include "fixtures/memory_store.h"
#include "manannan/admin/local_administrator.h"
#include "manannan/admin/roles.h"

namespace {
using namespace manannan::admin;
using manannan::test::MemoryStore;

TEST(AdminLocalAdministrator, IsTheStoresRecordAsOneUserWithEveryScope) {
  MemoryStore store;
  auto key_value = store.key_value();
  manannan::test::PasswordPorts ports;
  LocalAdministrator local(key_value, true);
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
  LocalAdministrator off(key_value, false);
  EXPECT_TRUE(off.users().empty());
}

TEST(AdminLocalAdministrator, IsNobodyUntilTheStoreIsReadThenRefusesWhatItCannotRead) {
  MemoryStore store;
  auto key_value = store.key_value();
  manannan::test::PasswordPorts ports;
  store.local_administrator("admin", "correct horse battery", ports.argon2id);
  LocalAdministrator local(key_value, true);
  // A node listens before its admin space can be read: no user yet, and no error.
  store.unreachable = true;
  EXPECT_TRUE(local.users().empty());
  store.unreachable = false;
  EXPECT_EQ(local.users().size(), 1u);
  // Once read, a store that does not answer is the sign-on's to know, so it keeps its users.
  store.unreachable = true;
  EXPECT_THROW(local.users(), std::runtime_error);
  store.unreachable = false;
  for (const auto* bad :
       {"[]", "not json", R"({"username":"admin"})", R"({"username":"two words","password":"$argon2id$x"})", R"({"username":1,"password":"x"})"}) {
    store.held[local_administrator_key].first = bad;
    EXPECT_THROW(local.users(), std::invalid_argument) << bad;
  }
}

TEST(AdminLocalAdministrator, IsNamedByPrintableAsciiWithoutSpaces) {
  for (const auto* bad : {"", "two words", "tab\tname"}) EXPECT_THROW(encode_local_administrator(bad, "$argon2id$x"), std::invalid_argument) << bad;
  EXPECT_THROW(encode_local_administrator(std::string(65, 'a'), "$argon2id$x"), std::invalid_argument);
  EXPECT_NO_THROW(encode_local_administrator(std::string(64, 'a'), "$argon2id$x"));
}

}  // namespace
