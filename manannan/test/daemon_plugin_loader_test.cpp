//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The plugin loader: discovery skips what is not a plugin of this ABI and
// refuses two plugins of one kind and name; creation re-checks the library,
// needs the plugin's configuration root, reports a factory's failure in full,
// and unloads the library when the plugin is released.

#include <fcntl.h>
#include <gtest/gtest.h>
#include <sys/resource.h>
#include <unistd.h>

#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

#include "fixtures/support.h"
#include "manannan/daemon/plugin_loader.h"

namespace {
using manannan::PluginType;
using manannan::daemon::LoadedPlugin;
using manannan::daemon::PluginLoader;
using manannan::test::contains;
using manannan::test::RecordingLogger;
using manannan::test::ScopedEnvironment;
using manannan::test::test_plugin_dir;
using manannan::test::work_directory;
using manannan::test::write_file;

const auto good = test_plugin_dir / "good";
const auto registry_document = YAML::Load("registry:\n  test_registry:\n    records: [a, b]\n");

std::string creation_error(const PluginLoader& loader, PluginType type, const std::string& name, const YAML::Node& document) {
  try {
    (void)loader.create(type, name, document);
  } catch (const std::exception& error) {
    return error.what();
  }
  return {};
}

TEST(PluginLoader, CreatesADiscoveredPluginOfTheRightKind) {
  auto logger = std::make_shared<RecordingLogger>();
  PluginLoader loader(logger);
  loader.scan({good});
  auto loaded = loader.create(PluginType::registry, "test_registry", registry_document);
  EXPECT_STREQ(loaded.descriptor().name, "test_registry");
  EXPECT_EQ(loaded.descriptor().type, PluginType::registry);
  EXPECT_EQ(static_cast<manannan::RegistryPlugin&>(loaded.instance()).records(), (std::vector<std::string>{"a", "b"}));
  EXPECT_TRUE(logger->logged(manannan::loggers::INFO, "loaded plugin test_registry"));
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "(test_registry) create()"));
}

TEST(PluginLoader, FindsPluginsOnlyByKindAndName) {
  PluginLoader loader(std::make_shared<RecordingLogger>());
  loader.scan({good});
  EXPECT_TRUE(contains(creation_error(loader, PluginType::source, "test_registry", registry_document), "not found"));
  EXPECT_TRUE(contains(creation_error(loader, PluginType::registry, "absent", registry_document), "not found: absent"));
}

TEST(PluginLoader, MovesOwnershipOfALoadedPlugin) {
  PluginLoader loader(std::make_shared<RecordingLogger>());
  loader.scan({good});
  auto first = loader.create(PluginType::registry, "test_registry", registry_document);
  auto* instance = &first.instance();
  LoadedPlugin moved(std::move(first));
  EXPECT_EQ(&moved.instance(), instance);
  auto other = loader.create(PluginType::source, "test_source", YAML::Load("source:\n  test_source: {value: x}\n"));
  other = std::move(moved);
  EXPECT_EQ(&other.instance(), instance);
  auto& self = other;
  other = std::move(self);
  EXPECT_EQ(&other.instance(), instance);
}

TEST(PluginLoader, SkipsDirectoriesItCannotUseAndScansEachOnce) {
  auto logger = std::make_shared<RecordingLogger>();
  PluginLoader loader(logger);
  const auto work = work_directory("loader-skip");
  write_file(work / "file", "");
  loader.scan({work / "absent", work / "file", good, good / "." / "", good});
  EXPECT_TRUE(logger->logged(manannan::loggers::WARN, "plugin directory unavailable: " + (work / "absent").string()));
  EXPECT_TRUE(logger->logged(manannan::loggers::WARN, "plugin directory unavailable: " + (work / "file").string()));
  EXPECT_TRUE(logger->logged(manannan::loggers::DEBUG, "already scanned"));
  EXPECT_NO_THROW((void)loader.create(PluginType::registry, "test_registry", registry_document));
}

// A directory that is there but cannot be opened: no descriptor is left to
// open it with (permissions would not do, as the suite may run as root).
TEST(PluginLoader, WarnsOfADirectoryItCannotOpen) {
  auto logger = std::make_shared<RecordingLogger>();
  PluginLoader loader(logger);
  const auto work = work_directory("loader-unopenable");
  const int lowest = ::open("/dev/null", O_RDONLY);
  ASSERT_GE(lowest, 0);
  ::close(lowest);
  rlimit limit{};
  ASSERT_EQ(::getrlimit(RLIMIT_NOFILE, &limit), 0);
  rlimit lowered = limit;
  lowered.rlim_cur = static_cast<rlim_t>(lowest);
  ASSERT_EQ(::setrlimit(RLIMIT_NOFILE, &lowered), 0);
  loader.scan({work});
  ASSERT_EQ(::setrlimit(RLIMIT_NOFILE, &limit), 0);
  EXPECT_TRUE(logger->logged(manannan::loggers::WARN, "cannot read plugin directory " + work.string()));
}

TEST(PluginLoader, SkipsFilesThatAreNotPluginsOfThisAbi) {
  auto logger = std::make_shared<RecordingLogger>();
  PluginLoader loader(logger);
  const auto work = work_directory("loader-invalid");
  write_file(work / "garbage.so", "not a library");
  write_file(work / "notes.txt", "");
  std::filesystem::create_directory(work / "directory.so");
  loader.scan({work, test_plugin_dir / "no_entrypoint", test_plugin_dir / "null_descriptor", test_plugin_dir / "wrong_abi", test_plugin_dir / "no_create",
               test_plugin_dir / "settings_missing", test_plugin_dir / "unknown_kind"});
  EXPECT_TRUE(logger->logged(manannan::loggers::WARN, "cannot inspect " + (work / "garbage.so").string()));
  EXPECT_EQ(logger->at(manannan::loggers::WARN).size(), 6u);  // garbage.so and five invalid descriptors
  EXPECT_TRUE(logger->logged(manannan::loggers::WARN, "invalid plugin: "));
  for (const auto type : {PluginType::source, PluginType::registry})
    EXPECT_TRUE(contains(creation_error(loader, type, "broken", registry_document), "not found"));
}

TEST(PluginLoader, RefusesTwoPluginsOfOneKindAndName) {
  PluginLoader loader(std::make_shared<RecordingLogger>());
  try {
    loader.scan({test_plugin_dir / "duplicate"});
    FAIL() << "expected a duplicate plugin error";
  } catch (const std::runtime_error& error) {
    EXPECT_STREQ(error.what(), "duplicate plugin: test_source");
  }
}

TEST(PluginLoader, NeedsThePluginsConfigurationRoot) {
  PluginLoader loader(std::make_shared<RecordingLogger>());
  loader.scan({good});
  EXPECT_EQ(creation_error(loader, PluginType::registry, "test_registry", YAML::Load("source: {}\n")), "plugin YAML root missing: registry.test_registry");
}

TEST(PluginLoader, ReportsWhyAFactoryFailed) {
  PluginLoader loader(std::make_shared<RecordingLogger>());
  loader.scan({good});
  const auto with = [](const std::string& mode) { return YAML::Load("registry:\n  test_registry:\n    create: " + mode + "\n"); };
  EXPECT_EQ(creation_error(loader, PluginType::registry, "test_registry", with("throw")), "cannot create plugin test_registry: refused by configuration");
  EXPECT_EQ(creation_error(loader, PluginType::registry, "test_registry", with("throw_int")), "cannot create plugin test_registry: unknown exception");
  EXPECT_EQ(creation_error(loader, PluginType::registry, "test_registry", with("null")), "cannot create plugin test_registry: factory returned no object");
}

TEST(PluginLoader, RechecksALibraryThatChangedAfterTheScan) {
  PluginLoader loader(std::make_shared<RecordingLogger>());
  loader.scan({good});
  ScopedEnvironment changed("MANANNAN_TEST_CHANGED", "1");
  EXPECT_EQ(creation_error(loader, PluginType::registry, "test_registry", registry_document), "plugin changed while loading: test_registry");
}

TEST(PluginLoader, ReportsALibraryRemovedAfterTheScan) {
  const auto work = work_directory("loader-removed");
  std::filesystem::copy_file(good / "manannan_test_registry.so", work / "manannan_test_registry.so");
  PluginLoader loader(std::make_shared<RecordingLogger>());
  loader.scan({work});
  std::filesystem::remove(work / "manannan_test_registry.so");
  EXPECT_TRUE(contains(creation_error(loader, PluginType::registry, "test_registry", registry_document), "cannot load plugin test_registry: "));
}
TEST(PluginLoader, LoadsTheAbi3Kinds) {
  PluginLoader loader(std::make_shared<RecordingLogger>());
  loader.scan({good});
  auto registrar = loader.create(PluginType::registrar, "test_registrar", YAML::Load("registrar:\n  test_registrar: {}\n"));
  auto& domains = static_cast<manannan::RegistrarPlugin&>(registrar.instance());
  EXPECT_EQ(domains.domains(), (std::vector<std::string>{"example.com"}));
  EXPECT_TRUE(domains.sets_ds());
  const manannan::Delegation delegation{{"ns1.example.net"}, {{"ns1.example.com", {"192.0.2.1", "2001:db8::1"}}}, {{60485, 15, 2, "d4b7"}}};
  domains.set_delegation("example.com", delegation);
  EXPECT_EQ(domains.get_delegation("example.com"), delegation);

  auto authentication = loader.create(PluginType::authentication, "test_authentication", YAML::Load("authentication:\n  test_authentication: {}\n"));
  auto& sign_in = static_cast<manannan::AuthenticationPlugin&>(authentication.instance());
  const auto started = sign_in.start_sign_in("/dashboard");
  EXPECT_EQ(started.redirect_url, "https://sign-in.example/?r=/dashboard");
  const manannan::Identity editor{"user-1", "User One", {{manannan::Role::editor, {"example.com"}}}};
  EXPECT_EQ(sign_in.finish_sign_in({{"code", "c"}}, started.state), editor);
  EXPECT_THROW((void)sign_in.finish_sign_in({}, started.state), std::runtime_error);
  EXPECT_EQ(sign_in.verify_bearer("token-1").grants.front().role, manannan::Role::administrator);
}

TEST(PluginLoader, ExposesAPluginsSettingsSchema) {
  PluginLoader loader(std::make_shared<RecordingLogger>());
  loader.scan({good});
  auto source = loader.create(PluginType::source, "test_source", YAML::Load("source:\n  test_source: {value: x}\n"));
  const auto& descriptor = source.descriptor();
  ASSERT_EQ(descriptor.setting_count, 2u);
  EXPECT_STREQ(descriptor.settings[0].key, "value");
  EXPECT_TRUE(descriptor.settings[0].required);
  EXPECT_EQ(descriptor.settings[1].kind, manannan::SettingKind::number);
  EXPECT_STREQ(descriptor.settings[1].default_value, "10");
  auto registry = loader.create(PluginType::registry, "test_registry", registry_document);
  EXPECT_EQ(registry.descriptor().setting_count, 0u);  // a plugin may describe none
}

}  // namespace
