//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The migration from 0.3: manannan.log_level and LOG_LEVEL become log.level;
// the base credentials leave the configuration for secrets.yaml, completed
// from AWS_* in the environment file as the plugin's fallback did; the
// environment file is read as systemd reads it; the result loads. A variable
// with no place, a line that is not KEY=VALUE, or a file that is not a
// Manannan configuration is refused. Writing the files, and their modes, is
// the command's (daemon_node_test).

#include <gtest/gtest.h>

#include <filesystem>
#include <stdexcept>
#include <string>

#include "fixtures/support.h"
#include "manannan/daemon/config.h"
#include "manannan/daemon/migrate.h"

namespace {
using manannan::daemon::load_config;
using manannan::daemon::migrate;
using manannan::test::contains;
using manannan::test::FakeEnvironment;
using manannan::test::work_directory;
using manannan::test::write_file;

const std::string old_config =
    "manannan:\n  cadence: 5m\n  log_level: warn\n  source: amazon_check_ip\n  registries: [aws_route53]\n  plugin_directories: [/p]\n"
    "registry:\n  aws_route53:\n    ttl: 60\n    credentials: {access_key_id: AKIDFILE}\n    records:\n      - {name: a.example.com, hosted_zone_id: Z1}\n";

class Migrate : public ::testing::Test {
 protected:
  manannan::daemon::Migration from(const std::string& config_text, const std::string& environment_text) {
    write_file(directory / "manannan.yaml", config_text);
    write_file(directory / "environment", environment_text);
    return migrate(directory / "manannan.yaml", directory / "environment");
  }
  std::string refusal(const std::string& config_text, const std::string& environment_text) {
    try {
      (void)from(config_text, environment_text);
    } catch (const std::exception& error) {
      return error.what();
    }
    return {};
  }

  std::filesystem::path directory = work_directory("migrate");
};

TEST_F(Migrate, MovesTheKeysToSecretsAndTheLogLevelToLog) {
  const auto migration =
      from(old_config, "# keys\n\nAWS_ACCESS_KEY_ID=AKIDENV\nAWS_SECRET_ACCESS_KEY=\"s3cret\"\nexport AWS_SESSION_TOKEN='token'\nLOG_LEVEL=\n");

  const auto config = YAML::Load(migration.config);
  EXPECT_FALSE(config["manannan"]["log_level"]);
  EXPECT_EQ(config["log"]["level"].as<std::string>(), "warn");
  EXPECT_FALSE(config["registry"]["aws_route53"]["credentials"]);
  EXPECT_EQ(config["registry"]["aws_route53"]["records"].size(), 1u);
  EXPECT_TRUE(migration.secrets.starts_with("# Manannan's secrets"));
  const auto secrets = YAML::Load(migration.secrets);
  const auto credentials = secrets["registry"]["aws_route53"]["credentials"];
  EXPECT_EQ(credentials["access_key_id"].as<std::string>(), "AKIDFILE");  // the file's value comes first
  EXPECT_EQ(credentials["secret_access_key"].as<std::string>(), "s3cret");
  EXPECT_EQ(credentials["session_token"].as<std::string>(), "token");

  // What it makes loads.
  write_file(directory / "config.yaml", migration.config);
  write_file(directory / "secrets.yaml", migration.secrets);
  std::filesystem::permissions(directory / "secrets.yaml", std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                               std::filesystem::perm_options::replace);
  const auto loaded = load_config(directory / "config.yaml", directory / "secrets.yaml", FakeEnvironment{});
  EXPECT_EQ(loaded.log_level, manannan::loggers::WARN);
  EXPECT_EQ(loaded.document["registry"]["aws_route53"]["credentials"]["secret_access_key"].as<std::string>(), "s3cret");
}

TEST_F(Migrate, LogLevelInTheEnvironmentWinsAndAMissingFileIsEmpty) {
  EXPECT_EQ(YAML::Load(from(old_config, "LOG_LEVEL=debug\n").config)["log"]["level"].as<std::string>(), "debug");

  write_file(directory / "plain.yaml", "manannan:\n  cadence: 5m\n");
  const auto plain = migrate(directory / "plain.yaml", directory / "absent");
  EXPECT_FALSE(YAML::Load(plain.config)["log"]);
  EXPECT_TRUE(YAML::Load(plain.secrets).IsNull());
}

TEST_F(Migrate, RefusesWhatItCannotPlace) {
  const auto unplaced = refusal(old_config, "AWS_ACCESS_KEY_ID=A\nOFFICE_KEY=x\nOTHER=y\n");
  EXPECT_TRUE(contains(unplaced, "no place in secrets.yaml: OFFICE_KEY, OTHER")) << unplaced;
  EXPECT_TRUE(contains(refusal(old_config, "just words\n"), "cannot read the line 'just words'"));
  EXPECT_TRUE(contains(refusal(old_config, "=value\n"), "cannot read the line"));
  EXPECT_TRUE(contains(refusal("other: 1\n", ""), "is not a Manannan configuration"));
  EXPECT_TRUE(contains(refusal("- a\n", ""), "is not a Manannan configuration"));
}
}  // namespace
