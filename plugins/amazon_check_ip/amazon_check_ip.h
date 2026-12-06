//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The amazon_check_ip source: the public IPv4 address from a URL that answers
// with the bare address. Kept for existing set-ups: checkip.amazonaws.com
// serves only RSA certificates, so the root reaches it through a client that
// allows RSA for that connection alone (an external system that forces it).
#pragma once

#include <yaml-cpp/yaml.h>

#include <boost/asio/any_io_executor.hpp>
#include <chrono>
#include <memory>
#include <string>

#include "dannan/http/client.h"
#include "dannan/http/requester.h"
#include "manannan/loggers/logger.h"
#include "manannan/plugin.h"

namespace manannan::check_ip {

struct Settings {
  std::string endpoint = "https://checkip.amazonaws.com/";
  std::chrono::seconds timeout{10};
};

// Its block, source.amazon_check_ip; throws std::runtime_error for a setting
// that cannot be used.
Settings read_settings(const YAML::Node& block);

// Its settings, described.
SettingsSchema schema();

// The connection's client: checkip.amazonaws.com serves only RSA
// certificates, so RSA is allowed for this connection alone (an external
// system that forces it); no more than max_body_bytes of body.
dannan::http::ClientOptions client_options(const Settings& settings);

class AmazonCheckIp final : public SourcePlugin {
 public:
  // `http` answers no more than max_body_bytes of body; every exchange runs
  // on `executor`, and the calls wait for it from the service's thread.
  AmazonCheckIp(Settings settings, dannan::http::Requester& http, boost::asio::any_io_executor executor, std::shared_ptr<loggers::Logger> logger);

  std::string get_value() override;

 private:
  Settings _settings;
  dannan::http::Requester& _http;
  boost::asio::any_io_executor _executor;
  std::shared_ptr<loggers::Logger> _logger;
};

}  // namespace manannan::check_ip
