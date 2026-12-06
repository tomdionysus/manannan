//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The cloudflare_trace source: the public address from a trace endpoint
// (Cloudflare's, reached by its address 1.1.1.1 by default, so that no
// resolver stands between). A forged answer would be published as the
// address, so the root reaches it through a client that refuses RSA anywhere
// in the chain (Dannan's ClientTls default) and trusts the roots ca_file
// names, when it names any.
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
#include "trace_body.h"

namespace manannan::trace {

struct Settings {
  std::string endpoint = "https://1.1.1.1/cdn-cgi/trace";
  std::string endpoint_ipv6 = "https://[2606:4700:4700::1111]/cdn-cgi/trace";
  bool ipv6 = false;
  std::string ca_file;  // empty: the system's roots
  std::chrono::seconds timeout{10};
};

// Its block, source.cloudflare_trace; throws std::runtime_error for a
// setting that cannot be used.
Settings read_settings(const YAML::Node& block);

// Its settings, described.
SettingsSchema schema();

// The connection's client: RSA anywhere in the chain refused (ClientTls's
// default), the roots ca_file names trusted when it names any, and no more
// than max_body_bytes of body.
dannan::http::ClientOptions client_options(const Settings& settings);

class CloudflareTrace final : public SourcePlugin {
 public:
  // `http` is a client made with client_options(settings); every exchange runs on `executor`, and the calls wait for it
  // from the service's thread.
  CloudflareTrace(Settings settings, dannan::http::Requester& http, boost::asio::any_io_executor executor, std::shared_ptr<loggers::Logger> logger);

  std::string get_value() override;
  std::string get_ipv6_value() override;

 private:
  std::string read(const std::string& endpoint, Family family);

  Settings _settings;
  dannan::http::Requester& _http;
  boost::asio::any_io_executor _executor;
  std::shared_ptr<loggers::Logger> _logger;
};

}  // namespace manannan::trace
