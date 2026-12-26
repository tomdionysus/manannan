//
// Manannan - distributed DNS backend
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

#include "dannan/crypto/relaxation.h"
#include "dannan/http/client.h"
#include "dannan/http/requester.h"
#include "dannan/listen/certificates.h"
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

// The relaxation the connection takes (Decision 39); the root reads its
// setting, tls.relaxations.aws.checkip.refuse.
inline constexpr const char* relaxation_name = "aws.checkip";
inline constexpr const char* relaxation_allows = "checkip.amazonaws.com's RSA certificate chain, and X25519 where it offers no hybrid group";

// The connection's client: checkip.amazonaws.com serves only RSA
// certificates, so on top of `tuning` (the Suite's groups and signature
// algorithms, and the logger) its RSA chain and X25519 are taken under
// `relaxation`, for this connection alone (rsa_external_tls); no more than
// max_body_bytes of body.
// `trust` is the roots its chain is checked against: with none, no
// connection is made.
dannan::http::ClientOptions client_options(const Settings& settings, dannan::listen::TlsTuning tuning, dannan::crypto::Relaxation relaxation,
                                           std::shared_ptr<const dannan::listen::ClientTrust> trust);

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
