//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "amazon_check_ip.h"

#include <array>
#include <stdexcept>
#include <string>
#include <utility>

#include "check_ip_body.h"
#include "manannan/exchange.h"
#include "manannan/version.h"

namespace manannan::check_ip {
namespace {

constexpr std::array<SettingSchema, 2> settings_schema{{
    {"endpoint", SettingKind::text, "URL answering with the bare IPv4 address (its service serves only RSA certificates)", false,
     "https://checkip.amazonaws.com/"},
    {"timeout_seconds", SettingKind::number, "seconds to wait for an answer", false, "10"},
}};

}  // namespace

Settings read_settings(const YAML::Node& block) {
  Settings settings;
  if (!block) return settings;
  settings.endpoint = block["endpoint"].as<std::string>(settings.endpoint);
  const auto timeout = block["timeout_seconds"].as<long>(10);
  if (timeout <= 0) throw std::runtime_error("timeout_seconds must be positive");
  settings.timeout = std::chrono::seconds(timeout);
  return settings;
}

SettingsSchema schema() { return settings_schema; }

dannan::http::ClientOptions client_options(const Settings&, dannan::listen::TlsTuning tuning, dannan::crypto::Relaxation relaxation,
                                           std::shared_ptr<const dannan::listen::ClientTrust> trust) {
  dannan::http::ClientOptions options;
  options.answer_limit = max_body_bytes;
  options.tls = rsa_external_tls(std::move(tuning), std::move(relaxation));
  options.tls.trust = std::move(trust);
  return options;
}

AmazonCheckIp::AmazonCheckIp(Settings settings, dannan::http::Requester& http, boost::asio::any_io_executor executor, std::shared_ptr<loggers::Logger> logger)
    : _settings(std::move(settings)), _http(http), _executor(std::move(executor)), _logger(std::move(logger)) {
  _logger->debug("initialising Amazon Check IP source");
}

std::string AmazonCheckIp::get_value() {
  _logger->debug("requesting public IP from " + _settings.endpoint);
  dannan::http::ClientRequest request;
  request.method = dannan::http::Verb::get;
  request.url = _settings.endpoint;
  request.headers.set("User-Agent", std::string("Manannan/") + version);
  const auto answer = exchange(_http, _executor, std::move(request), _settings.timeout);
  if (!answer.ok()) throw std::runtime_error("check IP request failed: " + answer.message);
  if (answer.value.status != 200) throw std::runtime_error("check IP returned HTTP " + std::to_string(answer.value.status));
  const auto address = parse_body(answer.value.body);
  _logger->debug("external address is " + address);
  return address;
}

}  // namespace manannan::check_ip
