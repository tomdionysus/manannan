//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "cloudflare_trace.h"

#include <array>
#include <stdexcept>
#include <string>
#include <utility>

#include "dannan/listen/connector.h"
#include "manannan/exchange.h"
#include "manannan/version.h"

namespace manannan::trace {
namespace {

constexpr std::array<SettingSchema, 5> settings_schema{{
    {"endpoint", SettingKind::text, "https:// trace URL for the IPv4 address, its chain ECDSA or EdDSA throughout", false, "https://1.1.1.1/cdn-cgi/trace"},
    {"ipv6", SettingKind::toggle, "also read the IPv6 address, for AAAA records", false, "false"},
    {"endpoint_ipv6", SettingKind::text, "https:// trace URL for the IPv6 address", false, "https://[2606:4700:4700::1111]/cdn-cgi/trace"},
    {"ca_file", SettingKind::text, "PEM file of the roots to trust instead of the system's", false, nullptr},
    {"timeout_seconds", SettingKind::number, "seconds to wait for an answer", false, "10"},
}};

}  // namespace

Settings read_settings(const YAML::Node& block) {
  Settings settings;
  if (!block) return settings;
  settings.endpoint = block["endpoint"].as<std::string>(settings.endpoint);
  settings.endpoint_ipv6 = block["endpoint_ipv6"].as<std::string>(settings.endpoint_ipv6);
  settings.ipv6 = block["ipv6"].as<bool>(false);
  settings.ca_file = block["ca_file"].as<std::string>("");
  const auto timeout = block["timeout_seconds"].as<long>(10);
  if (timeout <= 0) throw std::runtime_error("timeout_seconds must be positive");
  settings.timeout = std::chrono::seconds(timeout);
  if (settings.endpoint.rfind("https://", 0) != 0 || settings.endpoint_ipv6.rfind("https://", 0) != 0)
    throw std::runtime_error("endpoint must be an https:// URL");
  return settings;
}

SettingsSchema schema() { return settings_schema; }

dannan::http::ClientOptions client_options(const Settings& settings, dannan::listen::TlsTuning tuning, dannan::crypto::Relaxation relaxation,
                                           std::shared_ptr<const dannan::listen::ClientTrust> trust) {
  dannan::http::ClientOptions options;
  options.answer_limit = max_body_bytes;
  options.tls = ecdsa_external_tls(std::move(tuning), std::move(relaxation));
  options.tls.trust = settings.ca_file.empty() ? std::move(trust) : std::make_shared<const dannan::listen::ClientTrust>(settings.ca_file);
  return options;
}

CloudflareTrace::CloudflareTrace(Settings settings, dannan::http::Requester& http, boost::asio::any_io_executor executor,
                                 std::shared_ptr<loggers::Logger> logger)
    : _settings(std::move(settings)), _http(http), _executor(std::move(executor)), _logger(std::move(logger)) {
  _logger->debug("initialising trace source for " + _settings.endpoint);
}

std::string CloudflareTrace::get_value() { return read(_settings.endpoint, Family::ipv4); }

std::string CloudflareTrace::get_ipv6_value() {
  if (!_settings.ipv6) return {};
  return read(_settings.endpoint_ipv6, Family::ipv6);
}

// The family of the address answered is the family of the connection; the
// default endpoints name their address, so each reaches its own family, and
// parse_body refuses an answer in the other.
std::string CloudflareTrace::read(const std::string& endpoint, Family family) {
  const bool v6 = family == Family::ipv6;
  _logger->debug(std::string("requesting public ") + (v6 ? "IPv6" : "IPv4") + " address from " + endpoint);
  dannan::http::ClientRequest request;
  request.method = dannan::http::Verb::get;
  request.url = endpoint;
  request.headers.set("User-Agent", std::string("Manannan/") + version);
  const auto answer = exchange(_http, _executor, std::move(request), _settings.timeout);
  if (!answer.ok()) throw std::runtime_error("trace request failed: " + answer.message);
  if (answer.value.status != 200) throw std::runtime_error("trace endpoint returned HTTP " + std::to_string(answer.value.status));
  const auto address = parse_body(answer.value.body, family);
  _logger->debug(std::string("external ") + (v6 ? "IPv6 " : "") + "address is " + address);
  return address;
}

}  // namespace manannan::trace
