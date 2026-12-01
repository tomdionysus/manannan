//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include <curl/curl.h>

#include <memory>
#include <stdexcept>
#include <string>

#include "check_ip_body.h"
#include "manannan/plugin.h"
#include "manannan/version.h"
namespace {
// Stops the transfer, by taking nothing, once the body would pass its cap.
std::size_t append_data(char* data, std::size_t size, std::size_t count, void* target) {
  auto& body = *static_cast<std::string*>(target);
  if (body.size() + size * count > manannan::check_ip::max_body_bytes) return 0;
  body.append(data, size * count);
  return size * count;
}
class AmazonCheckIp final : public manannan::SourcePlugin {
 public:
  AmazonCheckIp(const YAML::Node& config, std::shared_ptr<manannan::loggers::Logger> logger)
      : _endpoint(config["endpoint"].as<std::string>("https://checkip.amazonaws.com/")),
        _timeout(config["timeout_seconds"].as<long>(10)),
        _logger(std::move(logger)) {
    if (_timeout <= 0) throw std::runtime_error("timeout_seconds must be positive");
    _logger->debug("initialising Amazon Check IP source");
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) throw std::runtime_error("cannot initialise libcurl");  // LCOV_EXCL_LINE
  }
  ~AmazonCheckIp() override {
    _logger->debug("destroy()");
    curl_global_cleanup();
  }
  std::string get_value() override {
    _logger->debug("get_value()");
    _logger->debug("requesting public IP from " + _endpoint);
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
    if (!curl) throw std::runtime_error("cannot initialise HTTP client");  // LCOV_EXCL_LINE
    std::string response;
    curl_easy_setopt(curl.get(), CURLOPT_URL, _endpoint.c_str());
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, append_data);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT, _timeout);
    curl_easy_setopt(curl.get(), CURLOPT_USERAGENT, _user_agent.c_str());
    const auto result = curl_easy_perform(curl.get());
    long status = 0;
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status);
    if (result != CURLE_OK) throw std::runtime_error(std::string("check IP request failed: ") + curl_easy_strerror(result));
    if (status != 200) throw std::runtime_error("check IP returned HTTP " + std::to_string(status));
    const auto address = manannan::check_ip::parse_body(response);
    _logger->debug("external address is " + address);
    return address;
  }

 private:
  const std::string _user_agent = std::string("Manannan/") + manannan::version;
  std::string _endpoint;
  long _timeout;
  std::shared_ptr<manannan::loggers::Logger> _logger;
};
manannan::Plugin* create(const YAML::Node& config, std::shared_ptr<manannan::loggers::Logger> logger) {
  logger->debug("create()");
  return new AmazonCheckIp(config, std::move(logger));
}
void destroy(manannan::Plugin* plugin) { delete plugin; }
const manannan::SettingSchema settings[] = {
    {"endpoint", manannan::SettingKind::text, "URL answering with the bare IPv4 address (its service serves only RSA certificates)", false,
     "https://checkip.amazonaws.com/"},
    {"timeout_seconds", manannan::SettingKind::number, "seconds to wait for an answer", false, "10"},
};
const manannan::PluginDescriptor descriptor{
    manannan::plugin_abi_version,          manannan::PluginType::source, "amazon_check_ip", "source.amazon_check_ip", create, destroy, settings,
    sizeof(settings) / sizeof(settings[0])};
}  // namespace
extern "C" __attribute__((visibility("default"))) const manannan::PluginDescriptor* manannan_plugin_descriptor() { return &descriptor; }
