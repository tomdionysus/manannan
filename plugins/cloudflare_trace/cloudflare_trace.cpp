//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The public IPv4 address from a trace endpoint (Cloudflare's, reached by
// its address 1.1.1.1 by default, so that no resolver stands between), over HTTPS with no RSA anywhere: the handshake offers only
// ECDSA and EdDSA signatures, and before any of the answer is read the
// verified certificate chain is checked to hold no key or signature but
// ECDSA or EdDSA. A forged answer would be published as the address, so an
// endpoint that does not meet this is refused, never trusted.
#include <curl/curl.h>
#include <openssl/ssl.h>

#include <memory>
#include <optional>
#include <stdexcept>
#include <string>

#include "manannan/plugin.h"
#include "manannan/version.h"
#include "trace_body.h"

namespace {

struct Transfer {
  CURL* curl = nullptr;
  bool checked = false;
  std::optional<std::string> refusal;
  std::string body;
};

// Checks the verified chain before the first byte is taken, then collects
// the body up to its cap. Taking nothing stops the transfer.
std::size_t append_data(char* data, std::size_t size, std::size_t count, void* target) {
  auto& transfer = *static_cast<Transfer*>(target);
  if (!transfer.checked) {
    transfer.checked = true;
    const curl_tlssessioninfo* info = nullptr;
    if (curl_easy_getinfo(transfer.curl, CURLINFO_TLS_SSL_PTR, &info) != CURLE_OK || info == nullptr || info->backend != CURLSSLBACKEND_OPENSSL) {
      transfer.refusal = "libcurl is not using OpenSSL, so the certificate chain cannot be checked";  // LCOV_EXCL_LINE
      return 0;                                                                                       // LCOV_EXCL_LINE
    }
    transfer.refusal = manannan::trace::rsa_in_chain(SSL_get0_verified_chain(static_cast<SSL*>(info->internals)));
    if (transfer.refusal) return 0;
  }
  if (transfer.body.size() + size * count > manannan::trace::max_body_bytes) return 0;
  transfer.body.append(data, size * count);
  return size * count;
}

class CloudflareTrace final : public manannan::SourcePlugin {
 public:
  CloudflareTrace(const YAML::Node& config, std::shared_ptr<manannan::loggers::Logger> logger)
      : _endpoint(config["endpoint"].as<std::string>("https://1.1.1.1/cdn-cgi/trace")),
        _ca_file(config["ca_file"].as<std::string>("")),
        _timeout(config["timeout_seconds"].as<long>(10)),
        _logger(std::move(logger)) {
    if (_timeout <= 0) throw std::runtime_error("timeout_seconds must be positive");
    if (_endpoint.rfind("https://", 0) != 0) throw std::runtime_error("endpoint must be an https:// URL");
    _logger->debug("initialising trace source for " + _endpoint);
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) throw std::runtime_error("cannot initialise libcurl");  // LCOV_EXCL_LINE
  }
  ~CloudflareTrace() override {
    _logger->debug("destroy()");
    curl_global_cleanup();
  }
  std::string get_value() override {
    _logger->debug("get_value()");
    _logger->debug("requesting public IP from " + _endpoint);
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
    if (!curl) throw std::runtime_error("cannot initialise HTTP client");  // LCOV_EXCL_LINE
    Transfer transfer;
    transfer.curl = curl.get();
    curl_easy_setopt(curl.get(), CURLOPT_URL, _endpoint.c_str());
    curl_easy_setopt(curl.get(), CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl.get(), CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4);  // the address wanted is the IPv4 one
    curl_easy_setopt(curl.get(), CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
#if LIBCURL_VERSION_NUM >= 0x080e00
    // The signatures the handshake may use (libcurl 8.14 and later); the chain check below holds without it.
    curl_easy_setopt(curl.get(), CURLOPT_SSL_SIGNATURE_ALGORITHMS, "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ed25519:ed448");
#endif
    if (!_ca_file.empty()) curl_easy_setopt(curl.get(), CURLOPT_CAINFO, _ca_file.c_str());
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, append_data);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &transfer);
    curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT, _timeout);
    curl_easy_setopt(curl.get(), CURLOPT_USERAGENT, _user_agent.c_str());
    const auto result = curl_easy_perform(curl.get());
    if (transfer.refusal) throw std::runtime_error("trace endpoint refused: " + *transfer.refusal);
    if (result != CURLE_OK) throw std::runtime_error(std::string("trace request failed: ") + curl_easy_strerror(result));
    long status = 0;
    curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status);
    if (status != 200) throw std::runtime_error("trace endpoint returned HTTP " + std::to_string(status));
    const auto address = manannan::trace::parse_body(transfer.body);
    _logger->debug("external address is " + address);
    return address;
  }

 private:
  const std::string _user_agent = std::string("Manannan/") + manannan::version;
  std::string _endpoint;
  std::string _ca_file;
  long _timeout;
  std::shared_ptr<manannan::loggers::Logger> _logger;
};

manannan::Plugin* create(const YAML::Node& config, std::shared_ptr<manannan::loggers::Logger> logger) {
  logger->debug("create()");
  return new CloudflareTrace(config, std::move(logger));
}
void destroy(manannan::Plugin* plugin) { delete plugin; }
const manannan::PluginDescriptor descriptor{
    manannan::plugin_abi_version, manannan::PluginType::source, "cloudflare_trace", "source.cloudflare_trace", create, destroy};
}  // namespace
extern "C" __attribute__((visibility("default"))) const manannan::PluginDescriptor* manannan_plugin_descriptor() { return &descriptor; }
