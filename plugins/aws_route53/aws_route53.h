//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The aws_route53 registry: A and AAAA records in Route 53 hosted zones,
// read and upserted over Route 53's API with SigV4. Route 53 serves only
// RSA certificates, so the root reaches it through a client that allows RSA
// for that connection alone (an external system that forces it).
#pragma once

#include <yaml-cpp/yaml.h>

#include <boost/asio/any_io_executor.hpp>
#include <chrono>
#include <memory>
#include <string>
#include <vector>

#include "aws_sigv4.h"
#include "dannan/config/config.h"
#include "dannan/contract/time_source.h"
#include "dannan/crypto/relaxation.h"
#include "dannan/http/client.h"
#include "dannan/http/requester.h"
#include "dannan/listen/certificates.h"
#include "manannan/loggers/logger.h"
#include "manannan/plugin.h"

namespace manannan::aws {

struct Record {
  std::string name;  // as reported to the service: lower case, no trailing dot
  std::string fqdn;  // as sent to Route 53: lower case, with trailing dot
  std::string zone;
  unsigned ttl = 60;
  Credentials credentials;
  std::vector<AddressFamily> families;
};

struct Settings {
  std::string scheme = "https";
  std::string host = "route53.amazonaws.com";  // with its port, when it has one
  std::string region = "us-east-1";
  std::chrono::seconds timeout{10};
  std::vector<Record> records;
};

// Its block, registry.aws_route53. A value of the form ${NAME} is read from
// `environment`, which also gives AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY
// and AWS_SESSION_TOKEN for whatever the block-wide credentials leave out.
// Throws std::runtime_error for a setting that cannot be used.
Settings read_settings(const YAML::Node& block, const dannan::config::Environment& environment);

// One entry of 'records', alone, as the admin API adds it: the keys an entry
// takes but credentials, which the store never holds. Throws
// std::runtime_error naming the setting at fault.
void check_record(const YAML::Node& entry);

// The block's shared settings, alone, as the admin API sets them: every key
// but credentials and records, which are not set there. Throws
// std::runtime_error naming the setting at fault.
void check_settings(const YAML::Node& block);

// Its settings, described.
SettingsSchema schema();

// The relaxation the connection takes (Decision 39); the root reads its
// setting, tls.relaxations.aws.route53.refuse.
inline constexpr const char* relaxation_name = "aws.route53";
inline constexpr const char* relaxation_allows = "Route 53's RSA certificate chain, and X25519 where it offers no hybrid group";

// The connection's client: Route 53 serves only RSA certificates, so on top
// of `tuning` (the Suite's groups and signature algorithms, and the logger)
// its RSA chain and X25519 are taken under `relaxation`, for this connection
// alone (rsa_external_tls); no more than max_response_bytes of body.
// `trust` is the roots its chain is checked against: with none, no
// connection is made.
dannan::http::ClientOptions client_options(const Settings& settings, dannan::listen::TlsTuning tuning, dannan::crypto::Relaxation relaxation,
                                           std::shared_ptr<const dannan::listen::ClientTrust> trust);

class AwsRoute53 final : public RegistryPlugin {
 public:
  // `http` reaches Route 53; every exchange runs on `executor`, and the calls
  // wait for it from the service's thread. `wall` dates the signatures, which
  // `signing` computes.
  AwsRoute53(Settings settings, dannan::http::Requester& http, boost::asio::any_io_executor executor, const dannan::contract::WallClock& wall, Signing signing,
             std::shared_ptr<loggers::Logger> logger);

  std::vector<std::string> records() const override;
  std::string get_value(const std::string& name) override;
  void set_value(const std::string& name, const std::string& value) override;
  std::vector<AddressFamily> families(const std::string& name) const override;
  std::string get_address(const std::string& name, AddressFamily family) override;
  void set_address(const std::string& name, AddressFamily family, const std::string& value) override;
  // Per family the record keeps: a set holding exactly the maintained value
  // is deleted as Route 53 holds it (its TTL and value); no set, or no hosted
  // zone, is absent; any other set is left and told. differs if any family
  // differs, else removed if any was deleted, else absent.
  Removal remove(const std::string& name, const std::map<AddressFamily, std::string>& maintained) override;

 private:
  struct Answer {
    unsigned status = 0;
    std::string body;
  };
  const Record& lookup(const std::string& name) const;
  // The exchange whatever its status; request() throws for one not 2xx.
  Answer fetch(const Record& record, dannan::http::Verb method, const std::string& path, const std::string& query, const std::string& payload);
  std::string request(const Record& record, dannan::http::Verb method, const std::string& path, const std::string& query, const std::string& payload);

  Settings _settings;
  dannan::http::Requester& _http;
  boost::asio::any_io_executor _executor;
  const dannan::contract::WallClock& _wall;
  Signing _signing;
  std::shared_ptr<loggers::Logger> _logger;
};

}  // namespace manannan::aws
