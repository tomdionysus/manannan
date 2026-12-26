//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "aws_route53.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <initializer_list>
#include <stdexcept>
#include <string>
#include <utility>

#include "manannan/exchange.h"
#include "manannan/version.h"
#include "route53_response.h"

namespace manannan::aws {
namespace {

constexpr std::array<SettingSchema, 7> settings_schema{{
    {"records", SettingKind::list, "records kept: name, hosted_zone_id, and optionally ttl, families and credentials", true, nullptr},
    {"ttl", SettingKind::number, "default TTL in seconds", false, "60"},
    {"families", SettingKind::list, "record types kept by default: ipv4 (A), ipv6 (AAAA) or both", false, "[ipv4]"},
    {"credentials", SettingKind::secret, "access_key_id, secret_access_key and session_token; the AWS_* environment otherwise", false, nullptr},
    {"timeout_seconds", SettingKind::number, "seconds to wait for Route 53", false, "10"},
    {"endpoint", SettingKind::text, "host name, optionally with a port and scheme", false, "route53.amazonaws.com"},
    {"signing_region", SettingKind::text, "SigV4 signing region", false, "us-east-1"},
}};

std::string lowercase(std::string value) {
  std::transform(value.begin(), value.end(), value.begin(), [](unsigned char character) { return static_cast<char>(std::tolower(character)); });
  return value;
}

// Rejects keys that are not recognised, so a misspelt setting fails loudly
// instead of being silently replaced by a default.
void check_keys(const YAML::Node& node, const std::string& where, std::initializer_list<const char*> allowed) {
  for (const auto& entry : node) {
    const auto key = entry.first.as<std::string>();
    if (std::none_of(allowed.begin(), allowed.end(), [&](const char* name) { return key == name; }))
      throw std::runtime_error(where + ": unknown setting '" + key + "'");
  }
}

std::string scalar(const YAML::Node& node, const char* key, const std::string& where, bool required) {
  const auto value = node[key];
  if (!value) {
    if (required) throw std::runtime_error(where + ": '" + key + "' is required");
    return {};
  }
  if (!value.IsScalar()) throw std::runtime_error(where + ": '" + key + "' must be a single value");
  return value.as<std::string>();
}

std::string variable(const dannan::config::Environment& environment, const std::string& name) { return environment.get(name).value_or(""); }

// A value of the form ${NAME} is read from the environment variable NAME.
std::string expand(const dannan::config::Environment& environment, const std::string& value) {
  if (value.size() > 3 && value.starts_with("${") && value.ends_with("}")) return variable(environment, value.substr(2, value.size() - 3));
  return value;
}

// Reads a credentials block. The block-wide one falls back to the standard
// AWS_* environment variables for anything it leaves empty; a per-record block
// is complete in itself, since mixing keys from two identities is never right.
Credentials read_credentials(const YAML::Node& node, const std::string& where, const dannan::config::Environment& environment, bool environment_fallback) {
  Credentials credentials;
  if (node) {
    if (!node.IsMap()) throw std::runtime_error(where + ": 'credentials' must be a mapping");
    check_keys(node, where + " credentials", {"access_key_id", "secret_access_key", "session_token"});
    credentials.access_key_id = expand(environment, scalar(node, "access_key_id", where, false));
    credentials.secret_access_key = Secret(expand(environment, scalar(node, "secret_access_key", where, false)));
    credentials.session_token = Secret(expand(environment, scalar(node, "session_token", where, false)));
  }
  if (environment_fallback) {
    if (credentials.access_key_id.empty()) credentials.access_key_id = variable(environment, "AWS_ACCESS_KEY_ID");
    if (credentials.secret_access_key.empty()) credentials.secret_access_key = Secret(variable(environment, "AWS_SECRET_ACCESS_KEY"));
    if (credentials.session_token.empty()) credentials.session_token = Secret(variable(environment, "AWS_SESSION_TOKEN"));
  }
  return credentials;
}

bool complete(const Credentials& credentials) { return !credentials.access_key_id.empty() && !credentials.secret_access_key.empty(); }

unsigned read_ttl(const YAML::Node& node, unsigned fallback, const std::string& where) {
  const auto value = node["ttl"];
  if (!value) return fallback;
  unsigned ttl = 0;
  try {
    ttl = value.as<unsigned>();
  } catch (const YAML::Exception&) {
    ttl = 0;
  }
  if (ttl == 0 || ttl > 2'147'483'647) throw std::runtime_error(where + ": 'ttl' must be a positive number of seconds");
  return ttl;
}

// "ipv4" and "ipv6", in a list: which record types a record keeps (A, AAAA).
std::vector<AddressFamily> read_families(const YAML::Node& node, const std::vector<AddressFamily>& fallback, const std::string& where) {
  const auto list = node["families"];
  if (!list) return fallback;
  if (!list.IsSequence() || list.size() == 0) throw std::runtime_error(where + ": 'families' must list ipv4, ipv6 or both");
  std::vector<AddressFamily> families;
  for (const auto& item : list) {
    const auto name = item.as<std::string>("");
    const auto family = name == "ipv4" ? AddressFamily::ipv4 : name == "ipv6" ? AddressFamily::ipv6 : AddressFamily{};
    if (family == AddressFamily{}) throw std::runtime_error(where + ": unknown family '" + name + "' (ipv4 or ipv6)");
    if (std::find(families.begin(), families.end(), family) != families.end()) throw std::runtime_error(where + ": family '" + name + "' listed twice");
    families.push_back(family);
  }
  return families;
}

std::string xml_escape(const std::string& value) {
  std::string result;
  for (char character : value) {
    switch (character) {
      case '&':
        result += "&amp;";
        break;
      case '<':
        result += "&lt;";
        break;
      case '>':
        result += "&gt;";
        break;
      case '\"':
        result += "&quot;";
        break;
      case '\'':
        result += "&apos;";
        break;
      default:
        result += character;
    }
  }
  return result;
}  // LCOV_EXCL_LINE

const char* record_type(AddressFamily family) { return family == AddressFamily::ipv6 ? "AAAA" : "A"; }

std::string rrset_path(const Record& record) { return "/2013-04-01/hostedzone/" + record.zone + "/rrset"; }

// A ChangeResourceRecordSets request of one change.
std::string change_payload(const char* action, const std::string& fqdn, const std::string& type, unsigned ttl, const std::vector<std::string>& values) {
  std::string records;
  for (const auto& value : values) records += "<ResourceRecord><Value>" + xml_escape(value) + "</Value></ResourceRecord>";
  return std::string("<?xml version=\"1.0\" encoding=\"UTF-8\"?>") +
         "<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\">"
         "<ChangeBatch><Changes><Change><Action>" +
         action + "</Action><ResourceRecordSet><Name>" + xml_escape(fqdn) + "</Name><Type>" + type + "</Type><TTL>" + std::to_string(ttl) +
         "</TTL><ResourceRecords>" + records + "</ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>";
}

const char* verb_name(dannan::http::Verb method) { return method == dannan::http::Verb::post ? "POST" : "GET"; }

// An entry of 'records' but its credentials: its name, zone, TTL and families.
Record read_entry(const YAML::Node& entry, const std::string& where, unsigned default_ttl, const std::vector<AddressFamily>& default_families) {
  if (!entry.IsMap()) throw std::runtime_error(where + " must be a mapping");
  check_keys(entry, where, {"name", "hosted_zone_id", "ttl", "credentials", "families"});
  Record record;
  record.name = lowercase(scalar(entry, "name", where, true));
  while (record.name.ends_with('.')) record.name.pop_back();
  if (record.name.empty()) throw std::runtime_error(where + ": 'name' is empty");
  record.fqdn = record.name + ".";
  record.zone = scalar(entry, "hosted_zone_id", where, true);
  if (record.zone.starts_with("/hostedzone/")) record.zone.erase(0, 12);
  if (record.zone.empty()) throw std::runtime_error(where + ": 'hosted_zone_id' is empty");
  record.ttl = read_ttl(entry, default_ttl, where);
  record.families = read_families(entry, default_families, where);
  return record;
}

// Where Route 53 is and how it is asked: the endpoint, region and timeout.
Settings read_service(const YAML::Node& block, const std::string& where) {
  Settings settings;
  // The endpoint is a host name, optionally with a port and an http:// or
  // https:// scheme (https when none is given).
  auto host = scalar(block, "endpoint", where, false);
  if (host.empty()) host = settings.host;
  if (host.starts_with("https://")) {
    host.erase(0, 8);
  } else if (host.starts_with("http://")) {
    settings.scheme = "http";
    host.erase(0, 7);
  }
  while (host.ends_with('/')) host.pop_back();
  if (host.empty() || host.find_first_of("/?#@ ") != std::string::npos)
    throw std::runtime_error(where + ": 'endpoint' must be a host name, optionally with a scheme and port");
  settings.host = host;
  settings.region = block["signing_region"].as<std::string>(settings.region);
  const auto timeout = block["timeout_seconds"].as<long>(10);
  if (settings.region.empty() || timeout <= 0) throw std::runtime_error(where + ": signing_region must be set and timeout_seconds must be positive");
  settings.timeout = std::chrono::seconds(timeout);
  return settings;
}

}  // namespace

void check_record(const YAML::Node& entry) {
  if (entry.IsMap() && entry["credentials"]) throw std::runtime_error("record: credentials are set in each node's configuration, not through the store");
  (void)read_entry(entry, "record", 60, {AddressFamily::ipv4});
}

void check_settings(const YAML::Node& block) {
  const std::string where = "settings";
  if (!block.IsMap()) throw std::runtime_error(where + " must be a mapping");
  if (block["credentials"]) throw std::runtime_error(where + ": credentials are set in each node's configuration, not through the store");
  if (block["records"]) throw std::runtime_error(where + ": records are added one by one, each bound to its node");
  check_keys(block, where, {"endpoint", "signing_region", "timeout_seconds", "ttl", "families"});
  // Told here, where a node's own file would fall back to the default.
  (void)scalar(block, "signing_region", where, false);
  if (block["timeout_seconds"] && block["timeout_seconds"].as<long>(0) <= 0)
    throw std::runtime_error(where + ": 'timeout_seconds' must be a positive number of seconds");
  (void)read_service(block, where);
  (void)read_ttl(block, 60, where);
  (void)read_families(block, {AddressFamily::ipv4}, where);
}

Settings read_settings(const YAML::Node& block, const dannan::config::Environment& environment) {
  const std::string where = "registry.aws_route53";
  if (!block.IsMap()) throw std::runtime_error(where + " must be a mapping");
  if (block["hosted_zone_id"] || block["record_name"]) throw std::runtime_error(where + ": set hosted_zone_id and name on each entry in 'records'");
  check_keys(block, where, {"endpoint", "signing_region", "timeout_seconds", "ttl", "credentials", "families", "records"});

  auto settings = read_service(block, where);
  const auto default_ttl = read_ttl(block, 60, where);
  const auto base_credentials = read_credentials(block["credentials"], where, environment, true);
  const auto default_families = read_families(block, {AddressFamily::ipv4}, where);

  const auto records = block["records"];
  if (!records || !records.IsSequence() || records.size() == 0) throw std::runtime_error(where + ": 'records' must list at least one record");
  for (std::size_t index = 0; index < records.size(); ++index) {
    const auto entry = records[index];
    const auto entry_where = where + ".records[" + std::to_string(index) + "]";
    auto record = read_entry(entry, entry_where, default_ttl, default_families);
    if (entry["credentials"]) {
      record.credentials = read_credentials(entry["credentials"], entry_where, environment, false);
      if (!complete(record.credentials)) throw std::runtime_error(entry_where + ": credentials need access_key_id and secret_access_key");
    } else {
      if (!complete(base_credentials))
        throw std::runtime_error(entry_where + " (" + record.name + ") has no credentials: set " + where +
                                 ".credentials, AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or per-record credentials");
      record.credentials = base_credentials;
    }
    if (std::any_of(settings.records.begin(), settings.records.end(), [&](const Record& kept) { return kept.name == record.name; }))
      throw std::runtime_error(where + ": record " + record.name + " is listed twice");
    settings.records.push_back(std::move(record));
  }
  return settings;
}

SettingsSchema schema() { return settings_schema; }

dannan::http::ClientOptions client_options(const Settings&, dannan::listen::TlsTuning tuning, dannan::crypto::Relaxation relaxation,
                                           std::shared_ptr<const dannan::listen::ClientTrust> trust) {
  dannan::http::ClientOptions options;
  options.answer_limit = max_response_bytes;
  options.tls = rsa_external_tls(std::move(tuning), std::move(relaxation));
  options.tls.trust = std::move(trust);
  return options;
}

AwsRoute53::AwsRoute53(Settings settings, dannan::http::Requester& http, boost::asio::any_io_executor executor, const dannan::contract::WallClock& wall,
                       Signing signing, std::shared_ptr<loggers::Logger> logger)
    : _settings(std::move(settings)), _http(http), _executor(std::move(executor)), _wall(wall), _signing(signing), _logger(std::move(logger)) {
  for (const auto& record : _settings.records) _logger->debug("record " + record.name + " in zone " + record.zone + " with TTL " + std::to_string(record.ttl));
}

std::vector<std::string> AwsRoute53::records() const {
  std::vector<std::string> names;
  for (const auto& record : _settings.records) names.push_back(record.name);
  return names;
}  // LCOV_EXCL_LINE

std::string AwsRoute53::get_value(const std::string& name) { return get_address(name, AddressFamily::ipv4); }

void AwsRoute53::set_value(const std::string& name, const std::string& value) { set_address(name, AddressFamily::ipv4, value); }

std::vector<AddressFamily> AwsRoute53::families(const std::string& name) const { return lookup(name).families; }

std::string AwsRoute53::get_address(const std::string& name, AddressFamily family) {
  const auto& record = lookup(name);
  const std::string type = record_type(family);
  _logger->debug("reading " + type + " record " + record.fqdn + " in zone " + record.zone);
  const auto query = "maxitems=1&name=" + url_encode(record.fqdn) + "&type=" + type;
  const auto response = request(record, dannan::http::Verb::get, rrset_path(record), query, "");
  if (const auto value = find_record(response, record.fqdn, type)) {
    _logger->debug(record.name + " " + type + " is registered as " + *value);
    return *value;
  }
  _logger->debug(record.name + " has no " + type + " record");
  return {};
}

void AwsRoute53::set_address(const std::string& name, AddressFamily family, const std::string& value) {
  const auto& record = lookup(name);
  const std::string type = record_type(family);
  _logger->debug("setting " + type + " record " + record.fqdn + " to " + value);
  (void)request(record, dannan::http::Verb::post, rrset_path(record) + "/", "", change_payload("UPSERT", record.fqdn, type, record.ttl, {value}));
  _logger->debug("Route 53 accepted the update for " + record.name);
}

Removal AwsRoute53::remove(const std::string& name, const std::map<AddressFamily, std::string>& maintained) {
  const auto& record = lookup(name);
  bool removed = false;
  bool differs = false;
  std::string answer;
  const auto tell = [&answer](const std::string& line) { answer += (answer.empty() ? "" : "; ") + line; };
  for (const auto family : record.families) {
    const std::string type = record_type(family);
    const auto query = "maxitems=1&name=" + url_encode(record.fqdn) + "&type=" + type;
    const auto read = fetch(record, dannan::http::Verb::get, rrset_path(record), query, "");
    if (read.status == 404 && read.body.find("<Code>NoSuchHostedZone</Code>") != std::string::npos) {
      tell("no hosted zone " + record.zone + ": NoSuchHostedZone");
      continue;
    }
    if (read.status < 200 || read.status >= 300) throw std::runtime_error("Route 53 returned HTTP " + std::to_string(read.status) + ": " + read.body);
    const auto set = find_record_set(read.body, record.fqdn, type);
    if (!set) {
      tell("no " + type + " " + record.fqdn);
      continue;
    }
    std::string held;
    for (const auto& value : set->values) held += " " + value;
    const auto kept = maintained.find(family);
    if (kept == maintained.end() || kept->second.empty() || set->values != std::vector<std::string>{kept->second} || !set->ttl) {
      differs = true;
      tell(type + " " + record.fqdn + " holds" + held + ", left as it is");
      continue;
    }
    (void)request(record, dannan::http::Verb::post, rrset_path(record) + "/", "", change_payload("DELETE", record.fqdn, type, *set->ttl, set->values));
    removed = true;
    tell("deleted " + type + " " + record.fqdn + held);
  }
  _logger->info("removal of " + record.name + " at Route 53: " + answer);
  return {differs ? Removal::Outcome::differs : removed ? Removal::Outcome::removed : Removal::Outcome::absent, answer};
}

const Record& AwsRoute53::lookup(const std::string& name) const {
  for (const auto& record : _settings.records)
    if (record.name == name) return record;
  throw std::runtime_error("unknown record: " + name);
}

std::string AwsRoute53::request(const Record& record, dannan::http::Verb method, const std::string& path, const std::string& query,
                                const std::string& payload) {
  auto answer = fetch(record, method, path, query, payload);
  if (answer.status < 200 || answer.status >= 300) throw std::runtime_error("Route 53 returned HTTP " + std::to_string(answer.status) + ": " + answer.body);
  return std::move(answer.body);
}

AwsRoute53::Answer AwsRoute53::fetch(const Record& record, dannan::http::Verb method, const std::string& path, const std::string& query,
                                     const std::string& payload) {
  const auto base = _settings.scheme + "://" + _settings.host + path;
  _logger->debug(std::string(verb_name(method)) + " " + base);
  const std::chrono::system_clock::time_point now{std::chrono::milliseconds(_wall.unix_ms())};
  const auto signed_request = sign_v4(verb_name(method), _settings.host, path, query, payload, record.credentials, _settings.region, "route53", now, _signing);

  dannan::http::ClientRequest outgoing;
  outgoing.method = method;
  outgoing.url = base + (query.empty() ? "" : "?" + query);
  outgoing.headers.set("Authorization", signed_request.authorization);
  outgoing.headers.set("x-amz-date", signed_request.amz_date);
  outgoing.headers.set("x-amz-content-sha256", signed_request.content_sha256);
  if (!record.credentials.session_token.empty()) outgoing.headers.set("x-amz-security-token", std::string(record.credentials.session_token.reveal()));
  outgoing.headers.set("Content-Type", "application/xml");
  outgoing.headers.set("User-Agent", std::string("Manannan/") + version);
  outgoing.body = payload;

  const auto answer = exchange(_http, _executor, std::move(outgoing), _settings.timeout);
  if (!answer.ok()) throw std::runtime_error("Route 53 request failed: " + answer.message);
  if (answer.value.body.size() > max_response_bytes) throw std::runtime_error("Route 53 answer longer than " + std::to_string(max_response_bytes) + " bytes");
  return {static_cast<unsigned>(answer.value.status), answer.value.body};
}

}  // namespace manannan::aws
