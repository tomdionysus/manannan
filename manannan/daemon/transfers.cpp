//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/transfers.h"

#include <optional>
#include <stdexcept>
#include <utility>

#include "manannan/daemon/dns_server.h"
#include "manannan/daemon/updates.h"
#include "manannan/dns/message.h"
#include "manannan/dns/transfer.h"
#include "manannan/dns/writer.h"

namespace manannan::daemon {

namespace {

// The most records a transfer request is read with: its question, an OPT and a TSIG.
constexpr std::size_t max_request_records = 8;
// The largest message over TCP, and over UDP before EDNS (RFC 1035 4.2.1).
constexpr std::size_t tcp_message_octets = 65535;
constexpr std::size_t udp_message_octets = 512;

// A key name as rules hold it: lowered, with its final dot; empty for one that is not a name.
std::string normal_key(const std::string& text) {
  const auto name = dns::Name::from_text(text);
  return name ? name->lowered().to_text() : std::string();
}

// The answer's header and question, with `rcode`.
std::vector<std::uint8_t> response(const dns::Message& request, std::uint16_t rcode) {
  dns::Writer writer;
  writer.header().id = request.header.id;
  writer.header().qr = true;
  writer.header().opcode = request.header.opcode;
  writer.header().rd = request.header.rd;
  writer.header().rcode = static_cast<std::uint8_t>(rcode & 0x0f);
  if (request.questions.size() == 1) writer.add_question(request.questions.front());
  return writer.finish();
}

// Whether a client at `client` signed by `key` is one of the zone's NOTIFY
// targets: at its address, with its key when it has one.
bool notify_target(const std::vector<NotifyTarget>& targets, std::span<const std::uint8_t> client, const std::string& key) {
  for (const auto& target : targets) {
    try {
      const auto [host, port] = parse_listen(target.address);
      const bool v6 = host.find(':') != std::string::npos;
      if (!parse_network(host + (v6 ? "/128" : "/32")).contains(client)) continue;
    } catch (const std::invalid_argument&) {
      continue;  // the admin API refuses such a target; one written before it is not a match
    }
    if (target.key.empty() || normal_key(target.key) == key) return true;
  }
  return false;
}

}  // namespace

bool acl_rule_matches(const AclRule& rule, std::span<const std::uint8_t> client, const std::string& key) {
  if (!rule.networks.empty()) {
    bool found = false;
    for (const auto& text : rule.networks) {
      try {
        found = found || parse_network(text).contains(client);
      } catch (const std::invalid_argument&) {
        // the admin API refuses such a network; one written before it matches nothing
      }
    }
    if (!found) return false;
  }
  if (!rule.keys.empty()) {
    if (key.empty()) return false;
    bool found = false;
    for (const auto& text : rule.keys) found = found || normal_key(text) == key;
    if (!found) return false;
  }
  return true;
}

Transfers::Transfers(Zones& zones, std::string node, const Sealer& sealer, const dns::TsigMacs& macs)
    : _zones(zones), _node(std::move(node)), _sealer(sealer), _macs(macs) {}

std::vector<std::vector<std::uint8_t>> Transfers::handle(std::span<const std::uint8_t> query, std::span<const std::uint8_t> client, bool tcp,
                                                         const dns::Catalog& catalog, const std::string& view, std::uint64_t now) {
  (void)view;
  dns::Message request;
  if (dns::parse_message(query, request, dns::ParseLimits{.max_records = max_request_records}) != dns::ParseError::none) {
    // FORMERR to what has a header to answer; nothing to what has not.
    if (query.size() < dns::header_octets) return {};
    request.questions.clear();
    return {response(request, dns::rcode::formerr)};
  }
  if (request.header.qr) return {};

  // RFC 8945 5.2, before the access list: a TSIG that cannot be read, or
  // names a key not held, or does not verify, is answered as such.
  const auto checked = check_request(query, _zones, _node, _sealer, now, _macs);
  const auto plain = [&](std::uint16_t rcode) { return response(request, rcode); };
  if (checked.check.outcome == dns::TsigCheck::Outcome::malformed || checked.check.outcome == dns::TsigCheck::Outcome::refused)
    return {tsig_failure_answer(checked, plain, now, _macs)};
  const bool verified = checked.check.outcome == dns::TsigCheck::Outcome::verified;
  const std::string key = verified ? checked.key->name.lowered().to_text() : std::string();
  const dannan::crypto::Mac* mac = verified ? _macs.find(checked.key->algorithm) : nullptr;
  // A one-message answer, signed under a verified request's key.
  const auto answer = [&](std::uint16_t rcode) -> std::vector<std::vector<std::uint8_t>> {
    if (!verified) return {plain(rcode)};
    return {dns::append_tsig(plain(rcode), *checked.key, *mac, now, checked.check.record->fudge, checked.check.record->mac)};
  };

  if (request.questions.size() != 1) return answer(dns::rcode::formerr);
  const auto& question = request.questions.front();
  // A zone this node serves, asked for at its apex (RFC 5936 2.2.1).
  const dns::Zone* zone = catalog.find(question.name);
  if (!zone || !(zone->origin().lowered() == question.name.lowered())) return answer(dns::rcode::notauth);
  const auto settings = _zones.settings(zone->origin().to_text());
  if (!settings) return answer(dns::rcode::notauth);

  // The first rule that matches decides; then the NOTIFY targets, when
  // transfer_from_notify lets them in; else REFUSED (Decision 108).
  std::optional<bool> allowed;
  for (const auto& rule : settings->acl) {
    if (rule.action != "transfer" || !acl_rule_matches(rule, client, key)) continue;
    allowed = !rule.deny;
    break;
  }
  if (!allowed && settings->transfer_from_notify && notify_target(settings->notify, client, key)) allowed = true;
  if (!allowed || !*allowed) return answer(dns::rcode::refused);

  // IXFR over UDP: the SOA alone, for the client to come again over TCP
  // (RFC 1995 2); over TCP the whole zone, which RFC 1995 4 allows.
  auto records = dns::axfr_records(*zone);
  if (!tcp) records.resize(1);
  std::optional<dns::TransferSigning> signing;
  if (verified) signing.emplace(dns::TransferSigning{*checked.key, *mac, checked.check.record->mac, now, checked.check.record->fudge});
  auto messages = dns::transfer_messages(request, records, tcp ? tcp_message_octets : udp_message_octets, signing ? &*signing : nullptr);
  if (messages.empty()) return answer(dns::rcode::servfail);  // a record no message holds
  return messages;
}

}  // namespace manannan::daemon
