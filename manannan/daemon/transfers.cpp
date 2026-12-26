//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/transfers.h"

#include <algorithm>
#include <map>
#include <optional>
#include <stdexcept>
#include <tuple>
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
// The largest message over TCP, and over UDP without EDNS (RFC 1035 4.2.1).
constexpr std::size_t tcp_message_octets = 65535;
constexpr std::size_t udp_message_octets = 512;

// A key name as rules hold it: lowered, with its final dot; empty for one that is not a name.
std::string normal_key(const std::string& text) {
  const auto name = dns::Name::from_text(text);
  return name ? name->lowered().to_text() : std::string();
}

// The answer's header and question, with `rcode`, and `edns` as its OPT record when given.
std::vector<std::uint8_t> response(const dns::Message& request, std::uint16_t rcode, const dns::Edns* edns) {
  dns::Writer writer;
  writer.header().id = request.header.id;
  writer.header().qr = true;
  writer.header().opcode = request.header.opcode;
  writer.header().rd = request.header.rd;
  writer.header().rcode = static_cast<std::uint8_t>(rcode & 0x0f);
  if (request.questions.size() == 1) writer.add_question(request.questions.front());
  if (edns != nullptr) {
    dns::Edns opt = *edns;
    opt.extended_rcode = static_cast<std::uint8_t>(rcode >> 4);
    writer.add_edns(opt);  // a question and an OPT record without options always fit
  }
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

// An SOA's SERIAL (RFC 1035 3.3.13): the fifth field from its end.
std::uint32_t soa_serial(const dns::Record& soa) {
  const auto& d = soa.rdata;
  const std::size_t at = d.size() - 20;
  return std::uint32_t{d[at]} << 24 | std::uint32_t{d[at + 1]} << 16 | std::uint32_t{d[at + 2]} << 8 | d[at + 3];
}

// The records `before` holds and `after` does not, as `before` orders them;
// each record compared by its owner in any case, type, class, TTL and data.
std::vector<dns::Record> missing_from(const std::vector<dns::Record>& before, const std::vector<dns::Record>& after) {
  using Key = std::tuple<std::string, std::uint16_t, std::uint16_t, std::uint32_t, std::vector<std::uint8_t>>;
  const auto key = [](const dns::Record& r) { return Key{r.name.lowered().to_text(), r.type, r.klass, r.ttl, r.rdata}; };
  std::map<Key, std::size_t> held;
  for (const auto& r : after) ++held[key(r)];
  std::vector<dns::Record> out;
  for (const auto& r : before) {
    auto found = held.find(key(r));
    if (found != held.end() && found->second > 0)
      --found->second;
    else
      out.push_back(r);
  }
  return out;
}

// An AXFR's body: its records without the SOA it starts and ends with.
std::vector<dns::Record> body_of(std::vector<dns::Record> records) {
  if (records.size() < 2) return {};
  records.pop_back();
  records.erase(records.begin());
  return records;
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

Transfers::Transfers(Zones& zones, std::string node, const Sealer& sealer, const dns::TsigMacs& macs, std::uint16_t udp_payload,
                     std::function<void(const std::string&)> warn)
    : _zones(zones), _node(std::move(node)), _sealer(sealer), _macs(macs), _udp_payload(udp_payload), _warn(std::move(warn)) {}

std::optional<std::vector<dns::Record>> Transfers::stored_records(const dns::Name& origin, const ZoneVersion& version, const std::string& view,
                                                                  std::uint64_t now, bool count) {
  Bindings from_store;
  from_store.from_store = true;
  from_store.now_ns = static_cast<std::int64_t>(now) * 1000000000;
  const Snapshot built = build_snapshot(version.registers, from_store, _zones.signing_keys());
  if (count) _unresolved_left_out += built.unresolved.size();
  std::shared_ptr<const dns::Catalog> catalog = built.catalog;
  if (!view.empty()) {
    const auto found = built.views.find(view);
    if (found == built.views.end()) return std::nullopt;
    catalog = found->second.catalog;
  }
  const dns::Zone* zone = catalog->find(origin);
  if (!zone || !(zone->origin().lowered() == origin.lowered())) return std::nullopt;
  return dns::axfr_records(*zone);
}

std::optional<std::vector<dns::Record>> Transfers::incremental(const dns::Zone& zone, const ZoneSettings& settings, const std::vector<dns::Record>& records,
                                                               std::uint32_t behind, const std::string& view, std::uint64_t now) {
  // Only where a serial names the content alone (Decision 109): a signed
  // zone's signatures are not. Bound and expiring sets are, as stored (Decision 121).
  if (!settings.provide_ixfr || settings.dnssec) return std::nullopt;
  // Signed as agreed, while the change that unsigns it waits to be numbered.
  if (std::any_of(records.begin(), records.end(), [](const dns::Record& r) { return r.type == dns::rr_type::rrsig; })) return std::nullopt;
  const std::string origin = zone.origin().to_text();
  const auto head = _zones.served_serial(origin);
  // The catalog answered from is the state served here, and the client's
  // serial is on its chain.
  if (!head || static_cast<std::uint32_t>(*head) != soa_serial(records.front()) || *head < behind) return std::nullopt;
  const auto version = _zones.version(origin, *head - behind);
  if (!version || version->head != *head || !version->fixed || !version->head_fixed) return std::nullopt;
  // The version as this client's view served it: its outside catalog.
  const auto old = stored_records(zone.origin(), *version, view, now, false);
  if (!old) return std::nullopt;
  const auto& before = *old;
  const auto old_body = body_of(before);
  const auto new_body = body_of(records);
  return dns::ixfr_records(records.front(),
                           {dns::IxfrStep{before.front(), missing_from(old_body, new_body), records.front(), missing_from(new_body, old_body)}});
}

std::vector<std::vector<std::uint8_t>> Transfers::handle(std::span<const std::uint8_t> query, std::span<const std::uint8_t> client, bool tcp,
                                                         const dns::Catalog& catalog, const std::string& view, std::uint64_t now) {
  dns::Message request;
  if (dns::parse_message(query, request, dns::ParseLimits{.max_records = max_request_records}) != dns::ParseError::none) {
    // FORMERR to what has a header to answer; nothing to what has not.
    if (query.size() < dns::header_octets) return {};
    request.questions.clear();
    return {response(request, dns::rcode::formerr, nullptr)};
  }
  if (request.header.qr) return {};
  // RFC 6891 7: a request with an OPT record is answered with one.
  std::optional<dns::Edns> edns;
  if (request.edns) edns = dns::Edns{.udp_payload_size = _udp_payload};

  // RFC 8945 5.2, before the access list: a TSIG that cannot be read, or
  // names a key not held, or does not verify, is answered as such.
  const auto checked = check_request(query, _zones, _node, _sealer, now, _macs, Zones::Bound{});  // outside any change
  const auto plain = [&](std::uint16_t rcode) { return response(request, rcode, edns ? &*edns : nullptr); };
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

  // RFC 6891 6.1.3: a version this server does not speak.
  if (request.edns && request.edns->version != 0) return answer(dns::rcode::badvers);
  if (request.questions.size() != 1) return answer(dns::rcode::formerr);
  const auto& question = request.questions.front();
  // An IXFR carries the client's SOA (RFC 1995 3).
  const bool ixfr = question.type == dns::rr_type_ixfr;
  if (ixfr && (request.authorities.size() != 1 || request.authorities.front().type != dns::rr_type::soa || request.authorities.front().rdata.size() < 20))
    return answer(dns::rcode::formerr);
  // A zone this node serves, asked for at its apex (RFC 5936 2.2.1).
  const dns::Zone* zone = catalog.find(question.name);
  if (!zone || !(zone->origin().lowered() == question.name.lowered())) return answer(dns::rcode::notauth);
  const auto settings = _zones.settings(zone->origin().to_text());
  if (!settings) return answer(dns::rcode::notauth);  // LCOV_EXCL_LINE: a zone the catalog serves has its settings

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

  auto records = dns::axfr_records(*zone);
  // A journalled zone whose serial names its content alone: at its served
  // serial, as its registers hold it (Decision 121), without the changes that
  // wait to be numbered. Where that does not build, SERVFAIL: the live catalog
  // differs from what the serial names, so it is never sent under it. A signed
  // zone with no stored signatures is sent as it is answered (Decision 171).
  if (_zones.served_fixed(zone->origin().to_text()))
    if (const auto head = _zones.served_serial(zone->origin().to_text())) {
      std::optional<std::vector<dns::Record>> stored;
      std::string why = "the zone at that serial does not build";
      try {
        if (const auto version = _zones.version(zone->origin().to_text(), *head))
          stored = stored_records(zone->origin(), *version, view, now, true);
        else
          why = "that serial's version is not here";
      } catch (const std::exception& error) {
        why = error.what();
      }
      if (!stored) {
        ++_stored_build_failures;
        if (_warn) _warn("cannot transfer " + zone->origin().to_text() + " at serial " + std::to_string(*head) + ": " + why);
        return answer(dns::rcode::servfail);
      }
      records = std::move(*stored);
    }
  std::optional<dns::TransferSigning> signing;
  if (verified) signing.emplace(dns::TransferSigning{*checked.key, *mac, checked.check.record->mac, now, checked.check.record->fudge});
  // Authoritative: EXPIRE, asked for, is the zone's SOA EXPIRE (RFC 7314 3.1).
  if (edns) {
    if (auto expire = dns::expire_answer(*request.edns, records.front().rdata)) edns->options.push_back(std::move(*expire));
  }
  const dns::Edns* opt = edns ? &*edns : nullptr;
  // Over UDP, the payload both ends allow (RFC 6891 6.2.5), 512 octets without EDNS.
  std::size_t largest = udp_message_octets;
  if (tcp)
    largest = tcp_message_octets;
  else if (request.edns)
    largest = std::clamp<std::size_t>(request.edns->udp_payload_size, udp_message_octets, std::max<std::size_t>(_udp_payload, udp_message_octets));
  if (ixfr) {
    // A client at the zone's serial or past it: the SOA alone (RFC 1995 2).
    const std::uint32_t current = soa_serial(records.front());
    const std::uint32_t behind = current - soa_serial(request.authorities.front());
    if (behind == 0 || behind > 0x80000000u) return dns::transfer_messages(request, {records.front()}, largest, opt, signing ? &*signing : nullptr);
    if (auto changes = incremental(*zone, *settings, records, behind, view, now)) {
      auto messages = dns::transfer_messages(request, *changes, largest, opt, signing ? &*signing : nullptr);
      if (tcp ? !messages.empty() : messages.size() == 1) return messages;
    }
    // Otherwise the whole zone, which RFC 1995 4 allows, over TCP; over UDP
    // the SOA alone, for the client to come again over TCP (RFC 1995 2).
    if (!tcp) records.resize(1);
  }
  auto messages = dns::transfer_messages(request, records, largest, opt, signing ? &*signing : nullptr);
  if (messages.empty()) return answer(dns::rcode::servfail);  // LCOV_EXCL_LINE: a record no message holds; the store bounds a set below it
  return messages;
}

}  // namespace manannan::daemon
