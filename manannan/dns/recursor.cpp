//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/dns/recursor.h"

#include <openssl/rand.h>

#include <algorithm>
#include <array>

#include "manannan/dns/writer.h"

namespace manannan::dns {

struct Recursor::Result {
  std::uint16_t rcode = rcode::noerror;
  std::vector<Record> answers;
  std::optional<Record> soa;
  bool failed = false;
};

struct Recursor::Budget {
  std::size_t queries = 0;
  std::chrono::steady_clock::time_point deadline;
};

namespace {

std::string key_of(const Name& name, std::uint16_t type) { return name.lowered().to_text() + "/" + std::to_string(type); }

std::uint16_t random_id() {
  std::array<std::uint8_t, 2> octets{};
  RAND_bytes(octets.data(), 2);
  return static_cast<std::uint16_t>(octets[0] << 8 | octets[1]);
}

std::uint32_t lowest_ttl(const std::vector<Record>& records, std::uint32_t cap) {
  std::uint32_t ttl = cap;
  for (const auto& r : records) ttl = std::min(ttl, r.ttl);
  return ttl;
}

std::vector<Record> matching(const std::vector<Record>& records, const Name& name, std::uint16_t type, const Name& zone) {
  std::vector<Record> out;
  for (const auto& r : records)
    if (r.name.lowered() == name.lowered() && r.type == type && r.klass == rr_class::in && r.name.is_subdomain_of(zone)) out.push_back(r);
  return out;
}

ServerAddress address_of(const Record& r) { return ServerAddress(r.rdata.begin(), r.rdata.end()); }

std::uint32_t soa_minimum(const std::vector<std::uint8_t>& rdata) {
  if (rdata.size() < 4) return 0;
  const std::size_t at = rdata.size() - 4;
  return std::uint32_t{rdata[at]} << 24 | std::uint32_t{rdata[at + 1]} << 16 | std::uint32_t{rdata[at + 2]} << 8 | rdata[at + 3];
}

}  // namespace

std::vector<ServerAddress> Recursor::root_hints() {
  // IANA's root hints: a to m, IPv4 then IPv6.
  return {{198, 41, 0, 4},    {170, 247, 170, 2}, {192, 33, 4, 12},   {199, 7, 91, 13},  {192, 203, 230, 10}, {192, 5, 5, 241}, {192, 112, 36, 4},
          {198, 97, 190, 53}, {192, 36, 148, 17}, {192, 58, 128, 30}, {193, 0, 14, 129}, {199, 7, 83, 42},    {202, 12, 27, 33}};
}

Recursor::Recursor(std::vector<ServerAddress> roots, Exchange exchange, RecursorLimits limits)
    : _roots(std::move(roots)), _exchange(std::move(exchange)), _limits(limits) {}

std::optional<Recursor::Cached> Recursor::lookup(const Name& name, std::uint16_t type) {
  const std::lock_guard lock(_mutex);
  const auto found = _cache.find(key_of(name, type));
  if (found == _cache.end()) return std::nullopt;
  if (found->second.expires <= std::chrono::steady_clock::now()) {
    _order.erase(found->second.order);
    _cache.erase(found);
    return std::nullopt;
  }
  return found->second;
}

void Recursor::keep(const Name& name, std::uint16_t type, Cached entry, std::uint32_t ttl) {
  if (ttl == 0 || _limits.cache_entries == 0) return;
  const std::lock_guard lock(_mutex);
  const std::string key = key_of(name, type);
  if (const auto found = _cache.find(key); found != _cache.end()) {
    _order.erase(found->second.order);
    _cache.erase(found);
  }
  _order.push_back(key);
  entry.expires = std::chrono::steady_clock::now() + std::chrono::seconds(std::min(ttl, _limits.max_ttl));
  entry.order = std::prev(_order.end());
  _cache[key] = std::move(entry);
  while (_cache.size() > _limits.cache_entries) {
    _cache.erase(_order.front());
    _order.pop_front();
  }
}

std::vector<ServerAddress> Recursor::addresses_of(const Name& host, Budget& budget, std::size_t depth) {
  std::vector<ServerAddress> out;
  for (const std::uint16_t type : {rr_type::a, rr_type::aaaa}) {
    if (const auto cached = lookup(host, type); cached && !cached->negative)
      for (const auto& r : cached->records) out.push_back(address_of(r));
  }
  if (!out.empty() || depth >= _limits.depth) return out;
  const Result result = resolve_name(host, rr_type::a, budget, depth + 1);
  for (const auto& r : result.answers)
    if (r.type == rr_type::a) out.push_back(address_of(r));
  return out;
}

Recursor::Result Recursor::resolve_name(Name name, std::uint16_t type, Budget& budget, std::size_t depth) {
  Result out;
  const auto fail = [&] {
    out.failed = true;
    return out;
  };
  for (std::size_t cnames = 0;; ++cnames) {
    if (cnames > _limits.cnames) return out;  // a chain too long: what it reached
    if (const auto cached = lookup(name, type)) {
      if (cached->negative) {
        out.rcode = cached->rcode;
        out.soa = cached->records.front();
      } else {
        out.answers.insert(out.answers.end(), cached->records.begin(), cached->records.end());
      }
      return out;
    }
    if (type != rr_type::cname) {
      if (const auto cname = lookup(name, rr_type::cname); cname && !cname->negative) {
        out.answers.insert(out.answers.end(), cname->records.begin(), cname->records.end());
        name = *rdata_name(rr_type::cname, cname->records.front().rdata);
        continue;
      }
    }

    // The closest delegation known: an ancestor whose name servers' addresses are cached; else the roots.
    Name zone;
    std::vector<ServerAddress> servers = _roots;
    for (std::optional<Name> at = name; at && !at->is_root(); at = at->parent()) {
      const auto ns = lookup(*at, rr_type::ns);
      if (!ns || ns->negative) continue;
      std::vector<ServerAddress> known;
      for (const auto& r : ns->records)
        for (const std::uint16_t t : {rr_type::a, rr_type::aaaa})
          if (const auto a = lookup(*rdata_name(rr_type::ns, r.rdata), t); a && !a->negative)
            for (const auto& ar : a->records) known.push_back(address_of(ar));
      if (known.empty()) continue;
      zone = *at;
      servers = std::move(known);
      break;
    }

    bool chased = false;
    for (std::size_t referral = 0; referral <= _limits.referrals && !chased; ++referral) {
      bool moved = false;
      for (const auto& server : servers) {
        if (++budget.queries > _limits.queries || std::chrono::steady_clock::now() > budget.deadline) return fail();
        Writer writer;
        writer.header().id = random_id();
        writer.add_question({name, type, rr_class::in});
        writer.add_edns(Edns{.udp_payload_size = 1232});
        const auto query = writer.finish();
        const auto reply = _exchange(server, query);
        if (!reply) continue;
        Message m;
        if (parse_message(*reply, m) != ParseError::none || !m.header.qr || (*reply)[0] != query[0] || (*reply)[1] != query[1] || m.questions.size() != 1 ||
            !(m.questions.front().name.lowered() == name.lowered()) || m.questions.front().type != type)
          continue;
        const auto code = full_rcode(m);
        if (code != rcode::noerror && code != rcode::nxdomain) continue;  // SERVFAIL, REFUSED: the next server
        // The answer, or a CNAME to follow, within the zone asked.
        if (const auto rrset = matching(m.answers, name, type, zone); !rrset.empty()) {
          keep(name, type, Cached{rrset}, lowest_ttl(rrset, _limits.max_ttl));
          out.answers.insert(out.answers.end(), rrset.begin(), rrset.end());
          return out;
        }
        if (const auto cname = matching(m.answers, name, rr_type::cname, zone); !cname.empty() && type != rr_type::cname) {
          keep(name, rr_type::cname, Cached{{cname.front()}}, cname.front().ttl);
          out.answers.push_back(cname.front());
          name = *rdata_name(rr_type::cname, cname.front().rdata);
          chased = true;
          break;
        }
        // A denial from the zone itself: NXDOMAIN, or no data of the type.
        if (m.header.aa) {
          const auto soa =
              std::find_if(m.authorities.begin(), m.authorities.end(), [&](const Record& r) { return r.type == rr_type::soa && r.name.is_subdomain_of(zone); });
          out.rcode = code;
          if (soa != m.authorities.end()) {
            out.soa = *soa;
            // Kept for the negative TTL: the lower of the SOA's TTL and its MINIMUM (RFC 2308 5).
            keep(name, type, Cached{{*soa}, code, true}, std::min(soa->ttl, soa_minimum(soa->rdata)));
          }
          return out;
        }
        // A referral: name servers for a zone below this one and above the name, their glue within this one.
        std::optional<Name> child;
        std::vector<Record> ns;
        for (const auto& r : m.authorities)
          if (r.type == rr_type::ns && r.name.is_subdomain_of(zone) && !(r.name.lowered() == zone.lowered()) && name.is_subdomain_of(r.name)) {
            if (!child) child = r.name;
            if (r.name.lowered() == child->lowered()) ns.push_back(r);
          }
        if (!child) continue;  // lame, or nothing of use: the next server
        keep(*child, rr_type::ns, Cached{ns}, lowest_ttl(ns, _limits.max_ttl));
        std::vector<ServerAddress> next;
        for (const auto& n : ns) {
          const Name target = *rdata_name(rr_type::ns, n.rdata);
          for (const std::uint16_t t : {rr_type::a, rr_type::aaaa}) {
            const auto glue = matching(m.additionals, target, t, zone);
            if (glue.empty()) continue;
            keep(target, t, Cached{glue}, lowest_ttl(glue, _limits.max_ttl));
            for (const auto& g : glue) next.push_back(address_of(g));
          }
        }
        // No glue: the name servers' own addresses, a few of them, resolved in turn.
        for (std::size_t i = 0; next.empty() && i < ns.size() && i < 3; ++i) {
          const auto found = addresses_of(*rdata_name(rr_type::ns, ns[i].rdata), budget, depth);
          next.insert(next.end(), found.begin(), found.end());
        }
        if (next.empty()) return fail();
        zone = *child;
        servers = std::move(next);
        moved = true;
        break;
      }
      if (!moved && !chased) return fail();  // no server answered usefully
    }
    if (!chased) return fail();  // too many referrals
  }
}

std::vector<std::uint8_t> Recursor::resolve(std::span<const std::uint8_t> query) {
  Message m;
  if (parse_message(query, m, ParseLimits{.max_records = 16}) != ParseError::none || m.questions.size() != 1 || m.header.qr) return {};
  Budget budget{0, std::chrono::steady_clock::now() + _limits.time};
  const Question& question = m.questions.front();
  Result result;
  if (question.klass == rr_class::in)
    result = resolve_name(question.name, question.type, budget, 0);
  else
    result.rcode = rcode::refused;
  Writer writer;
  writer.header().id = m.header.id;
  writer.header().qr = true;
  writer.header().rd = m.header.rd;
  writer.header().ra = true;
  writer.header().rcode = static_cast<std::uint8_t>((result.failed ? rcode::servfail : result.rcode) & 0x0f);
  writer.add_question(question);
  if (!result.failed) {
    for (const auto& r : result.answers) writer.add_record(Writer::Section::answer, r);
    if (result.soa) writer.add_record(Writer::Section::authority, *result.soa);
  }
  if (m.edns) writer.add_edns(Edns{.udp_payload_size = 1232});
  return writer.finish();
}

}  // namespace manannan::dns
