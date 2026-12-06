//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/dns/recursor.h"

#include <algorithm>
#include <array>

#include "manannan/dns/dnssec.h"
#include "manannan/dns/validator.h"
#include "manannan/dns/writer.h"

namespace manannan::dns {

struct Recursor::Result {
  std::uint16_t rcode = rcode::noerror;
  std::vector<Record> answers;
  std::optional<Record> soa;
  bool failed = false;
  // For validation: each RRset answered, with its RRSIGs and the zone that
  // answered it; and a denial's NSEC or NSEC3 records, with their zone.
  struct Piece {
    std::vector<Record> records;
    std::vector<Record> rrsigs;
    Name zone;
    std::vector<Record> proof{};  // for a wildcard expansion: the name's own nonexistence
  };
  std::vector<Piece> pieces;
  std::vector<Record> denial;
  Name denial_zone;
};

struct Recursor::Budget {
  std::size_t queries = 0;
  std::chrono::steady_clock::time_point deadline;
};

namespace {

std::string key_of(const Name& name, std::uint16_t type) { return name.lowered().to_text() + "/" + std::to_string(type); }

std::uint16_t random_id(dannan::crypto::Entropy& entropy) {
  std::array<std::uint8_t, 2> octets{};
  entropy.fill(octets);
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
}  // LCOV_EXCL_LINE

ServerAddress address_of(const Record& r) { return ServerAddress(r.rdata.begin(), r.rdata.end()); }

// The RRSIGs in a section over `name`'s RRset of `type`.
std::vector<Record> sigs_for(const std::vector<Record>& records, const Name& name, std::uint16_t type) {
  std::vector<Record> out;
  for (const auto& r : records)
    if (r.type == rr_type::rrsig && r.name.lowered() == name.lowered() && r.rdata.size() >= 2 && (std::uint16_t{r.rdata[0]} << 8 | r.rdata[1]) == type)
      out.push_back(r);
  return out;
}  // LCOV_EXCL_LINE

// A denial's proof from an authority section: its NSEC and NSEC3 records and
// every RRSIG beside them, within the zone.
std::vector<Record> denial_of(const std::vector<Record>& authority, const Name& zone) {
  std::vector<Record> out;
  for (const auto& r : authority)
    if ((r.type == rr_type::nsec || r.type == rr_type::nsec3 || r.type == rr_type::rrsig) && r.name.is_subdomain_of(zone)) out.push_back(r);
  return out;
}  // LCOV_EXCL_LINE

// Whether an NSEC or NSEC3 type bitmap (RFC 4034 4.1.2) holds `type`.
bool bitmap_has(std::span<const std::uint8_t> bitmap, std::uint16_t type) {
  std::size_t at = 0;
  while (at + 2 <= bitmap.size()) {
    const std::uint8_t window = bitmap[at];
    const std::size_t length = bitmap[at + 1];
    if (at + 2 + length > bitmap.size()) return false;
    if (window == type >> 8) {
      const std::size_t octet = (type & 0xff) / 8;
      return octet < length && (bitmap[at + 2 + octet] & (0x80 >> (type & 7))) != 0;
    }
    at += 2 + length;
  }
  return false;
}

std::uint32_t soa_minimum(const std::vector<std::uint8_t>& rdata) {
  if (rdata.size() < 4) return 0;
  const std::size_t at = rdata.size() - 4;
  return std::uint32_t{rdata[at]} << 24 | std::uint32_t{rdata[at + 1]} << 16 | std::uint32_t{rdata[at + 2]} << 8 | rdata[at + 3];
}

}  // namespace

std::vector<ServerAddress> Recursor::root_hints() {
  // IANA's root hints: a to m, IPv4.
  return {{198, 41, 0, 4},    {170, 247, 170, 2}, {192, 33, 4, 12},   {199, 7, 91, 13},  {192, 203, 230, 10}, {192, 5, 5, 241}, {192, 112, 36, 4},
          {198, 97, 190, 53}, {192, 36, 148, 17}, {192, 58, 128, 30}, {193, 0, 14, 129}, {199, 7, 83, 42},    {202, 12, 27, 33}};
}

Recursor::Recursor(std::vector<ServerAddress> roots, Exchange exchange, ValidatorPorts crypto, dannan::crypto::Entropy& entropy,
                   const dannan::contract::TimeSource& time, const dannan::contract::WallClock& wall, RecursorLimits limits)
    : _roots(std::move(roots)),
      _exchange(std::move(exchange)),
      _crypto(crypto),
      _entropy(entropy),
      _time(time),
      _wall(wall),
      _limits(limits),
      _anchors(root_trust_anchors()) {}

std::uint32_t Recursor::unix_now() const { return static_cast<std::uint32_t>(_wall.unix_ms() / 1000); }

void Recursor::trust(std::vector<std::vector<std::uint8_t>> anchors) { _anchors = std::move(anchors); }

std::optional<Recursor::Cached> Recursor::lookup(const Name& name, std::uint16_t type) {
  const std::lock_guard lock(_mutex);
  const auto found = _cache.find(key_of(name, type));
  if (found == _cache.end()) return std::nullopt;
  if (found->second.expires <= _time.now()) {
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
  entry.expires = _time.now() + std::chrono::seconds(std::min(ttl, _limits.max_ttl));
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
        if (!cached->records.empty()) out.soa = cached->records.front();
        out.denial = cached->denial;
        out.denial_zone = cached->zone;
      } else {
        out.answers.insert(out.answers.end(), cached->records.begin(), cached->records.end());
        out.pieces.push_back({cached->records, cached->rrsigs, cached->zone, cached->denial});
      }
      return out;
    }
    if (type != rr_type::cname) {
      if (const auto cname = lookup(name, rr_type::cname); cname && !cname->negative) {
        out.answers.insert(out.answers.end(), cname->records.begin(), cname->records.end());
        out.pieces.push_back({cname->records, cname->rrsigs, cname->zone, cname->denial});
        name = *rdata_name(rr_type::cname, cname->records.front().rdata);
        continue;
      }
    }

    // The closest delegation known: an ancestor whose name servers' addresses are cached; else the roots.
    // A DS is the parent's to answer (RFC 4035 4.2): its search starts above the name.
    Name zone;
    std::vector<ServerAddress> servers = _roots;
    for (std::optional<Name> at = type == rr_type::ds ? name.parent() : std::optional<Name>(name); at && !at->is_root(); at = at->parent()) {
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
        if (++budget.queries > _limits.queries || _time.now() > budget.deadline) return fail();
        Writer writer;
        writer.header().id = random_id(_entropy);
        writer.add_question({name, type, rr_class::in});
        writer.add_edns(Edns{.udp_payload_size = 1232, .dnssec_ok = _limits.validate});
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
          const auto rrsigs = sigs_for(m.answers, name, type);
          const auto proof = denial_of(m.authorities, zone);  // a wildcard expansion's (RFC 4035 3.1.3.3)
          keep(name, type, Cached{rrset, 0, false, rrsigs, proof, zone}, lowest_ttl(rrset, _limits.max_ttl));
          out.answers.insert(out.answers.end(), rrset.begin(), rrset.end());
          out.pieces.push_back({rrset, rrsigs, zone, proof});
          return out;
        }
        if (const auto cname = matching(m.answers, name, rr_type::cname, zone); !cname.empty() && type != rr_type::cname) {
          const auto rrsigs = sigs_for(m.answers, name, rr_type::cname);
          const auto proof = denial_of(m.authorities, zone);
          keep(name, rr_type::cname, Cached{{cname.front()}, 0, false, rrsigs, proof, zone}, cname.front().ttl);
          out.answers.push_back(cname.front());
          out.pieces.push_back({{cname.front()}, rrsigs, zone, proof});
          name = *rdata_name(rr_type::cname, cname.front().rdata);
          chased = true;
          break;
        }
        // A denial from the zone itself: NXDOMAIN, or no data of the type.
        if (m.header.aa) {
          const auto soa =
              std::find_if(m.authorities.begin(), m.authorities.end(), [&](const Record& r) { return r.type == rr_type::soa && r.name.is_subdomain_of(zone); });
          out.rcode = code;
          out.denial = denial_of(m.authorities, zone);
          out.denial_zone = zone;
          if (soa != m.authorities.end()) {
            out.soa = *soa;
            // Kept for the negative TTL: the lower of the SOA's TTL and its MINIMUM (RFC 2308 5).
            keep(name, type, Cached{{*soa}, code, true, {}, out.denial, zone}, std::min(soa->ttl, soa_minimum(soa->rdata)));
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
        // The referral's DS and its RRSIGs, or the proof that there is none (RFC 4035 3.1.4), kept for validation.
        if (const auto ds = matching(m.authorities, *child, rr_type::ds, zone); !ds.empty())
          keep(*child, rr_type::ds, Cached{ds, 0, false, sigs_for(m.authorities, *child, rr_type::ds), {}, zone}, lowest_ttl(ds, _limits.max_ttl));
        else if (const auto proof = denial_of(m.authorities, zone); !proof.empty())
          keep(*child, rr_type::ds, Cached{{}, rcode::noerror, true, {}, proof, zone}, lowest_ttl(proof, _limits.max_ttl));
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
  Budget budget{0, _time.now() + _limits.time};
  const Question& question = m.questions.front();
  Result result;
  if (question.klass == rr_class::in)
    result = resolve_name(question.name, question.type, budget, 0);
  else
    result.rcode = rcode::refused;

  // Validation (RFC 4035 5): each RRset answered, and a denial's proof. Bogus
  // anywhere is SERVFAIL; insecure anywhere is answered plainly; all secure is AD.
  bool authentic = false;
  if (_limits.validate && !result.failed && question.klass == rr_class::in) {
    Security security = Security::secure;
    const auto combine = [&](Security s) {
      if (s == Security::bogus || security == Security::bogus)
        security = Security::bogus;
      else if (s == Security::insecure)
        security = Security::insecure;
    };
    for (const auto& piece : result.pieces) {
      const Security s = check_rrset(piece.records, piece.rrsigs, piece.zone, budget, 0);
      combine(s);
      if (s != Security::secure) continue;
      // A wildcard expansion, signed with fewer labels than its owner: the
      // owner itself must be proven not to exist (RFC 4035 5.3.4, RFC 5155 8.8).
      const Name& owner = piece.records.front().name;
      std::uint8_t labels = rrsig_labels(owner);
      for (const auto& r : piece.rrsigs)
        if (const auto rrsig = parse_rrsig(r.rdata)) labels = std::min(labels, rrsig->labels);
      if (labels < rrsig_labels(owner)) combine(check_denial(owner, piece.records.front().type, rcode::nxdomain, piece.proof, piece.zone, budget, 0, labels));
    }
    if (result.pieces.empty() || result.pieces.back().records.front().type == rr_type::cname) {
      // A denial, for the last name of any chain.
      Name last = question.name;
      if (!result.pieces.empty()) last = *rdata_name(rr_type::cname, result.pieces.back().records.front().rdata);
      if (result.rcode == rcode::noerror || result.rcode == rcode::nxdomain)
        combine(check_denial(last, question.type, result.rcode, result.denial, result.denial_zone, budget, 0));
    }
    if (security == Security::bogus) result.failed = true;
    authentic = security == Security::secure;
  }

  const bool dnssec_ok = m.edns && m.edns->dnssec_ok;
  Writer writer;
  writer.header().id = m.header.id;
  writer.header().qr = true;
  writer.header().rd = m.header.rd;
  writer.header().ra = true;
  writer.header().ad = authentic && (dnssec_ok || m.header.ad);  // RFC 6840 5.8
  writer.header().cd = m.header.cd;
  writer.header().rcode = static_cast<std::uint8_t>((result.failed ? rcode::servfail : result.rcode) & 0x0f);
  writer.add_question(question);
  if (!result.failed) {
    for (const auto& piece : result.pieces) {
      for (const auto& r : piece.records) writer.add_record(Writer::Section::answer, r);
      if (dnssec_ok)
        for (const auto& r : piece.rrsigs) writer.add_record(Writer::Section::answer, r);
    }
    if (dnssec_ok)
      for (const auto& piece : result.pieces)
        for (const auto& r : piece.proof) writer.add_record(Writer::Section::authority, r);
    if (result.pieces.empty())
      for (const auto& r : result.answers) writer.add_record(Writer::Section::answer, r);
    if (result.soa) writer.add_record(Writer::Section::authority, *result.soa);
    if (dnssec_ok)
      for (const auto& r : result.denial) writer.add_record(Writer::Section::authority, r);
  }
  if (m.edns) writer.add_edns(Edns{.udp_payload_size = 1232, .dnssec_ok = dnssec_ok});
  return writer.finish();
}

Recursor::Keys Recursor::keys_for(const Name& zone, Budget& budget, std::size_t depth) {
  const std::string key = zone.lowered().to_text();
  {
    const std::lock_guard lock(_mutex);
    if (const auto found = _keys.find(key); found != _keys.end() && found->second.second > _time.now()) return found->second.first;
  }
  Keys keys;
  const auto done = [&](Keys k) {
    const std::lock_guard lock(_mutex);
    _keys[key] = {k, _time.now() + std::chrono::hours(1)};
    return k;
  };
  if (depth > 32) return keys;  // bogus: deeper than any name
  const auto now = unix_now();

  // The DS that names the zone's keys: the trust anchors at the root, else the parent's, validated by the parent's keys.
  std::vector<std::vector<std::uint8_t>> ds;
  if (zone.is_root()) {
    ds = _anchors;
  } else {
    const Result from_parent = resolve_name(zone, rr_type::ds, budget, depth + 1);
    if (from_parent.failed) return keys;  // the chain cannot be built: bogus
    if (from_parent.pieces.empty()) {
      // No DS: the parent must prove there is none, and then the zone is insecure (RFC 4035 5.2).
      const Keys parent = keys_for(from_parent.denial_zone, budget, depth + 1);
      if (parent.security != Security::secure) return done(parent);
      const auto proven = check_denial(zone, rr_type::ds, rcode::noerror, from_parent.denial, from_parent.denial_zone, budget, depth + 1);
      keys.security = proven == Security::bogus ? Security::bogus : Security::insecure;
      return done(keys);
    }
    const auto& piece = from_parent.pieces.back();
    const Keys parent = keys_for(piece.zone, budget, depth + 1);
    if (parent.security != Security::secure) return done(parent);
    if (!rrset_verifies(piece.records, piece.rrsigs, parent.dnskeys, piece.zone, now, _crypto)) return done(keys);  // bogus
    for (const auto& r : piece.records) ds.push_back(r.rdata);
  }
  // A DS set of nothing this validator speaks: the zone is insecure (RFC 4035 5.2).
  std::vector<std::vector<std::uint8_t>> usable;
  for (const auto& d : ds)
    if (d.size() > 4 && validator_supports(d[2]) && validator_supports_digest(d[3])) usable.push_back(d);
  if (usable.empty()) {
    keys.security = Security::insecure;
    return done(keys);
  }
  // The zone's DNSKEY set, signed by a key a DS names.
  const Result dnskey = resolve_name(zone, rr_type::dnskey, budget, depth + 1);
  if (dnskey.failed || dnskey.pieces.empty()) return done(keys);
  const auto& set = dnskey.pieces.back();
  std::vector<std::vector<std::uint8_t>> entry;
  std::vector<std::vector<std::uint8_t>> all;
  for (const auto& r : set.records) {
    all.push_back(r.rdata);
    for (const auto& d : usable)
      if (ds_matches(zone, r.rdata, d, _crypto)) entry.push_back(r.rdata);
  }
  if (entry.empty() || !rrset_verifies(set.records, set.rrsigs, entry, zone, now, _crypto)) return done(keys);  // bogus
  keys.security = Security::secure;
  keys.dnskeys = std::move(all);
  return done(keys);
}

Recursor::Security Recursor::check_rrset(const std::vector<Record>& records, const std::vector<Record>& rrsigs, const Name& zone, Budget& budget,
                                         std::size_t depth) {
  // The signer is the zone that answered; its keys decide.
  const Keys keys = keys_for(zone, budget, depth);
  if (keys.security != Security::secure) return keys.security;
  return rrset_verifies(records, rrsigs, keys.dnskeys, zone, unix_now(), _crypto) ? Security::secure : Security::bogus;
}

Recursor::Security Recursor::check_denial(const Name& name, std::uint16_t type, std::uint16_t rcode, const std::vector<Record>& denial, const Name& zone,
                                          Budget& budget, std::size_t depth, std::uint8_t wildcard_labels) {
  const Keys keys = keys_for(zone, budget, depth);
  if (keys.security != Security::secure) return keys.security;
  // Each NSEC or NSEC3 counted only when its own RRSIG verifies.
  const auto now = unix_now();
  std::vector<Record> nsecs;
  std::vector<Record> nsec3s;
  for (const auto& r : denial) {
    if (r.type != rr_type::nsec && r.type != rr_type::nsec3) continue;
    if (!rrset_verifies({r}, sigs_for(denial, r.name, r.type), keys.dnskeys, zone, now, _crypto)) continue;
    (r.type == rr_type::nsec ? nsecs : nsec3s).push_back(r);
  }
  if (!nsecs.empty()) {
    for (const auto& n : nsecs) {
      // The next owner name, uncompressed (RFC 4034 4.1.1), read label by label.
      std::size_t at = 0;
      while (at < n.rdata.size() && n.rdata[at] != 0) at += 1 + n.rdata[at];
      if (at >= n.rdata.size()) continue;
      const auto next = Name::from_wire(std::span(n.rdata).first(at + 1));
      if (!next) continue;
      const auto bitmap = std::span(n.rdata).subspan(at + 1);
      // NODATA: the name's own NSEC, without the type or a CNAME (RFC 4035 5.4).
      if (rcode == rcode::noerror && n.name.lowered() == name.lowered() && !bitmap_has(bitmap, type) && !bitmap_has(bitmap, rr_type::cname))
        return Security::secure;
      // NXDOMAIN: an NSEC whose span covers the name (RFC 4035 5.4); the last wraps to the apex.
      const bool covers = canonical_less(n.name, name) && (canonical_less(name, *next) || next->lowered() == zone.lowered());
      if (rcode == rcode::nxdomain && covers) return Security::secure;
    }
    return Security::bogus;
  }
  // NSEC3 only with SHA-1, which the root may refuse (Decision 40); each proof hashed is admitted first.
  if (nsec3s.empty() || _crypto.nsec3_sha1 == nullptr) return Security::bogus;
  // NSEC3 (RFC 5155 8): the hash parameters of the records themselves.
  const auto& first = nsec3s.front().rdata;
  if (first.size() < 5) return Security::bogus;
  const std::uint16_t iterations = static_cast<std::uint16_t>(first[2] << 8 | first[3]);
  if (iterations > 150) return Security::insecure;  // RFC 9276 3.2: too costly to check, so not checked
  const std::vector<std::uint8_t> salt(first.begin() + 5, first.begin() + 5 + std::min<std::size_t>(first[4], first.size() - 5));
  struct Span {
    std::string owner;
    std::string next;
    std::span<const std::uint8_t> bitmap;
    bool opt_out = false;
  };
  std::vector<Span> spans;
  for (const auto& r : nsec3s) {
    const auto& d = r.rdata;
    if (d.size() < 6) continue;
    const std::size_t salt_length = d[4];
    if (d.size() < 6 + salt_length) continue;
    const std::size_t hash_length = d[5 + salt_length];
    if (d.size() < 6 + salt_length + hash_length) continue;
    const std::string text = r.name.lowered().to_text();
    spans.push_back({text.substr(0, text.find('.')), base32hex(std::span(d).subspan(6 + salt_length, hash_length)),
                     std::span(d).subspan(6 + salt_length + hash_length), (d[1] & 0x01) != 0});
  }
  if (_crypto.nsec3_admit && !_crypto.nsec3_admit(zone)) return Security::bogus;
  const auto hashed = [&](const Name& n) { return base32hex(nsec3_hash(n, salt, iterations, *_crypto.nsec3_sha1)); };
  const auto matches = [&](const Name& n) -> const Span* {
    const auto h = hashed(n);
    for (const auto& s : spans)
      if (s.owner == h) return &s;
    return nullptr;
  };
  const auto covered = [&](const Name& n) -> const Span* {
    const auto h = hashed(n);
    for (const auto& s : spans)
      if (s.owner < s.next ? (s.owner < h && h < s.next) : (h > s.owner || h < s.next)) return &s;
    return nullptr;
  };
  // A closest encloser matched and the next closer name covered (RFC 5155 8.3): the span that covers it.
  const auto closest_encloser_proof = [&]() -> const Span* {
    std::optional<Name> next_closer = name;
    for (std::optional<Name> at = name.parent(); at && at->is_subdomain_of(zone); next_closer = at, at = at->parent())
      if (matches(*at)) return covered(*next_closer);
    return nullptr;
  };
  if (rcode == rcode::noerror) {
    // NODATA (RFC 5155 8.5): the name's own NSEC3, without the type or a CNAME.
    if (const Span* own = matches(name)) return !bitmap_has(own->bitmap, type) && !bitmap_has(own->bitmap, rr_type::cname) ? Security::secure : Security::bogus;
    // No DS under an opt-out span (RFC 5155 8.6): an unsigned delegation, so insecure.
    if (type == rr_type::ds)
      if (const Span* span = closest_encloser_proof(); span && span->opt_out) return Security::insecure;
    return Security::bogus;
  }
  if (wildcard_labels > 0) {
    // A wildcard expansion (RFC 5155 8.8): the next closer name, one label below the wildcard's parent, covered.
    std::optional<Name> next_closer = name;
    while (next_closer && rrsig_labels(*next_closer) > wildcard_labels + 1) next_closer = next_closer->parent();
    return next_closer && covered(*next_closer) ? Security::secure : Security::bogus;
  }
  // NXDOMAIN (RFC 5155 8.4).
  return closest_encloser_proof() ? Security::secure : Security::bogus;
}

}  // namespace manannan::dns
