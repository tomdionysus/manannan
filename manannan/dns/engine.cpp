//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/dns/engine.h"

#include <algorithm>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "manannan/dns/writer.h"

namespace manannan::dns {
namespace {

constexpr std::size_t opt_octets = 11;  // an OPT record with no options
constexpr std::uint16_t min_udp_payload = 512;
constexpr std::uint16_t qtype_ixfr = 251;
constexpr std::uint16_t qtype_axfr = 252;

// One RRset for the response, under `owner`, and whether leaving it out
// makes the response truncated.
struct Item {
  Writer::Section section;
  const RRset* rrset;
  Name owner;
  bool required;
  std::optional<std::uint32_t> ttl;      // in place of the RRset's
  std::shared_ptr<const RRset> owned{};  // the RRset, when the response made it
};

struct Resolution {
  std::uint16_t rcode = rcode::noerror;
  bool aa = false;
  bool dnssec = false;  // DO set: signatures and proofs go in where the zone is signed
  std::vector<Item> items;

  bool has(const RRset* rrset) const {
    return std::any_of(items.begin(), items.end(), [rrset](const Item& item) { return item.rrset == rrset; });
  }
};

// The RRSIGs at `node` that cover `type`, as an RRset of their own.
std::shared_ptr<const RRset> signatures(const Zone::Node& node, std::uint16_t type) {
  const RRset* all = node.get(rr_type::rrsig);
  if (all == nullptr) return nullptr;
  auto covering = std::make_shared<RRset>(RRset{all->owner, rr_type::rrsig, all->klass, all->ttl, {}});
  for (const auto& rdata : all->rdatas)
    if (rdata.size() >= 2 && (std::uint16_t{rdata[0]} << 8 | rdata[1]) == type) covering->rdatas.push_back(rdata);
  if (covering->rdatas.empty()) return nullptr;
  return covering;
}

// Adds an RRset, and with DNSSEC the RRSIGs covering it, which are required
// whenever the RRset is (RFC 4035 3.1.1).
void add(Resolution& out, const Zone& zone, Writer::Section section, const RRset* rrset, const Name& owner, bool required,
         std::optional<std::uint32_t> ttl = std::nullopt, const Zone::Node* node = nullptr) {
  if (rrset == nullptr || out.has(rrset)) return;
  out.items.push_back(Item{section, rrset, owner, required, ttl});
  if (!out.dnssec || !zone.is_signed()) return;
  if (node == nullptr) node = zone.find(rrset->owner);
  if (node == nullptr) return;
  if (auto sigs = signatures(*node, rrset->type)) {
    const RRset* raw = sigs.get();
    out.items.push_back(Item{section, raw, owner, required, ttl, std::move(sigs)});
  }
}

// A denial record (NSEC or NSEC3) and its RRSIG, in the authority section.
void add_proof(Resolution& out, const Zone& zone, const RRset* rrset) {
  if (rrset != nullptr) add(out, zone, Writer::Section::authority, rrset, rrset->owner, true);
}

// The names from just below `origin` down to `name`, top first.
std::vector<Name> path_below(const Name& origin, const Name& name) {
  std::vector<Name> path;
  for (std::optional<Name> at = name; at && !(*at == origin); at = at->parent()) path.push_back(*at);
  std::reverse(path.begin(), path.end());
  return path;
}  // LCOV_EXCL_LINE

// The node holding authoritative data at exactly `name`: none if the name is
// missing, or at or below a zone cut.
const Zone::Node* authoritative(const Catalog& catalog, const Name& name) {
  const Zone* zone = catalog.find(name);
  if (zone == nullptr) return nullptr;
  const Zone::Node* node = zone->find(zone->origin());
  for (const Name& step : path_below(zone->origin(), name)) {
    node = zone->find(step);
    if (node == nullptr || node->get(rr_type::ns) != nullptr) return nullptr;
  }
  return node;
}

// RFC 1034 4.3.2 step 6: addresses for the names an NS, MX or SRV answer
// gives, where this catalog holds them; left out if they do not fit.
void add_addresses_for(const Catalog& catalog, const RRset& rrset, Resolution& out) {
  if (rrset.type != rr_type::ns && rrset.type != rr_type::mx && rrset.type != rr_type::srv) return;
  for (const auto& rdata : rrset.rdatas) {
    const Name target = *rdata_name(rrset.type, rdata);
    const Zone::Node* node = authoritative(catalog, target);
    if (node == nullptr) continue;
    const Zone& zone = *catalog.find(target);
    for (const std::uint16_t type : {rr_type::a, rr_type::aaaa}) {
      const RRset* address = node->get(type);
      if (address != nullptr) add(out, zone, Writer::Section::additional, address, address->owner, false, std::nullopt, node);
    }
  }
}

// RFC 5155 7.2.1 and RFC 4035 3.1.3.2: that `name` does not exist, below
// `closest`, its closest encloser; and, with `wildcard`, that no wildcard
// at the closest encloser exists either.
void prove_absent(const Zone& zone, const Name& name, const Name& closest, bool wildcard, Resolution& out) {
  if (zone.has_nsec3()) {
    add_proof(out, zone, zone.nsec3_matching(closest));
    add_proof(out, zone, zone.nsec3_covering(path_below(closest, name).front()));  // the next closer name
    if (wildcard) {
      if (const auto star = closest.prefixed("*")) add_proof(out, zone, zone.nsec3_covering(*star));
    }
    return;
  }
  add_proof(out, zone, zone.nsec_covering(name));
  if (wildcard) {
    if (const auto star = closest.prefixed("*")) add_proof(out, zone, zone.nsec_covering(*star));
  }
}

// RFC 5155 7.2.3 and RFC 4035 3.1.3.1: that `name` exists without the type asked.
void prove_no_type(const Zone& zone, const Name& name, Resolution& out) {
  add_proof(out, zone, zone.has_nsec3() ? zone.nsec3_matching(name) : zone.nsec_covering(name));
}

// A referral to the zone cut at `cut` (RFC 1034 4.3.2 step 3b). The NS
// RRset must fit; so must the glue below the cut (RFC 9471), while glue
// elsewhere in the zone is added if it fits. With DNSSEC, the DS RRset and
// its RRSIG, or the proof that there is none (RFC 4035 3.1.4).
void refer(const Zone& zone, const Name& cut, const Zone::Node& node, Resolution& out) {
  const RRset* ns = node.get(rr_type::ns);
  out.aa = false;
  out.items.push_back(Item{Writer::Section::authority, ns, cut, true, std::nullopt});
  if (out.dnssec && zone.is_signed()) {
    if (const RRset* ds = node.get(rr_type::ds))
      add(out, zone, Writer::Section::authority, ds, cut, true, std::nullopt, &node);
    else
      prove_no_type(zone, cut, out);
  }
  for (const auto& rdata : ns->rdatas) {
    const Name target = *rdata_name(rr_type::ns, rdata);
    if (!target.is_subdomain_of(zone.origin())) continue;
    const Zone::Node* glue = zone.find(target);
    if (glue == nullptr) continue;
    for (const std::uint16_t type : {rr_type::a, rr_type::aaaa}) {
      const RRset* address = glue->get(type);
      // Glue is not signed: it goes without RRSIGs.
      if (address != nullptr && !out.has(address))
        out.items.push_back(Item{Writer::Section::additional, address, address->owner, target.is_subdomain_of(cut), std::nullopt});
    }
  }
}

void deny(const Zone& zone, std::uint16_t rcode, Resolution& out) {
  out.rcode = rcode;
  add(out, zone, Writer::Section::authority, &zone.soa(), zone.origin(), true, zone.negative_ttl());
}

// RFC 1034 4.3.2 step 3, from the zone that holds `qname`, following CNAMEs
// through every zone the catalog holds. NXDOMAIN and NODATA answer for the
// last name of a chain (RFC 6604 2.1).
void resolve(const Catalog& catalog, Name qname, std::uint16_t qtype, const EngineSettings& settings, Resolution& out) {
  out.aa = true;
  std::vector<Name> seen{qname};
  while (true) {
    const Zone* zone = catalog.find(qname);
    if (zone == nullptr) return;  // a CNAME led out of the catalog
    // The DS at a cut is the parent's to answer, also where the catalog holds the child (RFC 4035 3.1.4.1).
    if (qtype == rr_type::ds && zone->origin() == qname) {
      const auto parent = qname.parent();
      const Zone* above = parent ? catalog.find(*parent) : nullptr;
      const Zone::Node* cut = above ? above->find(qname) : nullptr;
      if (cut != nullptr && cut->get(rr_type::ns) != nullptr) zone = above;
    }
    const Zone::Node* node = zone->find(zone->origin());
    bool exact = true;
    Name closest = zone->origin();
    for (const Name& step : path_below(zone->origin(), qname)) {
      const Zone::Node* below = zone->find(step);
      if (below == nullptr) {
        exact = false;
        break;
      }
      node = below;
      closest = step;
      if (node->get(rr_type::ns) != nullptr) {
        // The DS at a cut is the parent's to answer (RFC 4035 3.1.4.1).
        if (qtype == rr_type::ds && step == qname) break;
        // A referral answers the query itself, not the end of a chain.
        if (seen.size() == 1) refer(*zone, step, *node, out);
        return;
      }
    }
    std::optional<Name> wildcard;
    if (!exact) {
      // RFC 4592 3.3.1: the source of synthesis is the wildcard at the closest encloser.
      wildcard = closest.prefixed("*");
      node = wildcard ? zone->find(*wildcard) : nullptr;
      if (node == nullptr) {
        deny(*zone, rcode::nxdomain, out);
        if (out.dnssec && zone->is_signed()) prove_absent(*zone, qname, closest, true, out);
        return;
      }
    }
    // A wildcard answer also proves that the name asked does not exist (RFC 4035 3.1.3.3).
    const auto prove_expansion = [&] {
      if (!exact && out.dnssec && zone->is_signed()) prove_absent(*zone, qname, closest, false, out);
    };
    const auto no_data = [&] {
      deny(*zone, rcode::noerror, out);
      if (!out.dnssec || !zone->is_signed()) return;
      if (exact) return prove_no_type(*zone, qname, out);
      // RFC 5155 7.2.5: the closest encloser, the next closer name, and the wildcard without the type.
      prove_absent(*zone, qname, closest, false, out);
      prove_no_type(*zone, *wildcard, out);
    };
    if (qtype == rr_type::any) {
      // RFC 8482 4.2: one RRset is enough.
      if (node->rrsets.empty()) return no_data();
      add(out, *zone, Writer::Section::answer, &node->rrsets.front(), qname, true, std::nullopt, node);
      return prove_expansion();
    }
    if (const RRset* rrset = node->get(qtype)) {
      add(out, *zone, Writer::Section::answer, rrset, qname, true, std::nullopt, node);
      add_addresses_for(catalog, *rrset, out);
      return prove_expansion();
    }
    const RRset* cname = node->get(rr_type::cname);
    if (cname == nullptr) return no_data();
    add(out, *zone, Writer::Section::answer, cname, qname, true, std::nullopt, node);
    prove_expansion();
    Name target = *rdata_name(rr_type::cname, cname->rdatas.front());
    if (seen.size() >= settings.max_cname_chain || std::find(seen.begin(), seen.end(), target) != seen.end()) return;
    seen.push_back(target);
    qname = std::move(target);
  }
}

// Writes the items RRset by RRset; a required one that does not fit sets
// TC and ends the response there (RFC 2181 9).
void write_items(std::vector<Item>& items, Writer& writer) {
  std::stable_sort(items.begin(), items.end(), [](const Item& a, const Item& b) { return a.section < b.section; });
  for (const Item& item : items) {
    const Writer::Mark mark = writer.mark();
    bool fits = true;
    for (const auto& rdata : item.rrset->rdatas) {
      fits = writer.add_record(item.section, Record{item.owner, item.rrset->type, item.rrset->klass, item.ttl.value_or(item.rrset->ttl), rdata});
      if (!fits) break;
    }
    if (fits) continue;
    writer.rollback(mark);
    if (item.required) {
      writer.header().tc = true;
      return;
    }
  }
}

// The configured text a query in class CH at `name` is answered, or none.
const std::string* chaos_answer(const ChaosAnswers& chaos, const Name& name) {
  const auto at = [&](std::string_view text) { return name.lowered().wire() == Name::from_text(text)->wire(); };
  const std::string* text = nullptr;
  if (at("version.bind") || at("version.server"))
    text = &chaos.version;
  else if (at("hostname.bind"))
    text = &chaos.hostname;
  else if (at("id.server"))
    text = &chaos.server_id;
  return text == nullptr || text->empty() ? nullptr : text;
}

}  // namespace

std::vector<std::uint8_t> respond(const Catalog& catalog, std::span<const std::uint8_t> query, Transport transport, const EngineSettings& settings) {
  return answer(catalog, query, transport, Client{}, settings).octets;
}

std::vector<std::uint8_t> truncated(std::span<const std::uint8_t> response) {
  if (response.size() < header_octets) return {};
  std::size_t end = header_octets;
  const bool has_question = response[4] != 0 || response[5] != 0;
  if (has_question) {
    // The question's name is the message's first, so it is never compressed.
    while (end < response.size() && response[end] != 0) {
      if ((response[end] & 0xc0) != 0) return {};
      end += 1 + response[end];
    }
    end += 1 + 4;  // the root label, QTYPE and QCLASS
    if (end > response.size()) return {};
  }
  std::vector<std::uint8_t> out(response.begin(), response.begin() + static_cast<std::ptrdiff_t>(end));
  out[2] |= 0x02;  // TC
  out[4] = 0;
  out[5] = has_question ? 1 : 0;
  std::fill(out.begin() + 6, out.begin() + header_octets, 0);
  return out;
}

Answer answer(const Catalog& catalog, std::span<const std::uint8_t> query_octets, Transport transport, const Client& client, const EngineSettings& settings) {
  Answer result;
  Message query;
  const ParseError error = parse_message(query_octets, query, settings.parse);
  if (error == ParseError::short_header || query.header.qr) return result;

  std::size_t size = max_message_octets;
  if (transport == Transport::udp) {
    size = min_udp_payload;
    if (query.edns) size = std::clamp(query.edns->udp_payload_size, min_udp_payload, std::max(settings.udp_payload, min_udp_payload));
  }
  Writer writer(size);
  Header& header = writer.header();
  header.id = query.header.id;
  header.qr = true;
  header.opcode = query.header.opcode;
  header.rd = query.header.rd;
  header.cd = query.header.cd;
  if (error != ParseError::none) {
    header.rcode = rcode::formerr;
    result.octets = writer.finish();
    return result;
  }

  std::optional<Edns> edns;
  if (query.edns) {
    edns = Edns{.udp_payload_size = settings.udp_payload, .dnssec_ok = query.edns->dnssec_ok};
    writer.reserve(opt_octets);
  }
  auto finish = [&](std::uint16_t rcode) {
    header.rcode = static_cast<std::uint8_t>(rcode & 0x0f);
    if (edns) {
      edns->extended_rcode = static_cast<std::uint8_t>(rcode >> 4);
      writer.add_edns(*edns);
    }
    result.octets = writer.finish();
    return result;
  };

  // RFC 7873 5.2: the first COOKIE option is answered with the client's
  // cookie and this server's; one of a length it refuses is FORMERR.
  if (edns && client.cookies) {
    const auto option = std::find_if(query.edns->options.begin(), query.edns->options.end(), [](const EdnsOption& o) { return o.code == cookie_option; });
    if (option != query.edns->options.end()) {
      const CookieResult cookie = check_cookie(option->data, client.address, *client.cookies);
      if (cookie.check == CookieCheck::malformed) return finish(rcode::formerr);
      result.cookie_valid = cookie.check == CookieCheck::valid;
      edns->options.push_back(EdnsOption{cookie_option, {cookie.reply.begin(), cookie.reply.end()}});
      writer.reserve(edns_octets(*edns));
    }
  }

  // RFC 6891 6.1.3: a version this server does not speak.
  if (query.edns && query.edns->version != 0) return finish(rcode::badvers);
  if (query.questions.size() != 1) return finish(rcode::formerr);
  const Question& question = query.questions.front();
  writer.add_question(question);  // always fits: a name is at most 255 octets
  if (query.header.opcode != 0) return finish(rcode::notimp);
  if (question.klass == rr_class::ch) {
    const std::string* text = chaos_answer(settings.chaos, question.name);
    if (text == nullptr) return finish(rcode::refused);
    header.aa = true;
    if (question.type == rr_type::txt || question.type == rr_type::any) {
      std::vector<std::uint8_t> rdata{static_cast<std::uint8_t>(text->size())};
      rdata.insert(rdata.end(), text->begin(), text->end());
      // Always fits: a fixed name and at most 256 octets of RDATA, well under 512 octets.
      writer.add_record(Writer::Section::answer, Record{question.name, rr_type::txt, rr_class::ch, 0, std::move(rdata)});
    }
    return finish(rcode::noerror);
  }
  if (question.klass != rr_class::in || question.type == qtype_axfr || question.type == qtype_ixfr) return finish(rcode::refused);
  if (catalog.find(question.name) == nullptr) {
    result.outside_catalog = true;
    return finish(rcode::refused);
  }

  Resolution resolution;
  // RFC 3225 3: DNSSEC records only to a query that sets DO.
  resolution.dnssec = query.edns && query.edns->dnssec_ok;
  resolve(catalog, question.name, question.type, settings, resolution);
  header.aa = resolution.aa;
  // RFC 7314 3.1: EXPIRE, asked for, in an authoritative answer: the zone's
  // SOA EXPIRE; never in one that is not (3.3).
  if (edns && resolution.aa) {
    if (auto expire = expire_answer(*query.edns, catalog.find(question.name)->soa().rdatas.front())) {
      edns->options.push_back(std::move(*expire));
      writer.reserve(edns_octets(*edns));
    }
  }
  write_items(resolution.items, writer);
  return finish(resolution.rcode);
}

}  // namespace manannan::dns
