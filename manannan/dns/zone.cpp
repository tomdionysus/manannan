//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/dns/zone.h"

#include <algorithm>
#include <optional>
#include <stdexcept>
#include <utility>

#include "manannan/dns/dnssec.h"

namespace manannan::dns {
namespace {

std::string key(const Name& name) {
  const Name lowered = name.lowered();
  return std::string(lowered.wire().begin(), lowered.wire().end());
}

// The DNSSEC algorithm a record names, where its type names one.
std::optional<std::uint8_t> dnssec_algorithm(const Record& record) {
  switch (record.type) {
    case rr_type::dnskey:
    case rr_type::cdnskey:
      if (record.rdata.size() > 3) return record.rdata[3];
      return std::nullopt;
    case rr_type::rrsig:
    case rr_type::ds:
    case rr_type::cds:
      if (record.rdata.size() > 2) return record.rdata[2];
      return std::nullopt;
    default:
      return std::nullopt;
  }
}

// Types that exist only in messages, never in a zone (RFC 6895 3.1).
bool is_meta_type(std::uint16_t type) { return type == rr_type::opt || (type >= 128 && type <= 255); }

[[noreturn]] void refuse(const Name& owner, const std::string& why) { throw std::invalid_argument(owner.to_text() + ": " + why); }

}  // namespace

const RRset* Zone::Node::get(std::uint16_t type) const {
  for (const RRset& rrset : rrsets) {
    if (rrset.type == type) return &rrset;
  }
  return nullptr;
}

Zone::Zone(const Name& origin, const std::vector<Record>& records, const dannan::crypto::Hash* nsec3_sha1) : _origin(origin), _sha1(nsec3_sha1) {
  for (const Record& record : records) {
    if (record.klass != rr_class::in) refuse(record.name, "class is not IN");
    if (!record.name.is_subdomain_of(origin)) refuse(record.name, "outside the zone " + origin.to_text());
    if (is_meta_type(record.type)) refuse(record.name, "type " + std::to_string(record.type) + " cannot be held in a zone");
    if (!rdata_well_formed(record.type, record.rdata)) refuse(record.name, "malformed RDATA for type " + std::to_string(record.type));
    if (const auto algorithm = dnssec_algorithm(record); algorithm && is_rsa_algorithm(*algorithm)) {
      refuse(record.name, "RSA is refused: type " + std::to_string(record.type) + " names algorithm " + std::to_string(*algorithm));
    }

    std::vector<RRset>& rrsets = _nodes[key(record.name)].rrsets;
    auto at = std::lower_bound(rrsets.begin(), rrsets.end(), record.type, [](const RRset& rrset, std::uint16_t type) { return rrset.type < type; });
    if (at == rrsets.end() || at->type != record.type) at = rrsets.insert(at, RRset{record.name, record.type, record.klass, record.ttl, {}});
    at->ttl = std::min(at->ttl, record.ttl);
    if (std::find(at->rdatas.begin(), at->rdatas.end(), record.rdata) == at->rdatas.end()) at->rdatas.push_back(record.rdata);

    // Every name between the owner and the apex exists.
    for (std::optional<Name> above = record.name.parent(); above && above->is_subdomain_of(origin); above = above->parent()) _nodes.try_emplace(key(*above));
  }

  const Node& apex = _nodes[key(origin)];
  _soa = apex.get(rr_type::soa);
  if (_soa == nullptr || _soa->rdatas.size() != 1) refuse(origin, "the apex needs exactly one SOA record");
  if (apex.get(rr_type::ns) == nullptr) refuse(origin, "the apex needs NS records");
  for (const auto& [name, node] : _nodes) {
    // RRSIG and NSEC may sit beside a CNAME (RFC 4035 2.5).
    const auto others = std::count_if(node.rrsets.begin(), node.rrsets.end(), [](const RRset& rrset) {
      return rrset.type != rr_type::cname && rrset.type != rr_type::rrsig && rrset.type != rr_type::nsec;
    });
    if (node.get(rr_type::cname) != nullptr && others > 0) refuse(node.rrsets.front().owner, "a CNAME cannot share its owner with other data");
  }

  // DNSSEC: whether the zone is signed, and its denial chain in order.
  _signed = apex.get(rr_type::dnskey) != nullptr;
  const RRset* param = apex.get(rr_type::nsec3param);
  if (param != nullptr && _sha1 == nullptr) refuse(origin, "NSEC3 needs SHA-1, which is refused here (dnssec.nsec3)");
  if (param != nullptr && !param->rdatas.empty() && param->rdatas.front().size() >= 5) {
    const auto& rdata = param->rdatas.front();
    const std::size_t salt_length = rdata[4];
    if (rdata.size() == 5 + salt_length)
      _nsec3 = Nsec3Params{{rdata.begin() + 5, rdata.end()}, static_cast<std::uint16_t>(std::uint16_t{rdata[2]} << 8 | rdata[3])};
  }
  for (const auto& [name, node] : _nodes) {
    if (const RRset* nsec3 = node.get(rr_type::nsec3)) {
      const std::string text = nsec3->owner.lowered().to_text();
      _nsec3_chain.emplace_back(text.substr(0, text.find('.')), nsec3);
    }
    if (const RRset* nsec = node.get(rr_type::nsec)) _nsec_chain.push_back(nsec);
  }
  std::sort(_nsec3_chain.begin(), _nsec3_chain.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
  std::sort(_nsec_chain.begin(), _nsec_chain.end(), [](const RRset* a, const RRset* b) { return canonical_less(a->owner, b->owner); });
}

std::string Zone::nsec3_label(const Name& name) const { return base32hex(nsec3_hash(name, _nsec3->salt, _nsec3->iterations, *_sha1)); }

const RRset* Zone::nsec3_matching(const Name& name) const {
  if (!_nsec3) return nullptr;
  const std::string label = nsec3_label(name);
  const auto at = std::lower_bound(_nsec3_chain.begin(), _nsec3_chain.end(), label, [](const auto& entry, const std::string& l) { return entry.first < l; });
  return at != _nsec3_chain.end() && at->first == label ? at->second : nullptr;
}

const RRset* Zone::nsec3_covering(const Name& name) const {
  if (!_nsec3 || _nsec3_chain.empty()) return nullptr;
  const std::string label = nsec3_label(name);
  // The last owner before the hash; before the first, the last of all (RFC 5155 7.2.1).
  const auto at = std::lower_bound(_nsec3_chain.begin(), _nsec3_chain.end(), label, [](const auto& entry, const std::string& l) { return entry.first < l; });
  return at == _nsec3_chain.begin() ? _nsec3_chain.back().second : std::prev(at)->second;
}

const RRset* Zone::nsec_covering(const Name& name) const {
  if (_nsec_chain.empty()) return nullptr;
  // The first owner after `name`; the one before it matches or covers.
  const auto after =
      std::upper_bound(_nsec_chain.begin(), _nsec_chain.end(), name, [](const Name& n, const RRset* rrset) { return canonical_less(n, rrset->owner); });
  return after == _nsec_chain.begin() ? _nsec_chain.back() : *std::prev(after);
}

std::uint32_t Zone::negative_ttl() const {
  const std::vector<std::uint8_t>& rdata = _soa->rdatas.front();
  const std::size_t at = rdata.size() - 4;
  const std::uint32_t minimum = static_cast<std::uint32_t>(rdata[at]) << 24 | static_cast<std::uint32_t>(rdata[at + 1]) << 16 |
                                static_cast<std::uint32_t>(rdata[at + 2]) << 8 | rdata[at + 3];
  return std::min(_soa->ttl, minimum);
}

const Zone::Node* Zone::find(const Name& name) const {
  const auto found = _nodes.find(key(name));
  return found == _nodes.end() ? nullptr : &found->second;
}

std::vector<const RRset*> Zone::rrsets() const {
  std::vector<const RRset*> out;
  for (const auto& [_, node] : _nodes)
    for (const auto& rrset : node.rrsets) out.push_back(&rrset);
  return out;
}

void Catalog::add(std::shared_ptr<const Zone> zone) {
  for (const auto& held : _zones) {
    if (held->origin() == zone->origin()) throw std::invalid_argument(zone->origin().to_text() + ": the zone is already served");
  }
  _zones.push_back(std::move(zone));
}

const Zone* Catalog::find(const Name& name) const {
  const Zone* best = nullptr;
  for (const auto& zone : _zones) {
    if (name.is_subdomain_of(zone->origin()) && (best == nullptr || zone->origin().label_count() > best->origin().label_count())) best = zone.get();
  }
  return best;
}

}  // namespace manannan::dns
