//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/dns/update.h"

#include <algorithm>
#include <set>

#include "manannan/dns/dnssec.h"

namespace manannan::dns {
namespace {

constexpr std::uint16_t qtype_ixfr = 251;
constexpr std::uint16_t qtype_axfr = 252;
constexpr std::uint16_t qtype_maila = 254;

std::string key_of(const Name& name) { return name.lowered().to_text(); }

// Types an update may not name as a record's own (RFC 2136 3.4.1.3).
bool meta(std::uint16_t type) {
  return type == rr_type::any || type == qtype_axfr || type == qtype_ixfr || type == qtype_maila || type == 253 || type == rr_type::opt;
}

bool in_use(const RecordSets& sets, const std::string& owner) {
  const auto at = sets.lower_bound({owner, 0});
  return at != sets.end() && at->first.first == owner;
}

}  // namespace

UpdateResult apply_update(const Message& update, const Name& origin, const RecordSets& sets, const Name& subtree, bool server_signs) {
  UpdateResult out;
  const auto fail = [&](std::uint16_t rcode) {
    out.rcode = rcode;
    out.changes.clear();
    return out;
  };
  // 3.1: one zone, its SOA, class IN, this zone.
  if (update.questions.size() != 1 || update.questions.front().type != rr_type::soa) return fail(rcode::formerr);
  if (update.questions.front().klass != rr_class::in || !(update.questions.front().name.lowered() == origin.lowered())) return fail(rcode::notauth);

  // 3.2: the prerequisites, in the answer section.
  RecordSets wanted;  // value-dependent ones, gathered then compared
  for (const Record& rr : update.answers) {
    if (rr.ttl != 0) return fail(rcode::formerr);
    if (!rr.name.is_subdomain_of(origin)) return fail(rcode::notzone);
    if (server_signs && signer_type_name(rr.type)) return fail(rcode::refused);
    const std::string owner = key_of(rr.name);
    if (rr.klass == rr_class_any) {
      if (!rr.rdata.empty()) return fail(rcode::formerr);
      if (rr.type == rr_type::any) {
        if (!in_use(sets, owner)) return fail(rcode::nxdomain);
      } else if (!sets.count({owner, rr.type})) {
        return fail(rcode::nxrrset);
      }
    } else if (rr.klass == rr_class_none) {
      if (!rr.rdata.empty()) return fail(rcode::formerr);
      if (rr.type == rr_type::any) {
        if (in_use(sets, owner)) return fail(rcode::yxdomain);
      } else if (sets.count({owner, rr.type})) {
        return fail(rcode::yxrrset);
      }
    } else if (rr.klass == rr_class::in) {
      auto& set = wanted.try_emplace({owner, rr.type}, RRset{rr.name, rr.type, rr.klass, 0, {}}).first->second;
      if (std::find(set.rdatas.begin(), set.rdatas.end(), rr.rdata) == set.rdatas.end()) set.rdatas.push_back(rr.rdata);
    } else {
      return fail(rcode::formerr);
    }
  }
  for (const auto& [key, want] : wanted) {
    const auto held = sets.find(key);
    if (held == sets.end()) return fail(rcode::nxrrset);
    std::set<std::vector<std::uint8_t>> a(want.rdatas.begin(), want.rdatas.end());
    std::set<std::vector<std::uint8_t>> b(held->second.rdatas.begin(), held->second.rdatas.end());
    if (a != b) return fail(rcode::nxrrset);
  }

  // 3.3 and 3.4.1: every update names something in the key's subtree, in a form allowed.
  for (const Record& rr : update.authorities) {
    if (!rr.name.is_subdomain_of(origin)) return fail(rcode::notzone);
    if (!rr.name.is_subdomain_of(subtree)) return fail(rcode::refused);
    if (server_signs && signer_type_name(rr.type)) return fail(rcode::refused);
    if (rr.klass == rr_class::in) {
      if (meta(rr.type)) return fail(rcode::formerr);
    } else if (rr.klass == rr_class_any) {
      if (rr.ttl != 0 || !rr.rdata.empty() || (meta(rr.type) && rr.type != rr_type::any)) return fail(rcode::formerr);
    } else if (rr.klass == rr_class_none) {
      if (rr.ttl != 0 || meta(rr.type)) return fail(rcode::formerr);
    } else {
      return fail(rcode::formerr);
    }
  }

  // 3.4.2: the updates, in order, on a copy.
  RecordSets after = sets;
  const auto apex_fixed = [&](const Name& name, std::uint16_t type) {
    return name.lowered() == origin.lowered() && (type == rr_type::soa || type == rr_type::ns);
  };
  for (const Record& rr : update.authorities) {
    const std::string owner = key_of(rr.name);
    if (rr.klass == rr_class::in) {
      if (apex_fixed(rr.name, rr.type)) continue;
      // 3.4.2.2: a CNAME beside other data, or other data beside a CNAME, is ignored.
      const bool has_cname = after.count({owner, rr_type::cname}) > 0;
      bool has_other = false;
      for (auto at = after.lower_bound({owner, 0}); at != after.end() && at->first.first == owner; ++at)
        has_other = has_other || at->first.second != rr_type::cname;
      if ((rr.type == rr_type::cname && has_other) || (rr.type != rr_type::cname && has_cname)) continue;
      auto& set = after.try_emplace({owner, rr.type}, RRset{rr.name, rr.type, rr_class::in, rr.ttl, {}}).first->second;
      if (rr.type == rr_type::cname) set.rdatas.clear();  // one CNAME at a name: the new replaces it
      set.ttl = rr.ttl;
      if (std::find(set.rdatas.begin(), set.rdatas.end(), rr.rdata) == set.rdatas.end()) set.rdatas.push_back(rr.rdata);
    } else if (rr.klass == rr_class_any) {
      for (auto at = after.lower_bound({owner, 0}); at != after.end() && at->first.first == owner;) {
        if ((rr.type == rr_type::any || at->first.second == rr.type) && !apex_fixed(rr.name, at->first.second))
          at = after.erase(at);
        else
          ++at;
      }
    } else {
      const auto at = after.find({owner, rr.type});
      if (at == after.end() || apex_fixed(rr.name, rr.type)) continue;
      auto& rdatas = at->second.rdatas;
      rdatas.erase(std::remove(rdatas.begin(), rdatas.end(), rr.rdata), rdatas.end());
      if (rdatas.empty()) after.erase(at);
    }
  }

  // What changed, record set by record set.
  for (const auto& [key, set] : after) {
    const auto before = sets.find(key);
    if (before == sets.end() || before->second.rdatas != set.rdatas || before->second.ttl != set.ttl) out.changes.push_back({set.owner, key.second, set});
  }
  for (const auto& [key, set] : sets)
    if (!after.count(key)) out.changes.push_back({set.owner, key.second, std::nullopt});
  return out;
}

}  // namespace manannan::dns
