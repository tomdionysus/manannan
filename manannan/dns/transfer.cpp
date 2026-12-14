//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/dns/transfer.h"

#include "manannan/dns/writer.h"

namespace manannan::dns {
namespace {

void add_rrset(std::vector<Record>& out, const RRset& rrset) {
  for (const auto& rdata : rrset.rdatas) out.push_back({rrset.owner, rrset.type, rrset.klass, rrset.ttl, rdata});
}

}  // namespace

std::vector<Record> axfr_records(const Zone& zone) {
  std::vector<Record> out;
  add_rrset(out, zone.soa());
  for (const RRset* rrset : zone.rrsets())
    if (rrset != &zone.soa()) add_rrset(out, *rrset);
  add_rrset(out, zone.soa());
  return out;
}

std::vector<Record> ixfr_records(const Record& current_soa, const std::vector<IxfrStep>& steps) {
  std::vector<Record> out{current_soa};
  for (const auto& step : steps) {
    out.push_back(step.old_soa);
    out.insert(out.end(), step.removed.begin(), step.removed.end());
    out.push_back(step.new_soa);
    out.insert(out.end(), step.added.begin(), step.added.end());
  }
  out.push_back(current_soa);
  return out;
}

std::vector<std::vector<std::uint8_t>> transfer_messages(const Message& query, const std::vector<Record>& records, std::size_t max_size, const Edns* edns,
                                                         const TransferSigning* signing) {
  std::vector<std::vector<std::uint8_t>> out;
  std::vector<std::uint8_t> prior;
  if (signing != nullptr) prior.assign(signing->request_mac.begin(), signing->request_mac.end());
  std::size_t next = 0;
  do {
    Writer writer(max_size);
    writer.header().id = query.header.id;
    writer.header().opcode = query.header.opcode;
    writer.header().rd = query.header.rd;
    writer.header().qr = true;
    writer.header().aa = true;
    // Room for the OPT record and the TSIG after it, in every message.
    writer.reserve((edns != nullptr ? edns_octets(*edns) : 0) + (signing != nullptr ? tsig_octets(signing->key, signing->mac) : 0));
    if (out.empty() && !query.questions.empty() && !writer.add_question(query.questions.front())) return {};
    const std::size_t first = next;
    while (next < records.size() && writer.add_record(Writer::Section::answer, records[next])) ++next;
    if (next == first && next < records.size()) return {};
    if (edns != nullptr) writer.add_edns(*edns);  // its room is reserved
    auto message = writer.finish();
    if (signing != nullptr) {
      message = out.empty() ? append_tsig(message, signing->key, signing->mac, signing->time_signed, signing->fudge, prior)
                            : append_tsig_continued(message, signing->key, signing->mac, signing->time_signed, signing->fudge, prior);
      // The MAC ends six octets before the end: the ID, the error, an empty other.
      const std::size_t end = message.size() - 6;
      prior.assign(message.begin() + static_cast<std::ptrdiff_t>(end - signing->mac.size()), message.begin() + static_cast<std::ptrdiff_t>(end));
    }
    out.push_back(std::move(message));
  } while (next < records.size());
  return out;
}

}  // namespace manannan::dns
