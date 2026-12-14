//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Zone transfers out (RFC 5936 AXFR, RFC 1995 IXFR), as the records of the
// answer and the messages that carry them, each one TSIG-signed when the
// request was (RFC 8945 5.3.1). Who may transfer, and from which version,
// is the caller's.
#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "dannan/crypto/ports.h"
#include "manannan/dns/message.h"
#include "manannan/dns/tsig.h"
#include "manannan/dns/zone.h"

namespace manannan::dns {

inline constexpr std::uint16_t rr_type_ixfr = 251;
inline constexpr std::uint16_t rr_type_axfr = 252;

// The zone's SOA, every other record once, and the SOA again (RFC 5936 2.2).
std::vector<Record> axfr_records(const Zone& zone);

// One version's change: the SOA before and the records it removed, the SOA
// after and the records it added.
struct IxfrStep {
  Record old_soa;
  std::vector<Record> removed;
  Record new_soa;
  std::vector<Record> added;
};
// The current SOA, each step in order, and the current SOA again (RFC 1995 4).
std::vector<Record> ixfr_records(const Record& current_soa, const std::vector<IxfrStep>& steps);

// How the messages of a signed request's answer are signed; each held
// outlives this.
struct TransferSigning {
  const TsigKey& key;
  const dannan::crypto::Mac& mac;  // the key's algorithm's
  std::span<const std::uint8_t> request_mac;
  std::uint64_t time_signed = 0;
  std::uint16_t fudge = 0;
};

// `records` in order over as many messages of at most `max_size` octets as
// they need: each with the query's ID, opcode and RD, QR and AA set, the
// question in the first (RFC 5936 2.2.1). With `edns`, every message carries
// it as its OPT record (RFC 6891 7), before the TSIG. With `signing`, every message is
// signed, the first over the request's MAC and each later one over the MAC
// before it (RFC 8945 5.3.1). Empty when a record does not fit in a message
// alone.
std::vector<std::vector<std::uint8_t>> transfer_messages(const Message& query, const std::vector<Record>& records, std::size_t max_size, const Edns* edns,
                                                         const TransferSigning* signing);

}  // namespace manannan::dns
