//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/dns/transfer.h"

#include "manannan/dns/writer.h"

namespace manannan::dns {

std::vector<Record> axfr_records(const Zone&) { return {}; }
std::vector<Record> ixfr_records(const Record&, const std::vector<IxfrStep>&) { return {}; }
std::vector<std::vector<std::uint8_t>> transfer_messages(const Message&, const std::vector<Record>&, std::size_t, const TransferSigning*) { return {}; }

}  // namespace manannan::dns
