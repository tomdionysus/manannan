//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Any bytes as an admin API body (spec 13: the API's inputs are fuzzed): read
// as a zone, a patch, a record set and a change batch, and a batch that reads
// resolved against a small zone and checked by the repair. Nothing may crash
// or read out of bounds, and every refusal is an ApiError or a std::invalid_argument.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <string_view>

#include "manannan/admin/model.h"

namespace {
using namespace manannan::admin;
using manannan::daemon::RecordSet;
using manannan::daemon::ZoneSettings;
using manannan::daemon::ZoneState;

const ZoneSettings zone{"ns1.f.test.", "h.f.test.", 1, 1, 1, 1, 1, {"ns1.f.test."}};
const std::vector<ZoneState::Stored> sets{{RecordSet{"www.f.test.", "A", 60, {"192.0.2.1"}}, 1}};

template <typename F>
void refused_or_read(F read) {
  try {
    read();
  } catch (const ApiError&) {
  } catch (const std::invalid_argument&) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const auto value = json::parse(std::string_view(reinterpret_cast<const char*>(data), size));
  if (!value) return 0;
  refused_or_read([&] { (void)read_zone(*value, true); });
  refused_or_read([&] { (void)patch_zone(*value, zone); });
  refused_or_read([&] { (void)read_record_set(*value); });
  refused_or_read([&] {
    const auto request = read_change_request(*value, 64);
    const auto resolved = resolve(sets, request.changes);
    const std::vector<manannan::daemon::StoredRegister> registers{{"zone/f.test.", manannan::daemon::encode_zone(zone), 1, std::string(32, 'a')}};
    (void)manannan::daemon::batch_repairs(registers, "f.test", resolved.puts, resolved.removes);
  });
  return 0;
}
