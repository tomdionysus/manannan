//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "manannan/daemon/agreed_registers.h"

#include <dannan/agree/registers.h>

#include <future>
#include <memory>
#include <utility>

namespace manannan::daemon {

namespace {

dannan::agree::Bytes octets(const std::string& text) { return dannan::agree::Bytes(text.begin(), text.end()); }

Agreed agreed(const dannan::agree::Outcome& outcome) {
  Agreed out{.committed = outcome.committed, .declined = outcome.declined, .unknown = outcome.unknown, .value = {}, .why = outcome.why};
  if ((outcome.committed || outcome.declined) && !outcome.values.empty() && outcome.values.front())
    out.value = std::string(outcome.values.front()->begin(), outcome.values.front()->end());
  return out;
}

}  // namespace

DannanAgreedRegisters::DannanAgreedRegisters(dannan::agree::Registers& registers, boost::asio::any_io_executor executor)
    : _registers(registers), _executor(std::move(executor)) {}

Agreed DannanAgreedRegisters::change(const std::string& name, const Fn& fn, std::chrono::milliseconds deadline) {
  auto done = std::make_shared<std::promise<Agreed>>();
  auto answer = done->get_future();
  _registers.change(
      octets(name),
      [fn](std::optional<dannan::agree::Bytes> current) {
        dannan::agree::Changed out;
        // Run again on a retry's own base: the function names its own value as its mark.
        out.repeatable = true;
        std::optional<std::string> given;
        if (current) given = std::string(current->begin(), current->end());
        if (const auto next = fn(given))
          out.values = {octets(*next)};
        else
          out.decline = true;
        return out;
      },
      deadline, _executor, [done](dannan::agree::Outcome outcome) { done->set_value(agreed(outcome)); });
  return answer.get();
}

Agreed DannanAgreedRegisters::read(const std::string& name, std::chrono::milliseconds deadline) {
  auto done = std::make_shared<std::promise<Agreed>>();
  auto answer = done->get_future();
  _registers.read(octets(name), deadline, _executor, [done](dannan::agree::Outcome outcome) { done->set_value(agreed(outcome)); });
  return answer.get();
}

}  // namespace manannan::daemon
