//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Registers the cluster agrees on, one name at a time: the port the zones'
// serials are agreed through (design (f) C), and its adapter over Dannan's
// agreement.

#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <chrono>
#include <functional>
#include <optional>
#include <string>

namespace dannan::agree {
class Registers;
}

namespace manannan::daemon {

// What an agreed change or read came to. Neither committed nor declined: not
// decided, and when `unknown` the change may have taken effect (read again).
struct Agreed {
  bool committed = false;            // the change took effect; a read: what a majority holds
  bool declined = false;             // the function declined: nothing changed
  bool unknown = false;              // not committed, and it may have taken effect
  std::optional<std::string> value;  // committed or declined: the name's value (none: absent)
  std::string why;                   // not committed: why
};

// Each call waits for its outcome, by its deadline, and must not run on the
// thread the agreement answers on.
class AgreedRegisters {
 public:
  // The name's value now (none: absent) in, its next out; none declines. It
  // may run more than once, so it is a pure function of what it is given.
  using Fn = std::function<std::optional<std::string>(const std::optional<std::string>& current)>;

  virtual ~AgreedRegisters() = default;
  virtual Agreed change(const std::string& name, const Fn& fn, std::chrono::milliseconds deadline) = 0;
  // A strict read: only what a majority holds.
  virtual Agreed read(const std::string& name, std::chrono::milliseconds deadline) = 0;
};

// Over one space of Dannan's agreed registers; each outcome is posted to
// `executor`, which must not be the caller's.
class DannanAgreedRegisters final : public AgreedRegisters {
 public:
  DannanAgreedRegisters(dannan::agree::Registers& registers, boost::asio::any_io_executor executor);
  Agreed change(const std::string& name, const Fn& fn, std::chrono::milliseconds deadline) override;
  Agreed read(const std::string& name, std::chrono::milliseconds deadline) override;

 private:
  dannan::agree::Registers& _registers;
  boost::asio::any_io_executor _executor;
};

}  // namespace manannan::daemon
