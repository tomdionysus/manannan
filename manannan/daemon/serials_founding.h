//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The operator's act that founds the zone serials' space on nodes that already
// exist (Decision 157): asked for on any node, run in the background since it
// waits out old promises, one at a time here, its last answer kept to be read.
#pragma once

#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace manannan::daemon {

class SerialsFounding : public std::enable_shared_from_this<SerialsFounding> {
 public:
  // What the act found or did at one member, and why where it held the act.
  struct Member {
    enum class Outcome { opened, already_founded, not_served, held };
    std::string node;
    Outcome outcome = Outcome::held;
    std::string why{};
  };
  // `why` is empty when the space is founded.
  struct Answer {
    std::string why{};
    std::vector<Member> members{};
  };
  // `last` is the last act's answer on this node since it started.
  struct State {
    bool running = false;
    std::optional<Answer> last{};
  };
  // An act not begun, with the API's code for it.
  struct Refused : std::runtime_error {
    Refused(std::string code_, const std::string& why) : std::runtime_error(why), code(std::move(code_)) {}
    std::string code;
  };
  struct Parts {
    std::function<void(std::function<void(const Answer&)> done)> act;
    std::function<void(const std::string& line)> info;
    std::function<void(const std::string& line)> warn;
  };

  explicit SerialsFounding(Parts parts) : _parts(std::move(parts)) {}

  // Begins the act and returns; Refused ("founding") while one runs.
  void begin();
  State state() const;
  // An answer that comes after this is dropped.
  void stop();

 private:
  void finished(const Answer& answer);

  const Parts _parts;
  mutable std::mutex _mutex;
  State _state;
  bool _stopping = false;
};

}  // namespace manannan::daemon
