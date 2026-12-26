//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The daemon told how it stands with its cluster's founding by the file
// MANANNAN_TEST_STANDING names, so a whole-daemon test has a node wait, be
// founded, or join: "not_founded", "unfounded", "founded" (by this node's
// operator) or "joined". Built for the tests alone and installed nowhere.
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

#include "manannan/daemon/founding.h"
#include "manannan/daemon/node.h"

namespace {
using manannan::daemon::Standing;

class StandingFile final : public manannan::daemon::Founding {
 public:
  explicit StandingFile(std::filesystem::path path) : _path(std::move(path)), _word(read()) {}
  ~StandingFile() override { unwatch(); }

  Standing standing() const override {
    const auto now = word();
    return now == "not_founded" ? Standing::not_founded : now == "unfounded" ? Standing::unfounded : Standing::member;
  }
  bool founded_here() const override { return word() == "founded"; }
  std::string command() const override { return "the test's founding command"; }
  void watch(std::function<void()> changed) override {
    _watcher = std::jthread([this, changed = std::move(changed)](std::stop_token stop) {
      while (!stop.stop_requested()) {
        const auto now = read();
        const bool moved = !now.empty() && now != word();
        if (moved) {
          const std::lock_guard lock(_mutex);
          _word = now;
        }
        if (moved) changed();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
      }
    });
  }
  void unwatch() override { _watcher = {}; }

 private:
  std::string read() const {
    std::ifstream in(_path);
    std::string word;
    in >> word;
    return word;
  }
  std::string word() const {
    const std::lock_guard lock(_mutex);
    return _word;
  }

  std::filesystem::path _path;
  mutable std::mutex _mutex;
  std::string _word;
  std::jthread _watcher;
};
}  // namespace

int main(int argc, char** argv) {
  const char* path = std::getenv("MANANNAN_TEST_STANDING");
  StandingFile founding(path ? path : "");
  manannan::daemon::NodePorts ports;
  ports.founding = &founding;
  return manannan::daemon::run_node(argc, argv, std::move(ports));
}
