//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#pragma once
// Shared test support: a logger that records what it is given, environment
// variables set for one scope, a fake environment, files written inside the
// build tree, and the
// directories the build placed the plugins in.

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "dannan/config/config.h"
#include "manannan/loggers/logger.h"

namespace manannan::test {

class RecordingLogger final : public loggers::Logger {
 public:
  struct Entry {
    loggers::LogLevel level;
    std::string text;
  };

  void debug(const std::string& log) override { add(loggers::DEBUG, log); }
  void info(const std::string& log) override { add(loggers::INFO, log); }
  void warn(const std::string& log) override { add(loggers::WARN, log); }
  void error(const std::string& log) override { add(loggers::ERROR, log); }
  void raw(const std::string& log) override { add(loggers::INFO, log); }
  void set_level(loggers::LogLevel new_level) override { level = new_level; }
  std::shared_ptr<Logger> base_logger() override { return nullptr; }

  // Every message at the given level, in order.
  std::vector<std::string> at(loggers::LogLevel wanted) const {
    std::lock_guard lock(_mutex);
    std::vector<std::string> result;
    for (const auto& entry : _entries)
      if (entry.level == wanted) result.push_back(entry.text);
    return result;
  }

  bool logged(loggers::LogLevel wanted, const std::string& part) const {
    for (const auto& text : at(wanted))
      if (text.find(part) != std::string::npos) return true;
    return false;
  }

  std::optional<loggers::LogLevel> level;

 private:
  void add(loggers::LogLevel level_of, const std::string& text) {
    std::lock_guard lock(_mutex);
    _entries.push_back({level_of, text});
  }

  mutable std::mutex _mutex;
  std::vector<Entry> _entries;
};

// Sets (or, given nullopt, unsets) an environment variable until the end of the scope.
class ScopedEnvironment {
 public:
  ScopedEnvironment(std::string name, const std::optional<std::string>& value) : _name(std::move(name)) {
    if (const auto* old = std::getenv(_name.c_str())) _previous = old;
    if (value)
      ::setenv(_name.c_str(), value->c_str(), 1);
    else
      ::unsetenv(_name.c_str());
  }
  ~ScopedEnvironment() {
    if (_previous)
      ::setenv(_name.c_str(), _previous->c_str(), 1);
    else
      ::unsetenv(_name.c_str());
  }
  ScopedEnvironment(const ScopedEnvironment&) = delete;
  ScopedEnvironment& operator=(const ScopedEnvironment&) = delete;

 private:
  std::string _name;
  std::optional<std::string> _previous;
};

// The variables a test sets, and no others: the Environment port's fake.
class FakeEnvironment final : public dannan::config::Environment {
 public:
  std::optional<std::string> get(const std::string& name) const override {
    const auto found = variables.find(name);
    if (found == variables.end()) return std::nullopt;
    return found->second;
  }
  std::map<std::string, std::string> variables;
};

// A fresh directory for one test, inside the build tree.
inline std::filesystem::path work_directory(const std::string& name) {
  const auto path = std::filesystem::path(MANANNAN_TEST_WORK_DIR) / name;
  std::filesystem::remove_all(path);
  std::filesystem::create_directories(path);
  return path;
}

inline std::filesystem::path write_file(const std::filesystem::path& path, const std::string& text) {
  std::ofstream file(path, std::ios::trunc);
  file << text;
  return path;
}

inline bool contains(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }

}  // namespace manannan::test
