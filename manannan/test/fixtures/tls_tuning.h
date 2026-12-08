//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The TLS tuning the root hands each connection, as the standard Suite's lists
// give it (X25519MLKEM768, ML-DSA-65), its relaxations' lines kept for the
// test to read.
#pragma once

#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "dannan/crypto/relaxation.h"
#include "dannan/listen/certificates.h"
#include "dannan/status/log.h"

namespace manannan::test {

// A Dannan sink that keeps every line, at every level, from any thread.
class RecordingSink final : public dannan::status::LogSink {
 public:
  struct Line {
    dannan::status::LogLevel level;
    std::string scope;
    std::string message;
  };
  bool enabled(dannan::status::LogLevel) const noexcept override { return true; }
  void write(dannan::status::LogLevel level, std::string_view scope, std::string_view message) override {
    std::lock_guard lock(_mutex);
    _lines.push_back(Line{level, std::string(scope), std::string(message)});
  }
  // Whether a line at `level` holds `text`.
  bool logged(dannan::status::LogLevel level, std::string_view text) const {
    std::lock_guard lock(_mutex);
    for (const auto& line : _lines)
      if (line.level == level && line.message.find(text) != std::string::npos) return true;
    return false;
  }

 private:
  mutable std::mutex _mutex;
  std::vector<Line> _lines;
};

// The Suite's lists, with no classical fallback, and the logger onto `sink`.
inline dannan::listen::TlsTuning suite_tuning(std::shared_ptr<RecordingSink> sink) {
  dannan::listen::TlsTuning tuning;
  tuning.groups = "X25519MLKEM768";
  tuning.signature_algorithms = "mldsa65";
  tuning.classical.logger.emplace(std::move(sink), "tls");
  return tuning;
}

// A relaxation by name, accepted unless `refuse`.
inline dannan::crypto::Relaxation relaxation(const char* name, const char* allows, bool refuse = false) { return {name, allows, refuse}; }

}  // namespace manannan::test
