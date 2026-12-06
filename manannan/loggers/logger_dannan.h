//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The plugins' Logger, writing to Dannan's log: the node's sink, under a
// scope. The level is the sink's (log.level), so set_level changes nothing.
#pragma once
#include <dannan/status/log.h>

#include <memory>
#include <string>

#include "manannan/loggers/logger.h"

namespace manannan::loggers {

class LoggerDannan final : public Logger, public std::enable_shared_from_this<LoggerDannan> {
 public:
  explicit LoggerDannan(dannan::status::ScopedLogger log) : _log(std::move(log)) {}

  void debug(const std::string& log) override { _log.debug(log); }
  void info(const std::string& log) override { _log.info(log); }
  void warn(const std::string& log) override { _log.warn(log); }
  void error(const std::string& log) override { _log.error(log); }
  void raw(const std::string& log) override { _log.info(log); }
  void set_level(LogLevel) override {}
  std::shared_ptr<Logger> base_logger() override { return shared_from_this(); }

 private:
  dannan::status::ScopedLogger _log;
};

}  // namespace manannan::loggers
