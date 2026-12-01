//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/service.h"

#include <algorithm>
#include <stdexcept>
namespace manannan::daemon {
std::string describe(std::chrono::milliseconds duration) {
  using namespace std::chrono;
  if (duration.count() <= 0) return "0ms";
  const auto h = duration_cast<hours>(duration);
  const auto m = duration_cast<minutes>(duration - h);
  const auto s = duration_cast<seconds>(duration - h - m);
  const auto ms = duration - h - m - s;
  std::string text;
  if (h.count()) text += std::to_string(h.count()) + "h";
  if (m.count()) text += std::to_string(m.count()) + "m";
  if (s.count()) text += std::to_string(s.count()) + "s";
  if (ms.count()) text += std::to_string(ms.count()) + "ms";
  return text;
}

Service::Service(SourcePlugin& source, std::vector<Registry> registries, std::chrono::milliseconds cadence, Clock& clock,
                 std::shared_ptr<loggers::Logger> logger)
    : _source(source), _registries(std::move(registries)), _cadence(cadence), _clock(clock), _logger(std::move(logger)) {}

std::chrono::milliseconds Service::backoff(unsigned failures) const {
  // A cadence too long to double safely is not stretched.
  if (_cadence > std::chrono::milliseconds::max() / (4 * max_backoff_factor)) return _cadence;
  const auto exponent = std::min(failures == 0 ? 0u : failures - 1, 31u);
  return _cadence * std::min<long long>(1LL << exponent, max_backoff_factor);
}

std::string Service::retry_note(unsigned failures, std::chrono::milliseconds delay) const {
  if (failures == retry_budget)
    return "; parked after " + std::to_string(failures) + " failures: retrying every " + describe(delay) +
           ", when the value changes, or at once on reload (SIGHUP)";
  return "; retrying in " + describe(delay);
}

std::size_t Service::reconcile() {
  _logger->debug("loading value from source");
  const auto ipv4 = _source.get_value();
  if (ipv4.empty()) throw std::runtime_error("source returned an empty value");
  _logger->debug("source value is " + ipv4);

  // The source is asked for IPv6 only when a record keeps it; a failure there
  // is the AAAA records' alone.
  bool wants_ipv6 = false;
  for (const auto& registry : _registries) {
    for (const auto& record : registry.plugin->records()) {
      const auto families = registry.plugin->families(record);
      wants_ipv6 = wants_ipv6 || std::find(families.begin(), families.end(), AddressFamily::ipv6) != families.end();
    }
  }
  // A caller recording what the node sees asks for both families.
  wants_ipv6 = wants_ipv6 || static_cast<bool>(_on_observed);
  std::string ipv6;
  std::string ipv6_error;
  if (wants_ipv6) {
    try {
      ipv6 = _source.get_ipv6_value();
      _logger->debug(ipv6.empty() ? std::string("the source has no IPv6 address") : "source IPv6 value is " + ipv6);
    } catch (const std::exception& error) {
      ipv6_error = error.what();
    }
  }

  if (_on_observed) {
    try {
      _on_observed(ipv4, ipv6);
    } catch (const std::exception& error) {
      _logger->warn(std::string("recording this node's address: ") + error.what());
    }
  }

  // A new value is the event that could change a failing record's answer.
  const auto desired_now = ipv4 + " " + ipv6;
  if (desired_now != _last_desired) {
    for (auto& [label, retry] : _retries) retry.next = {};
    _last_desired = desired_now;
  }
  const auto now = _clock.now();
  std::size_t failures = 0;
  for (const auto& registry : _registries) {
    for (const auto& record : registry.plugin->records()) {
      for (const auto family : registry.plugin->families(record)) {
        const bool v6 = family == AddressFamily::ipv6;
        const auto label = registry.name + ":" + record + (v6 ? " AAAA" : "");
        const auto& desired = v6 ? ipv6 : ipv4;
        if (v6 && desired.empty() && ipv6_error.empty()) continue;  // nothing to publish, and nothing failed
        const auto found = _retries.find(label);
        if (found != _retries.end() && now < found->second.next) {
          _logger->debug(label + " waits for its retry");
          continue;
        }
        try {
          if (v6 && !ipv6_error.empty()) throw std::runtime_error("the source's IPv6 address: " + ipv6_error);
          const auto registered = registry.plugin->get_address(record, family);
          if (registered == desired) {
            _logger->debug(label + " is current: " + desired);
          } else {
            _logger->debug(label + " is '" + registered + "'; setting " + desired);
            registry.plugin->set_address(record, family, desired);
            _logger->info("set " + label + " to " + desired);
          }
          if (found != _retries.end()) {
            _logger->info(label + " recovered after " + std::to_string(found->second.failures) + " failures");
            _retries.erase(found);
          }
        } catch (const std::exception& error) {
          ++failures;
          auto& retry = _retries[label];
          ++retry.failures;
          const auto delay = backoff(retry.failures);
          retry.next = now + delay;
          _logger->error(label + ": " + error.what() + retry_note(retry.failures, delay));
        }
      }
    }
  }
  return failures;
}

int Service::run(Wake& wake) {
  // A failing source backs off and parks like a record; the next cycle is a
  // cadence after the last one ended, or the source's back-off.
  unsigned source_failures = 0;
  const auto attempt = [&] {
    try {
      reconcile();
      if (source_failures) _logger->info("the source recovered after " + std::to_string(source_failures) + " failures");
      source_failures = 0;
    } catch (const std::exception& error) {
      ++source_failures;
      _logger->error(error.what() + retry_note(source_failures, backoff(source_failures)));
    }
    if (_on_cycle) _on_cycle();
    return _clock.now() + (source_failures ? backoff(source_failures) : _cadence);
  };

  auto next_run = attempt();
  while (!wake.stopping() && !wake.reconfiguring()) {
    if (wake.take_retry()) {
      _logger->info("reload: retrying every record now");
      for (auto& [label, state] : _retries) state.next = {};
      next_run = attempt();
      continue;
    }
    if (_clock.now() >= next_run) {
      next_run = attempt();
      continue;
    }
    _clock.wait_until(next_run, wake);
  }
  if (wake.stopping()) _logger->info("shutting down");
  return 0;
}
}  // namespace manannan::daemon
