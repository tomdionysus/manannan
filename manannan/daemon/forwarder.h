//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The internal resolver's forwarding (spec 8.4): a query for a name the
// cluster does not serve, asked of the resolvers the operator names, in
// turn, over the transport the client used, each with a deadline; the
// answer cached, bounded in entries and by its TTL. It runs on the io
// context and never waits: every step is asynchronous.
#pragma once
#include <boost/asio/io_context.hpp>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace manannan::daemon {

struct ForwarderSettings {
  std::vector<std::string> servers;  // ADDRESS:PORT, [ADDRESS]:PORT
  std::size_t cache_entries = 10000;
  std::chrono::milliseconds timeout{2000};
  std::uint32_t max_ttl = 86400;
};

// Whether `address` is one an internal resolver may listen on: loopback,
// private (RFC 1918, RFC 6598), link-local, or unique local (RFC 4193); a
// resolver is never offered on a public address (spec 8.4).
bool internal_address(const std::string& address);

class Forwarder {
 public:
  Forwarder(boost::asio::io_context& io, ForwarderSettings settings);
  ~Forwarder();
  Forwarder(const Forwarder&) = delete;
  Forwarder& operator=(const Forwarder&) = delete;

  // Answers `query` (over TCP when `tcp`), calling `reply` once, from the io
  // context, with the response: SERVFAIL when no resolver answers in time;
  // nothing when `query` cannot be read.
  void resolve(std::vector<std::uint8_t> query, bool tcp, std::function<void(std::vector<std::uint8_t>)> reply);

  struct State;

 private:
  boost::asio::io_context& _io;
  std::shared_ptr<State> _state;
};

}  // namespace manannan::daemon
