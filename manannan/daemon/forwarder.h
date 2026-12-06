//
// Manannan - distributed DNS backend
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
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "dannan/contract/time_source.h"
#include "dannan/crypto/ports.h"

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

// A recursor's exchange with a server over the network: UDP to `port`,
// again over TCP when the answer comes back truncated, each within
// `timeout`. It waits: run it off the io context.
std::function<std::optional<std::vector<std::uint8_t>>(const std::vector<std::uint8_t>& address, std::span<const std::uint8_t> query)> network_exchange(
    std::uint16_t port, std::chrono::milliseconds timeout);

// `response` for a client that asked `query` over UDP (unless `tcp`): cut to
// the client's own limit, truncated, when it is longer.
std::vector<std::uint8_t> fit_for_client(std::vector<std::uint8_t> response, std::span<const std::uint8_t> query, bool tcp);

class Forwarder {
 public:
  // `entropy`: the root's, for each query's ID; `time` decides when a cached
  // answer expires.
  Forwarder(boost::asio::io_context& io, ForwarderSettings settings, dannan::crypto::Entropy& entropy, const dannan::contract::TimeSource& time);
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
  dannan::crypto::Entropy& _entropy;
  std::shared_ptr<State> _state;
};

}  // namespace manannan::daemon
