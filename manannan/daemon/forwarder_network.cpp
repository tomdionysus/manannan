//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The recursor's network adapter: blocking sockets and their deadlines, on
// the steady clock. The IoC check lists this file; the root hands the
// exchange it makes to dns::Recursor.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <optional>
#include <utility>

#include "manannan/daemon/forwarder.h"
#include "manannan/dns/message.h"
#include "manannan/dns/writer.h"

namespace manannan::daemon {
namespace {

// A socket for `address` (4 or 16 octets) at `port`, connected, or -1; a
// non-blocking connect waited for within `timeout`.
int connected(const std::vector<std::uint8_t>& address, std::uint16_t port, int type, std::chrono::milliseconds timeout) {
  sockaddr_storage to{};
  socklen_t length = 0;
  if (address.size() == 4) {
    auto* in = reinterpret_cast<sockaddr_in*>(&to);
    in->sin_family = AF_INET;
    in->sin_port = htons(port);
    std::memcpy(&in->sin_addr, address.data(), 4);
    length = sizeof(sockaddr_in);
  } else if (address.size() == 16) {
    auto* in6 = reinterpret_cast<sockaddr_in6*>(&to);
    in6->sin6_family = AF_INET6;
    in6->sin6_port = htons(port);
    std::memcpy(&in6->sin6_addr, address.data(), 16);
    length = sizeof(sockaddr_in6);
  } else {
    return -1;
  }
  const int fd = ::socket(to.ss_family, type, 0);
  if (fd < 0) return -1;
  const int flags = ::fcntl(fd, F_GETFL, 0);
  ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&to), length) != 0 && errno != EINPROGRESS) {
    ::close(fd);
    return -1;
  }
  pollfd p{fd, POLLOUT, 0};
  int error = 0;
  socklen_t error_length = sizeof error;
  if (::poll(&p, 1, static_cast<int>(timeout.count())) != 1 || ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_length) != 0 || error != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

// Reads exactly `out.size()` octets within the deadline.
bool read_exactly(int fd, std::span<std::uint8_t> out, std::chrono::steady_clock::time_point deadline) {
  std::size_t got = 0;
  while (got < out.size()) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
    pollfd p{fd, POLLIN, 0};
    if (left <= 0 || ::poll(&p, 1, static_cast<int>(left)) != 1) return false;
    const auto n = ::recv(fd, out.data() + got, out.size() - got, 0);
    if (n <= 0) return false;
    got += static_cast<std::size_t>(n);
  }
  return true;
}

}  // namespace

std::function<std::optional<std::vector<std::uint8_t>>(const std::vector<std::uint8_t>&, std::span<const std::uint8_t>)> network_exchange(
    std::uint16_t port, std::chrono::milliseconds timeout) {
  return [port, timeout](const std::vector<std::uint8_t>& address, std::span<const std::uint8_t> query) -> std::optional<std::vector<std::uint8_t>> {
    std::vector<std::uint8_t> response(dns::max_message_octets);
    {
      const int fd = connected(address, port, SOCK_DGRAM, timeout);
      if (fd < 0) return std::nullopt;
      const auto deadline = std::chrono::steady_clock::now() + timeout;
      ssize_t size = -1;
      if (::send(fd, query.data(), query.size(), 0) == static_cast<ssize_t>(query.size())) {
        pollfd p{fd, POLLIN, 0};
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (left > 0 && ::poll(&p, 1, static_cast<int>(left)) == 1) size = ::recv(fd, response.data(), response.size(), 0);
      }
      ::close(fd);
      if (size < static_cast<ssize_t>(dns::header_octets)) return std::nullopt;
      response.resize(static_cast<std::size_t>(size));
      if ((response[2] & 0x02) == 0) return response;  // not truncated
    }
    // Truncated: the whole answer over TCP (RFC 7766).
    const int fd = connected(address, port, SOCK_STREAM, timeout);
    if (fd < 0) return std::nullopt;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::vector<std::uint8_t> framed{static_cast<std::uint8_t>(query.size() >> 8), static_cast<std::uint8_t>(query.size())};
    framed.insert(framed.end(), query.begin(), query.end());
    std::array<std::uint8_t, 2> length{};
    std::optional<std::vector<std::uint8_t>> out;
    if (::send(fd, framed.data(), framed.size(), 0) == static_cast<ssize_t>(framed.size()) && read_exactly(fd, length, deadline)) {
      std::vector<std::uint8_t> body(std::size_t{length[0]} << 8 | length[1]);
      if (read_exactly(fd, body, deadline)) out = std::move(body);
    }
    ::close(fd);
    return out;
  };
}

}  // namespace manannan::daemon
