//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/forwarder.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <boost/asio.hpp>
#include <cerrno>
#include <cstring>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <utility>

#include "manannan/daemon/dns_server.h"
#include "manannan/dns/engine.h"
#include "manannan/dns/message.h"
#include "manannan/dns/writer.h"

namespace manannan::daemon {

namespace asio = boost::asio;
using asio::ip::tcp;
using asio::ip::udp;
using boost::system::error_code;

struct Forwarder::State {
  explicit State(const dannan::contract::TimeSource& source) : time(source) {}
  const dannan::contract::TimeSource& time;
  ForwarderSettings settings;
  std::vector<asio::ip::address> addresses;
  std::vector<std::uint16_t> ports;

  struct Entry {
    std::vector<std::uint8_t> response;
    std::chrono::steady_clock::time_point expires;
    std::list<std::string>::iterator order;
  };
  std::mutex mutex;
  std::map<std::string, Entry> cache;
  std::list<std::string> order;  // the oldest first

  std::optional<std::vector<std::uint8_t>> cached(const std::string& key) {
    const std::lock_guard lock(mutex);
    const auto found = cache.find(key);
    if (found == cache.end()) return std::nullopt;
    if (found->second.expires <= time.now()) {
      order.erase(found->second.order);
      cache.erase(found);
      return std::nullopt;
    }
    return found->second.response;
  }

  void keep(const std::string& key, std::vector<std::uint8_t> response, std::uint32_t ttl) {
    if (ttl == 0 || settings.cache_entries == 0) return;
    const std::lock_guard lock(mutex);
    if (const auto found = cache.find(key); found != cache.end()) {
      order.erase(found->second.order);
      cache.erase(found);
    }
    order.push_back(key);
    cache[key] = Entry{std::move(response), time.now() + std::chrono::seconds(ttl), std::prev(order.end())};
    while (cache.size() > settings.cache_entries) {
      cache.erase(order.front());
      order.pop_front();
    }
  }
};

namespace {

using State = Forwarder::State;

std::uint16_t random_id(dannan::crypto::Entropy& entropy) {
  std::array<std::uint8_t, 2> octets{};
  entropy.fill(octets);
  return static_cast<std::uint16_t>(octets[0] << 8 | octets[1]);
}

// The lowest TTL of what the response holds, capped: how long it may be kept.
std::uint32_t ttl_of(const dns::Message& m, std::uint32_t cap) {
  std::uint32_t ttl = cap;
  bool any = false;
  for (const auto* section : {&m.answers, &m.authorities})
    for (const auto& r : *section) {
      ttl = std::min(ttl, r.ttl);
      any = true;
    }
  return any ? ttl : 0;
}

// One query asked of the resolvers in turn, on a strand of its own.
class Exchange : public std::enable_shared_from_this<Exchange> {
 public:
  Exchange(asio::io_context& io, std::shared_ptr<State> state, std::vector<std::uint8_t> upstream, dns::Question question, bool tcp,
           std::function<void(std::optional<std::vector<std::uint8_t>>)> done)
      : _strand(asio::make_strand(io)),
        _state(std::move(state)),
        _upstream(std::move(upstream)),
        _question(std::move(question)),
        _tcp(tcp),
        _timer(_strand),
        _done(std::move(done)) {}

  void begin() {
    asio::post(_strand, [self = shared_from_this()] { self->next(); });
  }

 private:
  // The next resolver, or the end with none answering.
  void next() {
    if (_server >= _state->addresses.size()) return finish(std::nullopt);
    const auto address = _state->addresses[_server];
    const auto port = _state->ports[_server];
    ++_server;
    if (_tcp)
      ask_tcp(address, port);
    else
      ask_udp(address, port);
  }

  void arm() {
    _timer.expires_after(_state->settings.timeout);
    _timer.async_wait([self = shared_from_this()](const error_code& error) {
      if (error) return;
      error_code ignored;
      if (self->_udp) self->_udp->close(ignored);
      if (self->_stream) self->_stream->close(ignored);
    });
  }

  void ask_udp(const asio::ip::address& address, std::uint16_t port) {
    _udp = std::make_unique<udp::socket>(_strand);
    error_code error;
    _udp->open(address.is_v4() ? udp::v4() : udp::v6(), error);
    if (!error) _udp->connect(udp::endpoint(address, port), error);
    if (error) return next();
    arm();
    _udp->async_send(asio::buffer(_upstream), [self = shared_from_this(), address, port](const error_code& sent, std::size_t) {
      if (sent) return self->failed();
      self->_buffer.resize(dns::max_message_octets);
      self->_udp->async_receive(asio::buffer(self->_buffer), [self, address, port](const error_code& received, std::size_t size) {
        if (received) return self->failed();
        self->_buffer.resize(size);
        const auto verdict = self->check(self->_buffer);
        // Truncated: the same resolver over TCP, for the whole answer.
        if (verdict == Check::truncated) return self->ask_tcp(address, port);
        if (verdict == Check::good) return self->finish(self->_buffer);
        self->failed();
      });
    });
  }

  void ask_tcp(const asio::ip::address& address, std::uint16_t port) {
    _timer.cancel();
    _udp.reset();
    _stream = std::make_unique<tcp::socket>(_strand);
    arm();
    _stream->async_connect(tcp::endpoint(address, port), [self = shared_from_this()](const error_code& connected) {
      if (connected) return self->failed();
      self->_framed = {static_cast<std::uint8_t>(self->_upstream.size() >> 8), static_cast<std::uint8_t>(self->_upstream.size())};
      self->_framed.insert(self->_framed.end(), self->_upstream.begin(), self->_upstream.end());
      asio::async_write(*self->_stream, asio::buffer(self->_framed), [self](const error_code& written, std::size_t) {
        if (written) return self->failed();
        asio::async_read(*self->_stream, asio::buffer(self->_length), [self](const error_code& read, std::size_t) {
          if (read) return self->failed();
          self->_buffer.resize(std::size_t{self->_length[0]} << 8 | self->_length[1]);
          asio::async_read(*self->_stream, asio::buffer(self->_buffer), [self](const error_code& body, std::size_t) {
            if (body || self->check(self->_buffer) != Check::good) return self->failed();
            self->finish(self->_buffer);
          });
        });
      });
    });
  }

  enum class Check { good, truncated, bad };

  // A response to this query: its ID, QR, and the question echoed.
  Check check(const std::vector<std::uint8_t>& response) const {
    dns::Message m;
    if (dns::parse_message(response, m) != dns::ParseError::none || !m.header.qr) return Check::bad;
    if (response[0] != _upstream[0] || response[1] != _upstream[1]) return Check::bad;
    if (m.questions.size() != 1 || !(m.questions.front().name.lowered() == _question.name.lowered()) || m.questions.front().type != _question.type)
      return Check::bad;
    return m.header.tc ? Check::truncated : Check::good;
  }

  void failed() {
    _timer.cancel();
    error_code ignored;
    if (_udp) _udp->close(ignored);
    if (_stream) _stream->close(ignored);
    next();
  }

  void finish(std::optional<std::vector<std::uint8_t>> response) {
    _timer.cancel();
    error_code ignored;
    if (_udp) _udp->close(ignored);
    if (_stream) _stream->close(ignored);
    if (_done) std::exchange(_done, nullptr)(std::move(response));
  }

  asio::strand<asio::io_context::executor_type> _strand;
  std::shared_ptr<State> _state;
  std::vector<std::uint8_t> _upstream;
  dns::Question _question;
  bool _tcp;
  std::size_t _server = 0;
  asio::steady_timer _timer;
  std::unique_ptr<udp::socket> _udp;
  std::unique_ptr<tcp::socket> _stream;
  std::vector<std::uint8_t> _buffer;
  std::vector<std::uint8_t> _framed;
  std::array<std::uint8_t, 2> _length{};
  std::function<void(std::optional<std::vector<std::uint8_t>>)> _done;
};

}  // namespace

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

std::vector<std::uint8_t> fit_for_client(std::vector<std::uint8_t> response, std::span<const std::uint8_t> query, bool tcp) {
  if (tcp || response.empty()) return response;
  dns::Message m;
  std::size_t limit = 512;
  if (dns::parse_message(query, m, dns::ParseLimits{.max_records = 16}) == dns::ParseError::none && m.edns)
    limit = std::max<std::size_t>(m.edns->udp_payload_size, 512);
  return response.size() > limit ? dns::truncated(response) : response;
}

bool internal_address(const std::string& text) {
  error_code error;
  const auto address = asio::ip::make_address(text, error);
  if (error) return false;
  if (address.is_loopback()) return true;
  if (address.is_v4()) {
    const auto b = address.to_v4().to_bytes();
    return b[0] == 10 || (b[0] == 172 && (b[1] & 0xf0) == 16) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) ||
           (b[0] == 100 && (b[1] & 0xc0) == 64);
  }
  const auto b = address.to_v6().to_bytes();
  return (b[0] & 0xfe) == 0xfc || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80);
}

Forwarder::Forwarder(asio::io_context& io, ForwarderSettings settings, dannan::crypto::Entropy& entropy, const dannan::contract::TimeSource& time)
    : _io(io), _entropy(entropy), _state(std::make_shared<State>(time)) {
  _state->settings = std::move(settings);
  for (const auto& text : _state->settings.servers) {
    const auto [host, port] = parse_listen(text);
    _state->addresses.push_back(asio::ip::make_address(host));
    _state->ports.push_back(port);
  }
}

Forwarder::~Forwarder() = default;

void Forwarder::resolve(std::vector<std::uint8_t> query, bool tcp, std::function<void(std::vector<std::uint8_t>)> reply) {
  dns::Message m;
  if (dns::parse_message(query, m, dns::ParseLimits{.max_records = 16}) != dns::ParseError::none || m.questions.size() != 1) return reply({});
  const dns::Question question = m.questions.front();
  const bool dnssec_ok = m.edns && m.edns->dnssec_ok;
  // The client's own limit over UDP: an answer longer goes back truncated, and the client asks again over TCP.
  const std::size_t limit = tcp ? dns::max_message_octets : (m.edns ? std::max<std::size_t>(m.edns->udp_payload_size, 512) : 512);
  const std::string key = question.name.lowered().to_text() + "/" + std::to_string(question.type) + "/" + std::to_string(question.klass) + "/" +
                          (m.edns ? "e" : "") + (dnssec_ok ? "d" : "");
  const auto client_id = m.header.id;
  const auto deliver = [client_id, limit, reply](std::vector<std::uint8_t> response) {
    response[0] = static_cast<std::uint8_t>(client_id >> 8);
    response[1] = static_cast<std::uint8_t>(client_id);
    if (response.size() > limit) response = dns::truncated(response);
    reply(std::move(response));
  };
  if (auto hit = _state->cached(key)) return deliver(std::move(*hit));

  // Asked afresh, with an ID of its own and the client's question and DNSSEC wish.
  dns::Writer writer;
  writer.header().id = random_id(_entropy);
  writer.header().rd = true;
  writer.header().cd = m.header.cd;
  writer.add_question(question);
  if (m.edns) writer.add_edns(dns::Edns{.udp_payload_size = 1232, .dnssec_ok = dnssec_ok});
  const auto upstream = writer.finish();
  auto exchange =
      std::make_shared<Exchange>(_io, _state, upstream, question, tcp, [state = _state, key, deliver, m](std::optional<std::vector<std::uint8_t>> response) {
        if (!response) {
          // No resolver answered in time: SERVFAIL (RFC 1035 4.1.1).
          dns::Writer failure;
          failure.header().id = m.header.id;
          failure.header().qr = true;
          failure.header().rd = m.header.rd;
          failure.header().ra = true;
          failure.header().rcode = dns::rcode::servfail;
          failure.add_question(m.questions.front());
          return deliver(failure.finish());
        }
        dns::Message answer;
        if (dns::parse_message(*response, answer) == dns::ParseError::none) state->keep(key, *response, ttl_of(answer, state->settings.max_ttl));
        deliver(std::move(*response));
      });
  exchange->begin();
}

}  // namespace manannan::daemon
