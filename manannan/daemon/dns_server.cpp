//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/daemon/dns_server.h"

#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <boost/asio.hpp>
#include <condition_variable>
#include <cstring>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <variant>

#include "manannan/dns/transfer.h"

namespace manannan::daemon {

namespace asio = boost::asio;
using asio::ip::tcp;
using asio::ip::udp;
using boost::system::error_code;

namespace {

// A client's address as the engine and the limits read it: four octets for
// IPv4 (an IPv4-mapped IPv6 address included), sixteen for IPv6.
struct Octets {
  std::array<std::uint8_t, 16> bytes{};
  std::size_t size = 0;

  explicit Octets(const asio::ip::address& address) {
    if (address.is_v6() && !address.to_v6().is_v4_mapped()) {
      const auto v6 = address.to_v6().to_bytes();
      std::copy(v6.begin(), v6.end(), bytes.begin());
      size = 16;
    } else {
      const auto v4 = address.is_v4() ? address.to_v4().to_bytes() : asio::ip::make_address_v4(asio::ip::v4_mapped, address.to_v6()).to_bytes();
      std::copy(v4.begin(), v4.end(), bytes.begin());
      size = 4;
    }
  }
  std::span<const std::uint8_t> span() const { return {bytes.data(), size}; }
  std::string key() const { return {bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(size)}; }
};

std::uint32_t unix_seconds(const dannan::contract::WallClock& wall) { return static_cast<std::uint32_t>(wall.unix_ms() / 1000); }

std::uint64_t steady_seconds(const dannan::contract::TimeSource& time) {
  return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(time.now().time_since_epoch()).count());
}

using ReusePort = asio::detail::socket_option::boolean<SOL_SOCKET, SO_REUSEPORT>;
using ArrivalV4 = asio::detail::socket_option::boolean<IPPROTO_IP, IP_PKTINFO>;
using ArrivalV6 = asio::detail::socket_option::boolean<IPPROTO_IPV6, IPV6_RECVPKTINFO>;

// Who sent a datagram, and the address here that it came to, which its reply
// leaves from. With no source the kernel chooses one: right for a socket
// bound to one address, and for an arrival at a multicast IPv6 address.
struct Peer {
  udp::endpoint client;
  std::variant<std::monostate, in_pktinfo, in6_pktinfo> source;
};

// Room for either family's source as a control message.
struct alignas(cmsghdr) Control {
  std::array<std::uint8_t, CMSG_SPACE(sizeof(in6_pktinfo))> octets{};
};

// One datagram with the address it came to, on a socket with ArrivalV4 or
// ArrivalV6 set; nothing when none waits, or for a datagram's error.
std::optional<std::size_t> receive_datagram(int fd, std::span<std::uint8_t> buffer, Peer& peer) {
  Control control;
  iovec into{buffer.data(), buffer.size()};
  msghdr message{};
  message.msg_name = peer.client.data();
  message.msg_namelen = static_cast<socklen_t>(peer.client.capacity());
  message.msg_iov = &into;
  message.msg_iovlen = 1;
  message.msg_control = control.octets.data();
  message.msg_controllen = control.octets.size();
  const auto size = ::recvmsg(fd, &message, MSG_DONTWAIT);
  if (size < 0) return std::nullopt;
  peer.client.resize(message.msg_namelen);
  peer.source = std::monostate{};
  for (cmsghdr* header = CMSG_FIRSTHDR(&message); header != nullptr; header = CMSG_NXTHDR(&message, header)) {
    if (header->cmsg_level == IPPROTO_IP && header->cmsg_type == IP_PKTINFO) {
      in_pktinfo arrival{};
      std::memcpy(&arrival, CMSG_DATA(header), sizeof arrival);
      // ipi_spec_dst is the local address, for a broadcast too; the route chooses the interface.
      arrival.ipi_ifindex = 0;
      peer.source = arrival;
    } else if (header->cmsg_level == IPPROTO_IPV6 && header->cmsg_type == IPV6_PKTINFO) {
      in6_pktinfo arrival{};
      std::memcpy(&arrival, CMSG_DATA(header), sizeof arrival);
      if (IN6_IS_ADDR_MULTICAST(&arrival.ipi6_addr)) continue;  // LCOV_EXCL_LINE
      // A link-local address means nothing without its interface; for any other the route chooses.
      if (!IN6_IS_ADDR_LINKLOCAL(&arrival.ipi6_addr)) arrival.ipi6_ifindex = 0;
      peer.source = arrival;
    }
  }
  return static_cast<std::size_t>(size);
}

// Sends a reply to `peer` from the address it asked. A reply the socket's
// buffer cannot take is dropped, as the network might.
void send_datagram(int fd, std::span<const std::uint8_t> octets, const Peer& peer) {
  Control control;
  iovec from{const_cast<std::uint8_t*>(octets.data()), octets.size()};
  msghdr message{};
  message.msg_name = const_cast<sockaddr*>(peer.client.data());
  message.msg_namelen = static_cast<socklen_t>(peer.client.size());
  message.msg_iov = &from;
  message.msg_iovlen = 1;
  const auto leave_from = [&](int level, int type, const auto& source) {
    message.msg_control = control.octets.data();
    message.msg_controllen = CMSG_SPACE(sizeof source);
    cmsghdr* header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = level;
    header->cmsg_type = type;
    header->cmsg_len = CMSG_LEN(sizeof source);
    std::memcpy(CMSG_DATA(header), &source, sizeof source);
  };
  if (const auto* v4 = std::get_if<in_pktinfo>(&peer.source)) leave_from(IPPROTO_IP, IP_PKTINFO, *v4);
  if (const auto* v6 = std::get_if<in6_pktinfo>(&peer.source)) leave_from(IPPROTO_IPV6, IPV6_PKTINFO, *v6);
  ::sendmsg(fd, &message, MSG_DONTWAIT | MSG_NOSIGNAL);
}

}  // namespace

// What every listener and connection reaches: the settings, the secret, the
// limiter, the newest catalog and the register of what is live.
class Element {
 public:
  virtual ~Element() = default;
  // Has the element take the newest catalog on its strand. At most one
  // refresh is pending at a time, however often the catalog changes, so a
  // burst of changes cannot queue work ahead of the queries.
  void refresh() {
    if (!_refresh_pending.exchange(true)) post_refresh();
  }
  // Posts to the element's strand.
  virtual void close() = 0;

 protected:
  // Posts a handler that calls refreshing() and then reads Shared::current().
  virtual void post_refresh() = 0;
  // A change published after this is refreshed again.
  void refreshing() { _refresh_pending = false; }

 private:
  std::atomic<bool> _refresh_pending{false};
};

// The catalogs answered from: the public one and the internal networks', and
// each view's pair with the networks it answers.
struct Views {
  struct View {
    std::vector<Network> networks;
    std::shared_ptr<const dns::Catalog> outside;
    std::shared_ptr<const dns::Catalog> inside;
    std::string name{};
  };
  std::shared_ptr<const dns::Catalog> outside;
  std::shared_ptr<const dns::Catalog> inside;
  std::vector<View> views{};
};

// Whether a message is a dynamic update (RFC 2136 2.2: opcode 5).
bool is_update(std::span<const std::uint8_t> message) { return message.size() >= dns::header_octets && ((message[2] >> 3) & 0x0f) == 5; }

// The type a standard query with one question asks for; 0 for any other message.
std::uint16_t query_type(std::span<const std::uint8_t> message) {
  if (message.size() < dns::header_octets || (message[2] & 0xf8) != 0 || message[4] != 0 || message[5] != 1) return 0;
  std::size_t at = dns::header_octets;
  while (at < message.size() && message[at] != 0) {
    if ((message[at] & 0xc0) != 0) return 0;
    at += 1 + message[at];
  }
  if (at + 3 > message.size()) return 0;
  return static_cast<std::uint16_t>(message[at + 1] << 8 | message[at + 2]);
}

struct DnsServer::Shared {
  const dannan::contract::TimeSource* time = nullptr;
  const dannan::contract::WallClock* wall = nullptr;
  DnsServerSettings settings;
  DnsServer::UpdateHandler update;
  DnsServer::ResolveHandler resolve;
  DnsServer::TransferHandler transfer;
  std::vector<Network> internal_networks;
  dns::CookieSecret secret{};
  std::unique_ptr<dns::RateLimiter> limiter;

  // The catalog for a client at `address`.
  const std::shared_ptr<const dns::Catalog>& catalog_for(const Views& views, std::span<const std::uint8_t> address) const {
    bool internal = false;
    for (const auto& network : internal_networks) internal = internal || network.contains(address);
    for (const auto& view : views.views)
      for (const auto& network : view.networks)
        if (network.contains(address)) return internal ? view.inside : view.outside;
    return internal ? views.inside : views.outside;
  }

  // What a transfer to a client at `address` is served from: its view's
  // outside catalog, never the internal one, which a secondary would serve
  // to anyone (Decision 109), and the view's name ("" the default).
  std::pair<std::shared_ptr<const dns::Catalog>, std::string> transfer_view(const Views& views, std::span<const std::uint8_t> address) const {
    for (const auto& view : views.views)
      for (const auto& network : view.networks)
        if (network.contains(address)) return {view.outside, view.name};
    return {views.outside, std::string()};
  }

  std::mutex mutex;
  std::condition_variable idle;
  bool stopped = false;
  std::shared_ptr<const Views> latest = [] {
    auto empty = std::make_shared<const dns::Catalog>();
    return std::make_shared<const Views>(Views{empty, empty});
  }();
  std::vector<std::weak_ptr<Element>> elements;
  std::size_t live = 0;
  std::size_t connections = 0;
  std::map<std::string, std::size_t> per_client;
  std::vector<Bound> bound;
  std::uint64_t refused = 0;
  std::vector<std::string> refused_clients;

  // Registers an element, and gives it the catalog to answer from; nullptr
  // once the server is stopping.
  std::shared_ptr<const Views> enroll(std::weak_ptr<Element> element) {
    const std::lock_guard lock(mutex);
    if (stopped) return nullptr;
    std::erase_if(elements, [](const std::weak_ptr<Element>& e) { return e.expired(); });
    elements.push_back(std::move(element));
    ++live;
    return latest;
  }

  // The newest catalog, for an element's refresh: off the query path.
  std::shared_ptr<const Views> current() {
    const std::lock_guard lock(mutex);
    return latest;
  }

  void leave() {
    const std::lock_guard lock(mutex);
    --live;
    idle.notify_all();
  }

  // Whether one more TCP connection from `client` is within the bounds; one
  // past them is counted, and `address` noted once until taken.
  bool admit(const std::string& client, const std::string& address) {
    const std::lock_guard lock(mutex);
    if (stopped) return false;
    if (connections >= settings.tcp_connections || per_client[client] >= settings.tcp_per_client) {
      if (per_client[client] == 0) per_client.erase(client);
      ++refused;
      if (std::find(refused_clients.begin(), refused_clients.end(), address) == refused_clients.end()) refused_clients.push_back(address);
      return false;
    }
    ++connections;
    ++per_client[client];
    return true;
  }

  // The newest catalog, kept for what enrolls later, and what is live now.
  // The elements are handed out rather than used under the lock, since the
  // last reference to one may be dropped and its destructor takes the lock.
  std::vector<std::shared_ptr<Element>> publish(std::shared_ptr<const Views> catalog) {
    const std::lock_guard lock(mutex);
    latest = std::move(catalog);
    return alive();
  }

  std::vector<std::shared_ptr<Element>> stop() {
    const std::lock_guard lock(mutex);
    stopped = true;
    auto all = alive();
    elements.clear();
    return all;
  }

  std::vector<std::shared_ptr<Element>> alive() const {
    std::vector<std::shared_ptr<Element>> all;
    for (const auto& weak : elements)
      if (auto element = weak.lock()) all.push_back(std::move(element));
    return all;
  }  // LCOV_EXCL_LINE

  void release(const std::string& client) {
    const std::lock_guard lock(mutex);
    --connections;
    if (--per_client[client] == 0) per_client.erase(client);
  }
};

namespace {

using Shared = DnsServer::Shared;

class UdpListener : public Element, public std::enable_shared_from_this<UdpListener> {
 public:
  UdpListener(asio::io_context& io, std::shared_ptr<Shared> shared, const udp::endpoint& endpoint, bool reuse_port)
      : _shared(std::move(shared)), _socket(asio::make_strand(io)), _wildcard(endpoint.address().is_unspecified()) {
    _socket.open(endpoint.protocol());
    if (endpoint.address().is_v6()) _socket.set_option(asio::ip::v6_only(true));
    if (_wildcard && endpoint.address().is_v4()) _socket.set_option(ArrivalV4(true));
    if (_wildcard && endpoint.address().is_v6()) _socket.set_option(ArrivalV6(true));
    if (reuse_port) _socket.set_option(ReusePort(true));
    _socket.bind(endpoint);
    _socket.non_blocking(true);
  }
  ~UdpListener() override {
    if (_enrolled) _shared->leave();
  }

  udp::endpoint local() const { return _socket.local_endpoint(); }

  void begin() {
    asio::post(_socket.get_executor(), [self = shared_from_this()] {
      self->_catalog = self->_shared->enroll(self->weak_from_this());
      if (!self->_catalog) return;
      self->_enrolled = true;
      self->receive();
    });
  }

  void close() override {
    asio::post(_socket.get_executor(), [self = shared_from_this()] {
      error_code ignored;
      self->_socket.close(ignored);
    });
  }

 protected:
  void post_refresh() override {
    asio::post(_socket.get_executor(), [self = shared_from_this()] {
      self->refreshing();
      self->_catalog = self->_shared->current();
    });
  }

 private:
  void receive() {
    if (_wildcard) {
      _socket.async_wait(udp::socket::wait_read, [self = shared_from_this()](const error_code&) { self->readable(); });
      return;
    }
    _socket.async_receive_from(asio::buffer(_buffer), _from.client,
                               [self = shared_from_this()](const error_code& error, std::size_t size) { self->received(error, size); });
  }

  // What waits on a wildcard socket, a burst at most, so that a refresh or a
  // close on the strand is not held up by a stream of queries.
  void readable() {
    if (!_socket.is_open()) return;
    for (int i = 0; i < burst; ++i) {
      const auto size = receive_datagram(_socket.native_handle(), _buffer, _from);
      if (!size) break;
      answer(*size);
    }
    receive();
  }

  void received(const error_code& error, std::size_t size) {
    if (!_socket.is_open()) return;
    // A datagram's error (an ICMP unreachable reported back, say) ends only that datagram.
    if (!error) answer(size);
    receive();
  }

  void answer(std::size_t size) {
    const Octets client(_from.client.address());
    // An update goes to its handler, off the query path; the reply comes back to this socket's strand.
    if (_shared->update && is_update(std::span(_buffer.data(), size))) {
      if (_shared->limiter->decide(client.span(), steady_seconds(*_shared->time)) != dns::RateVerdict::answer) return;
      _shared->update(std::vector<std::uint8_t>(_buffer.begin(), _buffer.begin() + static_cast<std::ptrdiff_t>(size)),
                      std::vector<std::uint8_t>(client.span().begin(), client.span().end()), reply_later());
      return;
    }
    // IXFR over UDP (RFC 1995 2) goes to the transfer handler, rate limited as an update is; its first message is the answer.
    if (_shared->transfer && query_type(std::span(_buffer.data(), size)) == dns::rr_type_ixfr) {
      if (_shared->limiter->decide(client.span(), steady_seconds(*_shared->time)) != dns::RateVerdict::answer) return;
      auto [served, view] = _shared->transfer_view(*_catalog, client.span());
      _shared->transfer(std::vector<std::uint8_t>(_buffer.begin(), _buffer.begin() + static_cast<std::ptrdiff_t>(size)),
                        std::vector<std::uint8_t>(client.span().begin(), client.span().end()), false, std::move(served), std::move(view),
                        [reply = reply_later()](std::vector<std::vector<std::uint8_t>> messages) {
                          reply(messages.empty() ? std::vector<std::uint8_t>{} : std::move(messages.front()));
                        });
      return;
    }
    const dns::Cookies cookies{_shared->secret, unix_seconds(*_shared->wall)};
    auto reply = dns::answer(*_shared->catalog_for(*_catalog, client.span()), std::span(_buffer.data(), size), dns::Transport::udp,
                             dns::Client{client.span(), &cookies}, _shared->settings.engine);
    if (reply.octets.empty()) return;
    if (!reply.cookie_valid) {
      switch (_shared->limiter->decide(client.span(), steady_seconds(*_shared->time))) {
        case dns::RateVerdict::answer:
          break;
        case dns::RateVerdict::slip:
          reply.octets = dns::truncated(reply.octets);
          break;
        case dns::RateVerdict::drop:
          return;
      }
    }
    // A name in no zone here, on a resolver's listener: resolved, and the answer sent from this socket's strand.
    if (reply.outside_catalog && _shared->resolve) {
      _shared->resolve(std::vector<std::uint8_t>(_buffer.begin(), _buffer.begin() + static_cast<std::ptrdiff_t>(size)), false, reply_later());
      return;
    }
    send_datagram(_socket.native_handle(), reply.octets, _from);
  }

  // What a handler calls, from any thread, to answer the datagram in hand.
  std::function<void(std::vector<std::uint8_t>)> reply_later() {
    return [self = shared_from_this(), to = _from](std::vector<std::uint8_t> response) {
      asio::post(self->_socket.get_executor(), [self, to, response = std::move(response)] {
        if (response.empty() || !self->_socket.is_open()) return;
        send_datagram(self->_socket.native_handle(), response, to);
      });
    };
  }

  static constexpr int burst = 32;

  std::shared_ptr<Shared> _shared;
  udp::socket _socket;
  // Bound to every address: each datagram's own is read, and answered from.
  bool _wildcard;
  Peer _from;
  std::array<std::uint8_t, dns::max_message_octets> _buffer{};
  std::shared_ptr<const Views> _catalog;
  bool _enrolled = false;
};

class TcpConnection : public Element, public std::enable_shared_from_this<TcpConnection> {
 public:
  TcpConnection(tcp::socket socket, std::shared_ptr<Shared> shared, std::string client_key, const asio::ip::address& client)
      : _shared(std::move(shared)), _socket(std::move(socket)), _timer(_socket.get_executor()), _key(std::move(client_key)), _client(client) {}
  ~TcpConnection() override {
    _shared->release(_key);
    if (_enrolled) _shared->leave();
  }

  void begin() {
    asio::post(_socket.get_executor(), [self = shared_from_this()] {
      self->_catalog = self->_shared->enroll(self->weak_from_this());
      if (!self->_catalog) return self->shut();
      self->_enrolled = true;
      self->read_length();
    });
  }

  void close() override {
    asio::post(_socket.get_executor(), [self = shared_from_this()] { self->shut(); });
  }

 protected:
  void post_refresh() override {
    asio::post(_socket.get_executor(), [self = shared_from_this()] {
      self->refreshing();
      self->_catalog = self->_shared->current();
    });
  }

 private:
  void shut() {
    error_code ignored;
    _timer.cancel();
    _socket.close(ignored);
  }

  // Every read and write must finish within the timeout, or the connection ends.
  void arm() { arm(_shared->settings.tcp_timeout); }
  void arm(std::chrono::milliseconds timeout) {
    _timer.expires_after(timeout);
    _timer.async_wait([self = shared_from_this()](const error_code& error) {
      if (!error) self->shut();
    });
  }

  void read_length() {
    arm();
    asio::async_read(_socket, asio::buffer(_length), [self = shared_from_this()](const error_code& error, std::size_t) {
      if (error) return self->shut();
      const std::size_t size = (std::size_t{self->_length[0]} << 8) | self->_length[1];
      if (size < dns::header_octets) return self->shut();
      self->_query.resize(size);
      self->read_query();
    });
  }

  void read_query() {
    asio::async_read(_socket, asio::buffer(_query), [self = shared_from_this()](const error_code& error, std::size_t) {
      if (error) return self->shut();
      self->reply();
    });
  }

  void reply() {
    const Octets client(_client);
    // An update goes to its handler; this connection waits for the reply, under its timeout.
    if (_shared->update && is_update(_query)) {
      arm();
      _shared->update(_query, std::vector<std::uint8_t>(client.span().begin(), client.span().end()),
                      [self = shared_from_this()](std::vector<std::uint8_t> response) {
                        asio::post(self->_socket.get_executor(), [self, response = std::move(response)] {
                          if (response.empty()) return self->shut();
                          self->send(response);
                        });
                      });
      return;
    }
    // A zone transfer goes to its handler; its messages are written in turn.
    const std::uint16_t type = query_type(_query);
    if (_shared->transfer && (type == dns::rr_type_axfr || type == dns::rr_type_ixfr)) {
      arm();
      auto [served, view] = _shared->transfer_view(*_catalog, client.span());
      _shared->transfer(_query, std::vector<std::uint8_t>(client.span().begin(), client.span().end()), true, std::move(served), std::move(view),
                        [self = shared_from_this()](std::vector<std::vector<std::uint8_t>> messages) {
                          asio::post(self->_socket.get_executor(), [self, messages = std::move(messages)]() mutable {
                            if (messages.empty()) return self->shut();
                            self->_messages = std::move(messages);
                            self->send_messages(0);
                          });
                        });
      return;
    }
    const dns::Cookies cookies{_shared->secret, unix_seconds(*_shared->wall)};
    auto answer = dns::answer(*_shared->catalog_for(*_catalog, client.span()), _query, dns::Transport::tcp, dns::Client{client.span(), &cookies},
                              _shared->settings.engine);
    if (answer.octets.empty()) return shut();
    if (answer.outside_catalog && _shared->resolve) {
      arm();
      _shared->resolve(_query, true, [self = shared_from_this()](std::vector<std::uint8_t> response) {
        asio::post(self->_socket.get_executor(), [self, response = std::move(response)] {
          if (response.empty()) return self->shut();
          self->send(response);
        });
      });
      return;
    }
    send(answer.octets);
  }

  void send(const std::vector<std::uint8_t>& octets) {
    if (!_socket.is_open()) return;
    _reply.clear();
    _reply.push_back(static_cast<std::uint8_t>(octets.size() >> 8));
    _reply.push_back(static_cast<std::uint8_t>(octets.size()));
    _reply.insert(_reply.end(), octets.begin(), octets.end());
    arm();
    asio::async_write(_socket, asio::buffer(_reply), [self = shared_from_this()](const error_code& error, std::size_t) {
      if (error) return self->shut();
      self->read_length();
    });
  }

  // A transfer's messages from `next` on, each written within the transfer timeout; then the next query.
  void send_messages(std::size_t next) {
    if (!_socket.is_open()) return;
    if (next == _messages.size()) {
      _messages.clear();
      return read_length();
    }
    const auto& octets = _messages[next];
    _reply.clear();
    _reply.push_back(static_cast<std::uint8_t>(octets.size() >> 8));
    _reply.push_back(static_cast<std::uint8_t>(octets.size()));
    _reply.insert(_reply.end(), octets.begin(), octets.end());
    arm(_shared->settings.transfer_timeout);
    asio::async_write(_socket, asio::buffer(_reply), [self = shared_from_this(), next](const error_code& error, std::size_t) {
      if (error) return self->shut();
      self->send_messages(next + 1);
    });
  }

  std::shared_ptr<Shared> _shared;
  tcp::socket _socket;
  asio::steady_timer _timer;
  std::string _key;
  asio::ip::address _client;
  std::array<std::uint8_t, 2> _length{};
  std::vector<std::uint8_t> _query;
  std::vector<std::uint8_t> _reply;
  std::vector<std::vector<std::uint8_t>> _messages;
  std::shared_ptr<const Views> _catalog;
  bool _enrolled = false;
};

class TcpAcceptor : public Element, public std::enable_shared_from_this<TcpAcceptor> {
 public:
  TcpAcceptor(asio::io_context& io, std::shared_ptr<Shared> shared, const tcp::endpoint& endpoint)
      : _io(io), _shared(std::move(shared)), _acceptor(asio::make_strand(io)), _timer(_acceptor.get_executor()) {
    _acceptor.open(endpoint.protocol());
    if (endpoint.address().is_v6()) _acceptor.set_option(asio::ip::v6_only(true));
    _acceptor.set_option(asio::socket_base::reuse_address(true));
    _acceptor.bind(endpoint);
    _acceptor.listen();
  }
  ~TcpAcceptor() override {
    if (_enrolled) _shared->leave();
  }

  tcp::endpoint local() const { return _acceptor.local_endpoint(); }

 protected:
  // It answers nothing itself: its connections take the catalog.
  void post_refresh() override {}

 public:
  void begin() {
    asio::post(_acceptor.get_executor(), [self = shared_from_this()] {
      // The acceptor answers nothing itself, but is closed on stop like the rest.
      if (!self->_shared->enroll(self->weak_from_this())) return;
      self->_enrolled = true;
      self->accept();
    });
  }

  void close() override {
    asio::post(_acceptor.get_executor(), [self = shared_from_this()] {
      error_code ignored;
      self->_timer.cancel();
      self->_acceptor.close(ignored);
    });
  }

 private:
  void accept() {
    const asio::any_io_executor executor = asio::make_strand(_io);
    _acceptor.async_accept(executor, [self = shared_from_this()](const error_code& error, tcp::socket socket) {
      if (!self->_acceptor.is_open()) return;
      if (error) {
        // Out of descriptors, say: try again shortly rather than spin.
        self->_timer.expires_after(std::chrono::milliseconds(100));
        self->_timer.async_wait([self](const error_code& waited) {
          if (!waited) self->accept();
        });
        return;
      }
      error_code peer_error;
      const auto peer = socket.remote_endpoint(peer_error);
      if (!peer_error) {
        const Octets client(peer.address());
        if (self->_shared->admit(client.key(), peer.address().to_string()))
          std::make_shared<TcpConnection>(std::move(socket), self->_shared, client.key(), peer.address())->begin();
      }
      self->accept();
    });
  }

  asio::io_context& _io;
  std::shared_ptr<Shared> _shared;
  tcp::acceptor _acceptor;
  asio::steady_timer _timer;
  bool _enrolled = false;
};

}  // namespace

std::pair<std::string, std::uint16_t> parse_listen(const std::string& text) {
  std::string host;
  std::string port;
  if (text.starts_with("[")) {
    const auto close = text.find("]:");
    if (close == std::string::npos) throw std::invalid_argument("not [ADDRESS]:PORT: " + text);
    host = text.substr(1, close - 1);
    port = text.substr(close + 2);
  } else {
    const auto colon = text.rfind(':');
    if (colon == std::string::npos || text.find(':') != colon) throw std::invalid_argument("not ADDRESS:PORT: " + text);
    host = text.substr(0, colon);
    port = text.substr(colon + 1);
  }
  error_code error;
  asio::ip::make_address(host, error);
  if (error) throw std::invalid_argument("not an IP address: " + text);
  if (port.empty() || port.size() > 5 || port.find_first_not_of("0123456789") != std::string::npos || std::stoul(port) > 65535)
    throw std::invalid_argument("not a port: " + text);
  return {host, static_cast<std::uint16_t>(std::stoul(port))};
}

bool Network::contains(std::span<const std::uint8_t> candidate) const {
  if (candidate.size() != size) return false;
  for (std::size_t i = 0; i < size; ++i) {
    const int keep = std::clamp(static_cast<int>(prefix) - static_cast<int>(8 * i), 0, 8);
    const auto mask = static_cast<std::uint8_t>(0xff00 >> keep);
    if ((candidate[i] & mask) != (address[i] & mask)) return false;
  }
  return true;
}

Network parse_network(const std::string& text) {
  const auto slash = text.find('/');
  if (slash == std::string::npos) throw std::invalid_argument("not ADDRESS/PREFIX: " + text);
  error_code error;
  const auto address = asio::ip::make_address(text.substr(0, slash), error);
  const std::string bits = text.substr(slash + 1);
  if (error || bits.empty() || bits.size() > 3 || bits.find_first_not_of("0123456789") != std::string::npos)
    throw std::invalid_argument("not ADDRESS/PREFIX: " + text);
  const Octets octets(address);
  Network network;
  std::copy(octets.bytes.begin(), octets.bytes.end(), network.address.begin());
  network.size = octets.size;
  network.prefix = static_cast<unsigned>(std::stoul(bits));
  if (network.prefix > 8 * network.size) throw std::invalid_argument("a prefix longer than the address: " + text);
  return network;
}

DnsServer::DnsServer(asio::io_context& io, DnsServerSettings settings, dannan::crypto::Entropy& entropy, const dannan::contract::TimeSource& time,
                     const dannan::contract::WallClock& wall)
    : _io(io), _shared(std::make_shared<Shared>()) {
  _shared->time = &time;
  _shared->wall = &wall;
  _shared->settings = std::move(settings);
  for (const auto& text : _shared->settings.internal_networks) _shared->internal_networks.push_back(parse_network(text));
  entropy.fill(_shared->secret);
  dns::CookieSecret key{};
  entropy.fill(key);
  _shared->limiter = std::make_unique<dns::RateLimiter>(_shared->settings.rate, key);
}

DnsServer::~DnsServer() { stop(); }

void DnsServer::on_update(UpdateHandler handler) { _shared->update = std::move(handler); }

void DnsServer::on_resolve(ResolveHandler handler) { _shared->resolve = std::move(handler); }

void DnsServer::on_transfer(TransferHandler handler) { _shared->transfer = std::move(handler); }

void DnsServer::start() {
  std::vector<std::shared_ptr<UdpListener>> udp_listeners;
  std::vector<std::shared_ptr<TcpAcceptor>> tcp_acceptors;
  std::vector<Bound> bound;
  const std::size_t sockets = std::max<std::size_t>(_shared->settings.udp_sockets, 1);
  for (const auto& text : _shared->settings.listen) {
    const auto [host, wanted] = parse_listen(text);
    const auto address = asio::ip::make_address(host);
    // A free port (0) is free for UDP; the same number for TCP is a separate
    // port that may be taken, so a few tries are made before giving up.
    for (int attempt = 0;; ++attempt) {
      const std::size_t udp_before = udp_listeners.size();
      try {
        std::uint16_t port = wanted;
        for (std::size_t i = 0; i < sockets; ++i) {
          udp_listeners.push_back(std::make_shared<UdpListener>(_io, _shared, udp::endpoint(address, port), sockets > 1));
          port = udp_listeners.back()->local().port();
        }
        tcp_acceptors.push_back(std::make_shared<TcpAcceptor>(_io, _shared, tcp::endpoint(address, port)));
        bound.push_back({host, port, false});
        bound.push_back({host, port, true});
        break;
      } catch (const boost::system::system_error& error) {
        udp_listeners.resize(udp_before);
        if (wanted == 0 && error.code() == boost::asio::error::address_in_use && attempt < 8) continue;
        throw std::runtime_error("cannot listen for DNS on " + text + ": " + error.code().message());
      }
    }
  }
  {
    const std::lock_guard lock(_shared->mutex);
    _shared->bound = bound;
  }
  for (const auto& listener : udp_listeners) listener->begin();
  for (const auto& acceptor : tcp_acceptors) acceptor->begin();
}

void DnsServer::serve(std::shared_ptr<const dns::Catalog> catalog, std::shared_ptr<const dns::Catalog> internal, std::vector<ViewCatalogs> view_catalogs) {
  if (!internal) internal = catalog;
  Views built{std::move(catalog), std::move(internal)};
  for (auto& view : view_catalogs) {
    Views::View entry;
    entry.outside = std::move(view.catalog);
    entry.inside = view.internal ? std::move(view.internal) : entry.outside;
    entry.name = std::move(view.name);
    for (const auto& text : view.networks) {
      try {
        entry.networks.push_back(parse_network(text));
      } catch (const std::invalid_argument&) {
        // A network that cannot be read selects no one.
      }
    }
    built.views.push_back(std::move(entry));
  }
  auto views = std::make_shared<const Views>(std::move(built));
  // Each element reads the newest when its refresh runs, so order needs no lock here.
  for (const auto& element : _shared->publish(std::move(views))) element->refresh();
}

void DnsServer::stop() {
  for (const auto& element : _shared->stop()) element->close();
  std::unique_lock lock(_shared->mutex);
  _shared->idle.wait_for(lock, std::chrono::seconds(1), [&] { return _shared->live == 0; });
}

std::vector<Bound> DnsServer::bound() const {
  const std::lock_guard lock(_shared->mutex);
  return _shared->bound;
}

std::uint64_t DnsServer::refused_connections() const {
  const std::lock_guard lock(_shared->mutex);
  return _shared->refused;
}

std::vector<std::string> DnsServer::take_refused_clients() {
  const std::lock_guard lock(_shared->mutex);
  return std::exchange(_shared->refused_clients, {});
}

}  // namespace manannan::daemon
