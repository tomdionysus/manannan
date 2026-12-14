//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The DNS server's listeners on loopback, with the io context on threads of
// its own as the daemon runs it: UDP and TCP answered, the catalog swapped
// while queries are answered, rate limiting with its slip, a valid cookie
// exempt, TCP bounded per client and by its timeout (connections closed past
// the bound counted and their clients named), transfers handed to their
// handler with each message written in time, and a stop that closes
// everything. Clauses proved: RFC 1035 4.2.1 and 4.2.2 (UDP, and TCP with a
// two-octet length, several queries on one connection); RFC 7766 6.2.3
// (idle connections closed by the server).

#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <cerrno>
#include <chrono>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "fixtures/clocks.h"
#include "fixtures/crypto.h"
#include "fixtures/dns_zone.h"
#include "manannan/daemon/dns_server.h"
#include "manannan/dns/message.h"
#include "manannan/dns/transfer.h"
#include "manannan/dns/writer.h"

namespace {
using manannan::daemon::DnsServer;
using manannan::daemon::DnsServerSettings;
using manannan::daemon::parse_listen;
using manannan::dns::Catalog;
using manannan::dns::Edns;
using manannan::dns::Message;
using manannan::dns::parse_message;
using manannan::dns::ParseError;
using manannan::dns::Question;
using manannan::dns::Record;
using manannan::dns::Writer;
using manannan::dns::Zone;
using manannan::test::a_rdata;
using manannan::test::dns_name;
using manannan::test::name_rdata;
using manannan::test::record;
using manannan::test::soa_rdata;
namespace rr_type = manannan::dns::rr_type;
namespace rcode = manannan::dns::rcode;

std::shared_ptr<const Catalog> catalog_with(std::uint8_t address) {
  auto catalog = std::make_shared<Catalog>();
  catalog->add(std::make_shared<const Zone>(dns_name("example.com"),
                                            std::vector<Record>{
                                                record("example.com", rr_type::soa, 3600, soa_rdata("ns1.example.com", "admin.example.com", 300)),
                                                record("example.com", rr_type::ns, 3600, name_rdata("ns1.example.com")),
                                                record("www.example.com", rr_type::a, 60, a_rdata(address)),
                                            },
                                            nullptr));
  return catalog;
}

// The daemon's io context: several threads, as node.io_threads gives.
class Io {
 public:
  Io() : _work(boost::asio::make_work_guard(_io)) {
    for (int i = 0; i < 3; ++i) _threads.emplace_back([this] { _io.run(); });
  }
  ~Io() {
    _work.reset();
    _io.stop();
    for (auto& thread : _threads) thread.join();
  }
  boost::asio::io_context& io() { return _io; }

 private:
  boost::asio::io_context _io;
  boost::asio::executor_work_guard<boost::asio::io_context::executor_type> _work;
  std::vector<std::thread> _threads;
};

std::vector<std::uint8_t> query(std::uint16_t id, const std::string& name = "www.example.com", std::optional<Edns> edns = std::nullopt) {
  Writer writer;
  writer.header().id = id;
  EXPECT_TRUE(writer.add_question(Question{dns_name(name), rr_type::a, manannan::dns::rr_class::in}));
  if (edns) {
    EXPECT_TRUE(writer.add_edns(*edns));
  }
  return writer.finish();
}

Message read(const std::vector<std::uint8_t>& octets) {
  Message message;
  EXPECT_EQ(parse_message(octets, message), ParseError::none);
  return message;
}

// A POSIX socket to the server, with a receive timeout, closed on scope exit.
class Client {
 public:
  Client(int type, int family) : _fd(::socket(family, type, 0)), _family(family) {
    if (_fd < 0) throw std::runtime_error("no socket");
    timeval timeout{0, 500000};
    ::setsockopt(_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
  }
  ~Client() { ::close(_fd); }
  Client(const Client&) = delete;
  Client& operator=(const Client&) = delete;

  bool connect(const std::string& address, std::uint16_t port) {
    if (_family == AF_INET) {
      sockaddr_in to{};
      to.sin_family = AF_INET;
      to.sin_port = htons(port);
      ::inet_pton(AF_INET, address.c_str(), &to.sin_addr);
      return ::connect(_fd, reinterpret_cast<sockaddr*>(&to), sizeof to) == 0;
    }
    sockaddr_in6 to{};
    to.sin6_family = AF_INET6;
    to.sin6_port = htons(port);
    ::inet_pton(AF_INET6, address.c_str(), &to.sin6_addr);
    return ::connect(_fd, reinterpret_cast<sockaddr*>(&to), sizeof to) == 0;
  }

  void send(const std::vector<std::uint8_t>& octets) { ASSERT_EQ(::send(_fd, octets.data(), octets.size(), 0), static_cast<ssize_t>(octets.size())); }

  // One datagram, or nothing by the timeout.
  std::optional<std::vector<std::uint8_t>> receive() {
    std::vector<std::uint8_t> buffer(65535);
    const auto size = ::recv(_fd, buffer.data(), buffer.size(), 0);
    if (size < 0) return std::nullopt;
    buffer.resize(static_cast<std::size_t>(size));
    return buffer;
  }

  // TCP: a message with its two-octet length.
  void send_framed(const std::vector<std::uint8_t>& octets) {
    std::vector<std::uint8_t> framed{static_cast<std::uint8_t>(octets.size() >> 8), static_cast<std::uint8_t>(octets.size())};
    framed.insert(framed.end(), octets.begin(), octets.end());
    send(framed);
  }

  // TCP: the next framed message, or nothing when the connection ends or times out.
  std::optional<std::vector<std::uint8_t>> receive_framed() {
    std::vector<std::uint8_t> length(2);
    if (!read_exactly(length)) return std::nullopt;
    std::vector<std::uint8_t> body((std::size_t{length[0]} << 8) | length[1]);
    if (!read_exactly(body)) return std::nullopt;
    return body;
  }

  // TCP: whether the server ended the connection (a read of zero octets).
  bool closed_by_server() {
    std::uint8_t octet = 0;
    for (int i = 0; i < 10; ++i) {
      const auto size = ::recv(_fd, &octet, 1, 0);
      if (size == 0) return true;
      if (size < 0 && errno == ECONNRESET) return true;
    }
    return false;
  }

 private:
  bool read_exactly(std::vector<std::uint8_t>& out) {
    std::size_t at = 0;
    while (at < out.size()) {
      const auto size = ::recv(_fd, out.data() + at, out.size() - at, 0);
      if (size <= 0) return false;
      at += static_cast<std::size_t>(size);
    }
    return true;
  }

  int _fd;
  int _family;
};

std::uint16_t port_of(const DnsServer& server, bool tcp, const std::string& address = "127.0.0.1") {
  for (const auto& bound : server.bound())
    if (bound.tcp == tcp && bound.address == address) return bound.port;
  return 0;
}

// The reference's bounds (Knot 3.6): tcp-idle-timeout 10 s, tcp-io-timeout
// 500 ms (which covers outgoing zone transfers). No default below BIND's 150
// TCP clients. Sixteen a client is Manannan's own bound, above Knot's
// background-workers (at most 10) and BIND's transfers-per-ns (2), so a
// secondary's transfers are never refused below what either allows.
TEST(DnsServer, TcpBoundsFollowTheReference) {
  const DnsServerSettings defaults;
  EXPECT_GE(defaults.tcp_connections, 150u);
  EXPECT_EQ(defaults.tcp_connections, 256u);
  EXPECT_EQ(defaults.tcp_per_client, 16u);
  EXPECT_EQ(defaults.tcp_timeout, std::chrono::milliseconds(10000));
  EXPECT_EQ(defaults.transfer_timeout, std::chrono::milliseconds(500));
}

TEST(DnsServer, ReadsListenAddresses) {
  EXPECT_EQ(parse_listen("127.0.0.1:53"), (std::pair<std::string, std::uint16_t>{"127.0.0.1", 53}));
  EXPECT_EQ(parse_listen("[::]:5353"), (std::pair<std::string, std::uint16_t>{"::", 5353}));
  for (const char* bad : {"127.0.0.1", "[::]53", "::1:53", "host.example:53", "127.0.0.1:", "127.0.0.1:65536", "127.0.0.1:5x", "[::1]:123456"})
    EXPECT_THROW(parse_listen(bad), std::invalid_argument) << bad;
}

TEST(DnsServer, AnswersOverUdpAndTcpFromTheCatalogServed) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServer server(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0", "[::1]:0"}}, entropy, clocks.time, clocks.wall);
  server.start();
  ASSERT_EQ(server.bound().size(), 4u);
  const std::uint16_t port = port_of(server, false);
  EXPECT_EQ(port_of(server, true), port);
  // Each address takes a free port of its own, the same for UDP and TCP.
  EXPECT_EQ(port_of(server, false, "::1"), port_of(server, true, "::1"));

  // Before any catalog: REFUSED.
  Client udp(SOCK_DGRAM, AF_INET);
  ASSERT_TRUE(udp.connect("127.0.0.1", port));
  udp.send(query(1));
  auto reply = udp.receive();
  ASSERT_TRUE(reply);
  EXPECT_EQ(read(*reply).header.rcode, rcode::refused);

  server.serve(catalog_with(10));
  // The swap is posted to each strand; the next query sees it.
  for (int attempt = 0; attempt < 50; ++attempt) {
    udp.send(query(2));
    reply = udp.receive();
    ASSERT_TRUE(reply);
    if (read(*reply).header.rcode == rcode::noerror) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  Message m = read(*reply);
  EXPECT_EQ(m.header.id, 2);
  EXPECT_TRUE(m.header.aa);
  ASSERT_EQ(m.answers.size(), 1u);
  EXPECT_EQ(m.answers.front().rdata, a_rdata(10));

  // TCP, over IPv6, two queries on one connection.
  Client tcp(SOCK_STREAM, AF_INET6);
  ASSERT_TRUE(tcp.connect("::1", port_of(server, true, "::1")));
  tcp.send_framed(query(3));
  tcp.send_framed(query(4));
  for (const std::uint16_t id : {std::uint16_t{3}, std::uint16_t{4}}) {
    const auto framed = tcp.receive_framed();
    ASSERT_TRUE(framed);
    m = read(*framed);
    EXPECT_EQ(m.header.id, id);
    EXPECT_EQ(m.answers.size(), 1u);
  }
  // A length shorter than a header ends the connection.
  tcp.send({0, 3, 1, 2, 3});
  EXPECT_TRUE(tcp.closed_by_server());
  server.stop();
}

TEST(DnsServer, SwapsTheCatalogWhileAnswering) {
  // No thread runs the context: the test does, so that what is posted waits until it says.
  boost::asio::io_context io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServer server(io, DnsServerSettings{.listen = {"127.0.0.1:0"}, .rate = {.responses_per_second = 0}}, entropy, clocks.time, clocks.wall);
  server.start();
  server.serve(catalog_with(1));
  io.poll();
  Client udp(SOCK_DGRAM, AF_INET);
  EXPECT_TRUE(udp.connect("127.0.0.1", port_of(server, false)));
  // Runs what is posted and the query that waits, and gives its answer's address.
  const auto answered = [&](std::uint16_t id) -> std::vector<std::uint8_t> {
    io.run_one_for(std::chrono::seconds(5));
    io.poll();
    const auto reply = udp.receive();
    if (!reply) return {};
    const Message m = read(*reply);
    EXPECT_EQ(m.header.id, id);
    return m.answers.size() == 1 ? m.answers.front().rdata : std::vector<std::uint8_t>{};
  };

  // A query waits at the socket while three changes are made and none is taken: it is answered, from the one before them or the last.
  udp.send(query(1));
  for (const std::uint8_t address : {std::uint8_t{2}, std::uint8_t{3}, std::uint8_t{4}}) server.serve(catalog_with(address));
  const auto during = answered(1);
  EXPECT_TRUE(during == a_rdata(1) || during == a_rdata(4));
  // The one refresh the three shared took the last of them.
  io.poll();
  udp.send(query(2));
  EXPECT_EQ(answered(2), a_rdata(4));
  // A change after that refresh is refreshed again.
  server.serve(catalog_with(5));
  io.poll();
  udp.send(query(3));
  EXPECT_EQ(answered(3), a_rdata(5));

  // Stopping waits for what is open to close, which takes a thread.
  std::thread runner([&] { io.run(); });
  server.stop();
  runner.join();
}

TEST(DnsServer, RateLimitsUdpWithASlip) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServerSettings settings{.listen = {"127.0.0.1:0"}};
  settings.rate = {.responses_per_second = 2, .slip = 2};
  DnsServer server(io.io(), settings, entropy, clocks.time, clocks.wall);
  server.start();
  server.serve(catalog_with(1));
  Client udp(SOCK_DGRAM, AF_INET);
  ASSERT_TRUE(udp.connect("127.0.0.1", port_of(server, false)));
  int full = 0;
  int slipped = 0;
  // All ten at once, then every reply until none comes: the queries land
  // within a second, or two at most, whatever the speed of the build.
  for (std::uint16_t id = 0; id < 10; ++id) udp.send(query(id));
  int replies = 0;
  while (const auto reply = udp.receive()) {
    ++replies;
    const Message m = read(*reply);
    if (m.header.tc) {
      EXPECT_TRUE(m.answers.empty());
      EXPECT_EQ(m.questions.size(), 1u);
      ++slipped;
    } else {
      ++full;
    }
  }
  // Two a second, at most two seconds: at most four in full, and some dropped.
  EXPECT_LE(full, 4);
  EXPECT_GE(slipped, 1);
  EXPECT_LT(replies, 10);
  // TCP is not limited.
  Client tcp(SOCK_STREAM, AF_INET);
  ASSERT_TRUE(tcp.connect("127.0.0.1", port_of(server, true)));
  for (std::uint16_t id = 0; id < 10; ++id) {
    tcp.send_framed(query(id));
    const auto framed = tcp.receive_framed();
    ASSERT_TRUE(framed);
    EXPECT_EQ(read(*framed).answers.size(), 1u);
  }
  server.stop();
}

TEST(DnsServer, AValidCookieIsNotRateLimited) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServerSettings settings{.listen = {"127.0.0.1:0"}};
  settings.rate = {.responses_per_second = 1, .slip = 0};
  DnsServer server(io.io(), settings, entropy, clocks.time, clocks.wall);
  server.start();
  server.serve(catalog_with(1));
  Client udp(SOCK_DGRAM, AF_INET);
  ASSERT_TRUE(udp.connect("127.0.0.1", port_of(server, false)));
  const std::vector<std::uint8_t> client_cookie{1, 2, 3, 4, 5, 6, 7, 8};
  udp.send(query(1, "www.example.com", Edns{.udp_payload_size = 1232, .options = {{10, client_cookie}}}));
  const auto first = udp.receive();
  ASSERT_TRUE(first);
  const Message learned = read(*first);
  ASSERT_TRUE(learned.edns);
  ASSERT_EQ(learned.edns->options.size(), 1u);
  const auto cookie = learned.edns->options.front().data;
  ASSERT_EQ(cookie.size(), 24u);
  for (std::uint16_t id = 2; id < 12; ++id) {
    udp.send(query(id, "www.example.com", Edns{.udp_payload_size = 1232, .options = {{10, cookie}}}));
    const auto reply = udp.receive();
    ASSERT_TRUE(reply) << id;
    EXPECT_EQ(read(*reply).answers.size(), 1u);
  }
  server.stop();
}

TEST(DnsServer, BoundsTcpPerClientAndClosesIdleConnections) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServer server(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}, .tcp_per_client = 1, .tcp_timeout = std::chrono::milliseconds(300)}, entropy,
                   clocks.time, clocks.wall);
  server.start();
  server.serve(catalog_with(1));
  const std::uint16_t port = port_of(server, true);
  Client first(SOCK_STREAM, AF_INET);
  ASSERT_TRUE(first.connect("127.0.0.1", port));
  first.send_framed(query(1));
  ASSERT_TRUE(first.receive_framed());
  // A second connection from the same address is closed at once, counted,
  // and its client named once until the names are taken.
  EXPECT_EQ(server.refused_connections(), 0u);
  Client second(SOCK_STREAM, AF_INET);
  ASSERT_TRUE(second.connect("127.0.0.1", port));
  EXPECT_TRUE(second.closed_by_server());
  Client third(SOCK_STREAM, AF_INET);
  ASSERT_TRUE(third.connect("127.0.0.1", port));
  EXPECT_TRUE(third.closed_by_server());
  EXPECT_EQ(server.refused_connections(), 2u);
  EXPECT_EQ(server.take_refused_clients(), (std::vector<std::string>{"127.0.0.1"}));
  EXPECT_TRUE(server.take_refused_clients().empty());
  // The first, left idle, is closed by its timeout; then another is admitted.
  EXPECT_TRUE(first.closed_by_server());
  for (int attempt = 0; attempt < 50; ++attempt) {
    Client trying(SOCK_STREAM, AF_INET);
    ASSERT_TRUE(trying.connect("127.0.0.1", port));
    trying.send_framed(query(3));
    if (trying.receive_framed()) {
      server.stop();
      return;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  ADD_FAILURE() << "no connection admitted after the first closed";
  server.stop();
}

TEST(DnsServer, AnOpenTcpConnectionTakesTheNewCatalog) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServer server(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}}, entropy, clocks.time, clocks.wall);
  server.start();
  server.serve(catalog_with(1));
  Client tcp(SOCK_STREAM, AF_INET);
  ASSERT_TRUE(tcp.connect("127.0.0.1", port_of(server, true)));
  tcp.send_framed(query(1));
  auto framed = tcp.receive_framed();
  ASSERT_TRUE(framed);
  ASSERT_EQ(read(*framed).answers.size(), 1u);
  EXPECT_EQ(read(*framed).answers.front().rdata, a_rdata(1));
  // Served while the connection is open: the connection's next queries see it.
  server.serve(catalog_with(2));
  std::optional<Message> m;
  for (std::uint16_t id = 2; id < 52; ++id) {
    tcp.send_framed(query(id));
    framed = tcp.receive_framed();
    ASSERT_TRUE(framed);
    m = read(*framed);
    ASSERT_EQ(m->answers.size(), 1u);
    if (m->answers.front().rdata == a_rdata(2)) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  EXPECT_EQ(m->answers.front().rdata, a_rdata(2));
  server.stop();
}

TEST(DnsServer, RetriesAnAcceptThatFailsForWantOfDescriptors) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServer server(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}}, entropy, clocks.time, clocks.wall);
  server.start();
  server.serve(catalog_with(1));
  const std::uint16_t port = port_of(server, true);
  // The client's descriptor is taken before the limit is lowered.
  Client tcp(SOCK_STREAM, AF_INET);
  rlimit saved{};
  ASSERT_EQ(::getrlimit(RLIMIT_NOFILE, &saved), 0);
  // The lowest free descriptor: every one below it is taken, so a limit there leaves none to accept with.
  const int lowest = ::socket(AF_INET, SOCK_DGRAM, 0);
  ASSERT_GE(lowest, 0);
  ::close(lowest);
  rlimit lowered = saved;
  lowered.rlim_cur = static_cast<rlim_t>(lowest);
  ASSERT_EQ(::setrlimit(RLIMIT_NOFILE, &lowered), 0);
  const bool connected = tcp.connect("127.0.0.1", port);
  // Long enough for the acceptor to try and fail; it tries again 100 ms later, by when the limit is back.
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  ASSERT_EQ(::setrlimit(RLIMIT_NOFILE, &saved), 0);
  ASSERT_TRUE(connected);
  tcp.send_framed(query(1));
  const auto framed = tcp.receive_framed();
  ASSERT_TRUE(framed);
  EXPECT_EQ(read(*framed).answers.size(), 1u);
  server.stop();
}

TEST(DnsServer, BoundsTcpInTotal) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServer server(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}, .tcp_connections = 1}, entropy, clocks.time, clocks.wall);
  server.start();
  const std::uint16_t port = port_of(server, true);
  Client first(SOCK_STREAM, AF_INET);
  ASSERT_TRUE(first.connect("127.0.0.1", port));
  first.send_framed(query(1));
  ASSERT_TRUE(first.receive_framed());
  Client second(SOCK_STREAM, AF_INET);
  ASSERT_TRUE(second.connect("127.0.0.1", port));
  EXPECT_TRUE(second.closed_by_server());
  server.stop();
}

TEST(DnsServer, StopClosesEverything) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  auto server = std::make_unique<DnsServer>(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}}, entropy, clocks.time, clocks.wall);
  server->start();
  const std::uint16_t port = port_of(*server, true);
  Client open(SOCK_STREAM, AF_INET);
  ASSERT_TRUE(open.connect("127.0.0.1", port));
  open.send_framed(query(1));
  ASSERT_TRUE(open.receive_framed());
  server->stop();
  EXPECT_TRUE(open.closed_by_server());
  Client later(SOCK_STREAM, AF_INET);
  EXPECT_FALSE(later.connect("127.0.0.1", port));
  // A second stop, and the destructor's, change nothing.
  server->stop();
  server.reset();
}

TEST(DnsServer, ReadsNetworks) {
  const auto ten = manannan::daemon::parse_network("10.0.0.0/8");
  EXPECT_TRUE(ten.contains(std::array<std::uint8_t, 4>{10, 1, 2, 3}));
  EXPECT_FALSE(ten.contains(std::array<std::uint8_t, 4>{11, 1, 2, 3}));
  const auto odd = manannan::daemon::parse_network("192.0.2.128/25");
  EXPECT_TRUE(odd.contains(std::array<std::uint8_t, 4>{192, 0, 2, 200}));
  EXPECT_FALSE(odd.contains(std::array<std::uint8_t, 4>{192, 0, 2, 100}));
  const auto ula = manannan::daemon::parse_network("fd00::/8");
  std::array<std::uint8_t, 16> inside{0xfd, 0x12};
  EXPECT_TRUE(ula.contains(inside));
  EXPECT_FALSE(ula.contains(std::array<std::uint8_t, 4>{10, 0, 0, 1}));  // another family
  EXPECT_TRUE(manannan::daemon::parse_network("0.0.0.0/0").contains(std::array<std::uint8_t, 4>{203, 0, 113, 1}));
  for (const char* bad : {"10.0.0.0", "10.0.0.0/33", "fd00::/129", "nowhere/8", "10.0.0.0/", "10.0.0.0/x", "10.0.0.0/1234"})
    EXPECT_THROW(manannan::daemon::parse_network(bad), std::invalid_argument) << bad;
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  EXPECT_THROW(DnsServer(io.io(), DnsServerSettings{.internal_networks = {"10.0.0.0"}}, entropy, clocks.time, clocks.wall), std::invalid_argument);
}

TEST(DnsServer, AnswersTheInternalNetworksFromTheInternalCatalog) {
  for (const bool loopback_internal : {true, false}) {
    Io io;
    manannan::test::CountingEntropy entropy;
    manannan::test::RealClocks clocks;
    DnsServer server(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}, .internal_networks = {loopback_internal ? "127.0.0.0/8" : "10.0.0.0/8"}}, entropy,
                     clocks.time, clocks.wall);
    server.start();
    server.serve(catalog_with(1), catalog_with(2));
    Client udp(SOCK_DGRAM, AF_INET);
    ASSERT_TRUE(udp.connect("127.0.0.1", port_of(server, false)));
    std::optional<Message> m;
    for (int attempt = 0; attempt < 50 && (!m || m->answers.empty()); ++attempt) {
      udp.send(query(1));
      const auto reply = udp.receive();
      ASSERT_TRUE(reply);
      m = read(*reply);
      if (m->answers.empty()) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    ASSERT_EQ(m->answers.size(), 1u);
    EXPECT_EQ(m->answers.front().rdata, a_rdata(loopback_internal ? 2 : 1)) << loopback_internal;
    server.stop();
  }
}

TEST(DnsServer, AnswersAViewsNetworksFromItsCatalog) {
  for (const bool loopback_in_view : {true, false}) {
    Io io;
    manannan::test::CountingEntropy entropy;
    manannan::test::RealClocks clocks;
    DnsServer server(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}}, entropy, clocks.time, clocks.wall);
    server.start();
    server.serve(catalog_with(1), nullptr, {{{loopback_in_view ? "127.0.0.0/8" : "10.0.0.0/8", "not a network"}, catalog_with(3), nullptr}});
    Client udp(SOCK_DGRAM, AF_INET);
    ASSERT_TRUE(udp.connect("127.0.0.1", port_of(server, false)));
    std::optional<Message> m;
    for (int attempt = 0; attempt < 50 && (!m || m->answers.empty()); ++attempt) {
      udp.send(query(1));
      const auto reply = udp.receive();
      ASSERT_TRUE(reply);
      m = read(*reply);
      if (m->answers.empty()) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    ASSERT_EQ(m->answers.size(), 1u);
    EXPECT_EQ(m->answers.front().rdata, a_rdata(loopback_in_view ? 3 : 1)) << loopback_in_view;
    server.stop();
  }
}

TEST(DnsServer, HandsUpdatesToTheirHandlerOffTheQueryPath) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServer server(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}}, entropy, clocks.time, clocks.wall);
  std::atomic<int> handled{0};
  // The handler answers from a thread of its own, as the daemon's does.
  server.on_update([&](std::vector<std::uint8_t> message, std::vector<std::uint8_t> client, std::function<void(std::vector<std::uint8_t>)> reply) {
    EXPECT_EQ(client, (std::vector<std::uint8_t>{127, 0, 0, 1}));
    ++handled;
    std::thread([message = std::move(message), reply = std::move(reply)] {
      auto response = message;
      response[2] |= 0x80;  // QR
      reply(response);
    }).detach();
  });
  server.start();
  auto update = query(77);
  update[2] = static_cast<std::uint8_t>(update[2] | (5 << 3));  // opcode 5
  Client udp(SOCK_DGRAM, AF_INET);
  ASSERT_TRUE(udp.connect("127.0.0.1", port_of(server, false)));
  udp.send(update);
  auto reply = udp.receive();
  ASSERT_TRUE(reply);
  EXPECT_EQ(read(*reply).header.opcode, 5);
  EXPECT_TRUE(read(*reply).header.qr);
  Client tcp(SOCK_STREAM, AF_INET);
  ASSERT_TRUE(tcp.connect("127.0.0.1", port_of(server, true)));
  tcp.send_framed(update);
  reply = tcp.receive_framed();
  ASSERT_TRUE(reply);
  EXPECT_EQ(read(*reply).header.id, 77);
  // A query on the same connection afterwards is answered as before.
  tcp.send_framed(query(78));
  ASSERT_TRUE(tcp.receive_framed());
  EXPECT_EQ(handled.load(), 2);
  server.stop();
}

std::vector<std::uint8_t> transfer_query(std::uint16_t id, std::uint16_t type) {
  Writer writer;
  writer.header().id = id;
  EXPECT_TRUE(writer.add_question(Question{dns_name("example.com"), type, manannan::dns::rr_class::in}));
  return writer.finish();
}

// A transfer's messages: `count` of them, the ID and a sequence number in
// each, `padding` octets apiece.
std::vector<std::vector<std::uint8_t>> numbered(const std::vector<std::uint8_t>& query, std::size_t count, std::size_t padding = 0) {
  std::vector<std::vector<std::uint8_t>> out;
  for (std::size_t i = 0; i < count; ++i) {
    auto message = query;
    message[2] |= 0x80;  // QR
    message.push_back(static_cast<std::uint8_t>(i));
    message.resize(message.size() + padding);
    out.push_back(std::move(message));
  }
  return out;
}

// No transfer handler, no transfer: until a zone's transfer rules exist, a
// server is handed none, and AXFR and IXFR over TCP and UDP are refused
// (Decision 106: refused when no rule matches). The node sets no handler.
TEST(DnsServer, RefusesEveryTransferWithoutAHandler) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServer server(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}}, entropy, clocks.time, clocks.wall);
  server.start();
  server.serve(catalog_with(1));
  for (const std::uint16_t type : {manannan::dns::rr_type_axfr, manannan::dns::rr_type_ixfr}) {
    Client tcp(SOCK_STREAM, AF_INET);
    ASSERT_TRUE(tcp.connect("127.0.0.1", port_of(server, true)));
    tcp.send_framed(transfer_query(11, type));
    const auto reply = tcp.receive_framed();
    ASSERT_TRUE(reply) << type;
    EXPECT_EQ(read(*reply).header.rcode, rcode::refused) << type;
    Client udp(SOCK_DGRAM, AF_INET);
    ASSERT_TRUE(udp.connect("127.0.0.1", port_of(server, false)));
    udp.send(transfer_query(12, type));
    const auto datagram = udp.receive();
    ASSERT_TRUE(datagram) << type;
    EXPECT_EQ(read(*datagram).header.rcode, rcode::refused) << type;
  }
  server.stop();
}

// AXFR and IXFR over TCP, and IXFR over UDP, go to the transfer handler; its
// messages are written in order on the connection, which then takes the next
// query (RFC 5936 4.1). AXFR over UDP is not a transfer (RFC 5936 4.2).
TEST(DnsServer, HandsTransfersToTheirHandlerAndWritesEveryMessage) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServer server(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}, .internal_networks = {"127.0.0.0/8"}}, entropy, clocks.time, clocks.wall);
  std::atomic<int> handled{0};
  // The client's view goes with it, by name and its outside catalog: never
  // the internal one, even to an internal client (internal sets are never
  // transferred, Decision 109).
  const auto view = catalog_with(3);
  server.on_transfer([&](std::vector<std::uint8_t> message, std::vector<std::uint8_t> client, bool tcp, std::shared_ptr<const Catalog> catalog,
                         std::string named, std::function<void(std::vector<std::vector<std::uint8_t>>)> reply) {
    EXPECT_EQ(client, (std::vector<std::uint8_t>{127, 0, 0, 1}));
    EXPECT_EQ(catalog, view);
    EXPECT_EQ(named, "lab");
    ++handled;
    std::thread([message = std::move(message), tcp, reply = std::move(reply)] {
      // Id 99: no answer, and the connection ends.
      if (message[1] == 99) return reply({});
      reply(numbered(message, tcp ? 3 : 1));
    }).detach();
  });
  server.start();
  server.serve(catalog_with(1), nullptr, {{{"127.0.0.0/8"}, view, catalog_with(5), "lab"}});
  const std::uint16_t port = port_of(server, true);
  for (const std::uint16_t type : {manannan::dns::rr_type_axfr, manannan::dns::rr_type_ixfr}) {
    Client tcp(SOCK_STREAM, AF_INET);
    ASSERT_TRUE(tcp.connect("127.0.0.1", port));
    const auto asked = transfer_query(7, type);
    tcp.send_framed(asked);
    for (std::uint8_t i = 0; i < 3; ++i) {
      const auto message = tcp.receive_framed();
      ASSERT_TRUE(message) << type << " message " << int{i};
      EXPECT_EQ(message->size(), asked.size() + 1);
      EXPECT_EQ(message->back(), i);
    }
    tcp.send_framed(query(8));
    const auto next = tcp.receive_framed();
    ASSERT_TRUE(next);
    EXPECT_EQ(read(*next).header.id, 8);
  }
  EXPECT_EQ(handled.load(), 2);
  Client udp(SOCK_DGRAM, AF_INET);
  ASSERT_TRUE(udp.connect("127.0.0.1", port_of(server, false)));
  udp.send(transfer_query(9, manannan::dns::rr_type_ixfr));
  auto reply = udp.receive();
  ASSERT_TRUE(reply);
  EXPECT_EQ(reply->back(), 0);
  EXPECT_EQ(handled.load(), 3);
  udp.send(transfer_query(10, manannan::dns::rr_type_axfr));
  reply = udp.receive();
  ASSERT_TRUE(reply);
  EXPECT_EQ(read(*reply).header.id, 10);
  EXPECT_EQ(handled.load(), 3);
  Client ended(SOCK_STREAM, AF_INET);
  ASSERT_TRUE(ended.connect("127.0.0.1", port));
  ended.send_framed(transfer_query(99, manannan::dns::rr_type_axfr));
  EXPECT_TRUE(ended.closed_by_server());
  server.stop();
}

// Each message of a transfer is written within dns.transfer_timeout (Knot
// tcp-io-timeout), well inside the idle timeout: a secondary that stops
// reading has its connection closed then, not left holding it.
TEST(DnsServer, ClosesATransferAMessageOfWhichIsNotTakenInTime) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServer server(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}, .transfer_timeout = std::chrono::milliseconds(200)}, entropy, clocks.time,
                   clocks.wall);
  constexpr std::size_t count = 600;  // 39 MB: past what the kernel's buffers hold
  server.on_transfer([&](std::vector<std::uint8_t> message, std::vector<std::uint8_t>, bool, std::shared_ptr<const Catalog>, std::string,
                         std::function<void(std::vector<std::vector<std::uint8_t>>)> reply) { reply(numbered(message, count, 65000)); });
  server.start();
  server.serve(catalog_with(1));
  Client tcp(SOCK_STREAM, AF_INET);
  ASSERT_TRUE(tcp.connect("127.0.0.1", port_of(server, true)));
  const auto asked = transfer_query(7, manannan::dns::rr_type_axfr);
  tcp.send_framed(asked);
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  // The handler's messages, in order, until the connection closes short of them all.
  std::size_t received = 0;
  while (const auto message = tcp.receive_framed()) {
    ASSERT_EQ(message->size(), asked.size() + 1 + 65000);
    EXPECT_EQ(message->at(asked.size()), static_cast<std::uint8_t>(received));
    ++received;
  }
  EXPECT_GT(received, 0u);
  EXPECT_LT(received, count);
  server.stop();
}

// A client takes a reply only from the address it asked (RFC 2181 4.1), so a
// listener on every address answers from the one each datagram came to. The
// clients are connected sockets: the kernel gives them nothing sent from
// 127.0.0.1 when they asked 127.0.0.2.
TEST(DnsServer, AnswersAWildcardBindFromTheAddressAsked) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServer server(io.io(), DnsServerSettings{.listen = {"0.0.0.0:0", "[::]:0"}}, entropy, clocks.time, clocks.wall);
  const auto echo = [](const std::vector<std::uint8_t>& message) {
    auto response = message;
    response[2] |= 0x80;  // QR
    return response;
  };
  std::atomic<int> updates{0};
  std::atomic<int> resolved{0};
  server.on_update([&](std::vector<std::uint8_t> message, std::vector<std::uint8_t>, std::function<void(std::vector<std::uint8_t>)> reply) {
    ++updates;
    reply(echo(message));
  });
  server.on_resolve([&](std::vector<std::uint8_t> message, bool, std::function<void(std::vector<std::uint8_t>)> reply) {
    ++resolved;
    reply(echo(message));
  });
  // Served before the start, so that every listener begins with it.
  server.serve(catalog_with(10));
  server.start();

  const auto ask = [&](int family, const std::string& address, const std::string& wildcard) {
    SCOPED_TRACE(address);
    Client udp(SOCK_DGRAM, family);
    ASSERT_TRUE(udp.connect(address, port_of(server, false, wildcard)));
    udp.send(query(1));  // answered from the catalog
    auto reply = udp.receive();
    EXPECT_TRUE(reply) << "no answer from the catalog";
    if (reply) {
      EXPECT_EQ(read(*reply).answers.size(), 1u);
    }
    auto update = query(2);
    update[2] = static_cast<std::uint8_t>(update[2] | (5 << 3));  // opcode 5
    udp.send(update);
    reply = udp.receive();
    EXPECT_TRUE(reply) << "no answer to the update";
    if (reply) {
      EXPECT_EQ(read(*reply).header.id, 2);
    }
    udp.send(query(3, "www.example.org"));  // in no zone here
    reply = udp.receive();
    EXPECT_TRUE(reply) << "no answer from the resolver";
    if (reply) {
      EXPECT_EQ(read(*reply).header.id, 3);
    }
  };
  ask(AF_INET, "127.0.0.1", "0.0.0.0");
  ask(AF_INET, "127.0.0.2", "0.0.0.0");
  ask(AF_INET6, "::1", "::");
  server.stop();
  EXPECT_EQ(updates.load(), 3);
  EXPECT_EQ(resolved.load(), 3);
}

TEST(DnsServer, SaysWhatItCannotBind) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServer first(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}, .udp_sockets = 1}, entropy, clocks.time, clocks.wall);
  first.start();
  const std::string taken = "127.0.0.1:" + std::to_string(port_of(first, false));
  DnsServer second(io.io(), DnsServerSettings{.listen = {taken}, .udp_sockets = 1}, entropy, clocks.time, clocks.wall);
  try {
    second.start();
    ADD_FAILURE() << "bound a port in use";
  } catch (const std::runtime_error& error) {
    EXPECT_NE(std::string(error.what()).find("cannot listen for DNS on " + taken), std::string::npos) << error.what();
  }
  DnsServer unread(io.io(), DnsServerSettings{.listen = {"nowhere:53"}}, entropy, clocks.time, clocks.wall);
  EXPECT_THROW(unread.start(), std::invalid_argument);
  first.stop();
}

}  // namespace
