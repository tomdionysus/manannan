//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The resolver for internal clients, forwarding (spec 8.4), on loopback: a
// name the cluster serves answered from its zones, any other forwarded to
// the resolver named and cached; a truncated answer fetched whole over TCP
// and truncated again to the client's own limit; SERVFAIL when no resolver
// answers; and never on a public address.

#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "fixtures/clocks.h"
#include "fixtures/crypto.h"
#include "fixtures/dns_zone.h"
#include "manannan/daemon/dns_server.h"
#include "manannan/daemon/forwarder.h"
#include "manannan/dns/message.h"
#include "manannan/dns/writer.h"

namespace {
using namespace manannan::daemon;
namespace dns = manannan::dns;
using manannan::test::a_rdata;
using manannan::test::dns_name;
using manannan::test::name_rdata;
using manannan::test::record;
using manannan::test::soa_rdata;

std::shared_ptr<const dns::Catalog> zone(const std::string& origin, std::uint8_t address, int many = 0) {
  std::vector<dns::Record> records{record(origin, dns::rr_type::soa, 3600, soa_rdata("ns." + origin, "h." + origin, 300)),
                                   record(origin, dns::rr_type::ns, 3600, name_rdata("ns." + origin)),
                                   record("www." + origin, dns::rr_type::a, 60, a_rdata(address))};
  for (int i = 0; i < many; ++i) records.push_back(record("big." + origin, dns::rr_type::a, 60, a_rdata(static_cast<std::uint8_t>(i))));
  auto catalog = std::make_shared<dns::Catalog>();
  catalog->add(std::make_shared<const dns::Zone>(dns_name(origin), records, nullptr));
  return catalog;
}

class Io {
 public:
  Io() : _work(boost::asio::make_work_guard(_io)) {
    for (int i = 0; i < 3; ++i) _threads.emplace_back([this] { _io.run(); });
  }
  ~Io() {
    _work.reset();
    _io.stop();
    for (auto& t : _threads) t.join();
  }
  boost::asio::io_context& io() { return _io; }

 private:
  boost::asio::io_context _io;
  boost::asio::executor_work_guard<boost::asio::io_context::executor_type> _work;
  std::vector<std::thread> _threads;
};

std::uint16_t port_of(const DnsServer& server, bool tcp) {
  for (const auto& b : server.bound())
    if (b.tcp == tcp) return b.port;
  return 0;
}

// Asks `name` of 127.0.0.1:`port`, over UDP or TCP; the response, or nothing.
std::optional<dns::Message> ask(std::uint16_t port, const std::string& name, bool tcp = false) {
  dns::Writer writer;
  writer.header().id = 0x2222;
  writer.header().rd = true;
  EXPECT_TRUE(writer.add_question({dns_name(name), dns::rr_type::a, dns::rr_class::in}));
  const auto query = writer.finish();
  const int fd = ::socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
  timeval timeout{3, 0};
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
  sockaddr_in to{};
  to.sin_family = AF_INET;
  to.sin_port = htons(port);
  to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  std::optional<dns::Message> out;
  if (::connect(fd, reinterpret_cast<sockaddr*>(&to), sizeof to) == 0) {
    std::vector<std::uint8_t> buffer(65535);
    ssize_t size = -1;
    if (tcp) {
      std::vector<std::uint8_t> framed{static_cast<std::uint8_t>(query.size() >> 8), static_cast<std::uint8_t>(query.size())};
      framed.insert(framed.end(), query.begin(), query.end());
      ::send(fd, framed.data(), framed.size(), 0);
      std::size_t got = 0;
      while (got < 2 || got < 2 + (std::size_t{buffer[0]} << 8 | buffer[1])) {
        const auto n = ::recv(fd, buffer.data() + got, buffer.size() - got, 0);
        if (n <= 0) break;
        got += static_cast<std::size_t>(n);
      }
      if (got >= 2) {
        buffer.erase(buffer.begin(), buffer.begin() + 2);
        size = static_cast<ssize_t>(got - 2);
      }
    } else {
      ::send(fd, query.data(), query.size(), 0);
      size = ::recv(fd, buffer.data(), buffer.size(), 0);
    }
    if (size > 0) {
      buffer.resize(static_cast<std::size_t>(size));
      dns::Message m;
      if (dns::parse_message(buffer, m) == dns::ParseError::none) out = m;
    }
  }
  ::close(fd);
  return out;
}

// A query for `name`, type A, as a client sends it.
std::vector<std::uint8_t> query_for(const std::string& name, std::optional<dns::Edns> edns = std::nullopt) {
  dns::Writer writer;
  writer.header().id = 0x3333;
  writer.header().rd = true;
  EXPECT_TRUE(writer.add_question({dns_name(name), dns::rr_type::a, dns::rr_class::in}));
  if (edns) {
    EXPECT_TRUE(writer.add_edns(*edns));
  }
  return writer.finish();
}

// Hands `name` to the forwarder; the reply arrives on the future.
std::future<std::vector<std::uint8_t>> resolve_async(Forwarder& forwarder, const std::string& name, bool tcp) {
  auto promise = std::make_shared<std::promise<std::vector<std::uint8_t>>>();
  auto future = promise->get_future();
  forwarder.resolve(query_for(name), tcp, [promise](std::vector<std::uint8_t> response) { promise->set_value(std::move(response)); });
  return future;
}

// The reply, read, or nothing when none came within five seconds.
std::optional<dns::Message> answer_of(std::future<std::vector<std::uint8_t>>& future) {
  if (future.wait_for(std::chrono::seconds(5)) != std::future_status::ready) return std::nullopt;
  const std::vector<std::uint8_t> response = future.get();
  dns::Message m;
  if (dns::parse_message(response, m) != dns::ParseError::none) return std::nullopt;
  return m;
}

std::optional<dns::Message> resolve_with(Forwarder& forwarder, const std::string& name, bool tcp = false) {
  auto future = resolve_async(forwarder, name, tcp);
  return answer_of(future);
}

// A resolver on loopback, answering over UDP: the catalog taken before it
// starts, so every listener answers from it at once.
std::unique_ptr<DnsServer> upstream_serving(boost::asio::io_context& io, dannan::crypto::Entropy& entropy, const manannan::test::RealClocks& clocks,
                                            std::shared_ptr<const dns::Catalog> catalog, const std::string& listen = "127.0.0.1:0") {
  auto server = std::make_unique<DnsServer>(io, DnsServerSettings{.listen = {listen}, .rate = {.responses_per_second = 0}}, entropy, clocks.time, clocks.wall);
  server->serve(std::move(catalog));
  server->start();
  return server;
}

// A resolver on 127.0.0.1 that answers each UDP query as `respond` says, or
// not at all when it gives nothing.
class FakeResolver {
 public:
  using Respond = std::function<std::optional<std::vector<std::uint8_t>>(std::vector<std::uint8_t>)>;

  explicit FakeResolver(Respond respond) : _fd(::socket(AF_INET, SOCK_DGRAM, 0)), _respond(std::move(respond)) {
    sockaddr_in at{};
    at.sin_family = AF_INET;
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    EXPECT_EQ(::bind(_fd, reinterpret_cast<sockaddr*>(&at), sizeof at), 0);
    socklen_t length = sizeof at;
    EXPECT_EQ(::getsockname(_fd, reinterpret_cast<sockaddr*>(&at), &length), 0);
    _port = ntohs(at.sin_port);
    timeval timeout{0, 100000};
    ::setsockopt(_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    _thread = std::thread([this] { run(); });
  }
  ~FakeResolver() {
    _stop = true;
    _thread.join();
    ::close(_fd);
  }
  FakeResolver(const FakeResolver&) = delete;
  FakeResolver& operator=(const FakeResolver&) = delete;

  std::uint16_t port() const { return _port; }
  std::string server() const { return "127.0.0.1:" + std::to_string(_port); }
  int asked() const { return _asked; }

 private:
  void run() {
    std::vector<std::uint8_t> buffer(65535);
    while (!_stop) {
      sockaddr_storage from{};
      socklen_t from_length = sizeof from;
      const auto size = ::recvfrom(_fd, buffer.data(), buffer.size(), 0, reinterpret_cast<sockaddr*>(&from), &from_length);
      if (size <= 0) continue;
      ++_asked;
      if (const auto response = _respond(std::vector<std::uint8_t>(buffer.begin(), buffer.begin() + size)))
        ::sendto(_fd, response->data(), response->size(), 0, reinterpret_cast<sockaddr*>(&from), from_length);
    }
  }

  int _fd;
  std::uint16_t _port = 0;
  Respond _respond;
  std::atomic<bool> _stop{false};
  std::atomic<int> _asked{0};
  std::thread _thread;
};

TEST(Forwarder, KnowsAnInternalAddress) {
  for (const char* internal : {"127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.1", "192.168.1.1", "169.254.1.1", "100.64.0.1", "::1", "fd00::1", "fe80::1"})
    EXPECT_TRUE(internal_address(internal)) << internal;
  for (const char* external : {"8.8.8.8", "172.32.0.1", "192.0.2.1", "100.128.0.1", "2001:db8::1", "not an address"})
    EXPECT_FALSE(internal_address(external)) << external;
}

TEST(Forwarder, ExchangesWithAServerOverUdpThenTcp) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  DnsServer server(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}, .rate = {.responses_per_second = 0}}, entropy, clocks.time, clocks.wall);
  server.start();
  server.serve(zone("example.org.", 9, 80));
  const auto exchange = network_exchange(port_of(server, false), std::chrono::milliseconds(2000));
  const auto ask_of = [&](const std::string& name) {
    dns::Writer writer;
    writer.header().id = 0x4444;
    EXPECT_TRUE(writer.add_question({dns_name(name), dns::rr_type::a, dns::rr_class::in}));
    return exchange({127, 0, 0, 1}, writer.finish());
  };
  std::optional<std::vector<std::uint8_t>> reply;
  for (int i = 0; i < 50; ++i) {
    reply = ask_of("www.example.org");
    dns::Message m;
    if (reply && dns::parse_message(*reply, m) == dns::ParseError::none && m.answers.size() == 1) break;
  }
  ASSERT_TRUE(reply);
  // Too long for UDP: the whole of it over TCP.
  reply = ask_of("big.example.org");
  ASSERT_TRUE(reply);
  dns::Message m;
  ASSERT_EQ(dns::parse_message(*reply, m), dns::ParseError::none);
  EXPECT_EQ(m.answers.size(), 80u);
  // Nothing listening, or an address of no family: nothing.
  EXPECT_FALSE(network_exchange(1, std::chrono::milliseconds(300))({127, 0, 0, 1}, std::vector<std::uint8_t>(12, 0)));
  EXPECT_FALSE(exchange({1, 2, 3}, std::vector<std::uint8_t>(12, 0)));
  // A client's own limit: an answer longer goes back truncated over UDP, whole over TCP.
  EXPECT_LT(fit_for_client(*reply, std::vector<std::uint8_t>(12, 0), false).size(), reply->size());
  EXPECT_EQ(fit_for_client(*reply, std::vector<std::uint8_t>(12, 0), true).size(), reply->size());
  server.stop();
}

TEST(Forwarder, ForwardsWhatTheClusterDoesNotServeAndCachesIt) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  // The resolver the operator named: here another server on loopback, holding example.org.
  auto upstream = std::make_unique<DnsServer>(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}, .rate = {.responses_per_second = 0}}, entropy, clocks.time,
                                              clocks.wall);
  upstream->start();
  upstream->serve(zone("example.org.", 9, 80));
  Forwarder forwarder(io.io(), ForwarderSettings{{"127.0.0.1:" + std::to_string(port_of(*upstream, false))}}, entropy, clocks.time);
  DnsServer resolver(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}, .rate = {.responses_per_second = 0}}, entropy, clocks.time, clocks.wall);
  resolver.on_resolve([&forwarder](std::vector<std::uint8_t> query, bool tcp, std::function<void(std::vector<std::uint8_t>)> reply) {
    forwarder.resolve(std::move(query), tcp, std::move(reply));
  });
  resolver.start();
  resolver.serve(zone("example.com.", 1));
  const auto port = port_of(resolver, false);
  // Wait until both have taken their catalogs.
  std::optional<dns::Message> m;
  for (int i = 0; i < 50 && !(m && m->answers.size() == 1); ++i) m = ask(port, "www.example.com");
  ASSERT_TRUE(m);

  // The cluster's own zone, from its catalog.
  EXPECT_EQ(m->answers.front().rdata, a_rdata(1));
  EXPECT_TRUE(m->header.aa);
  // Another name: forwarded, the client's ID kept.
  for (int i = 0; i < 50 && !(m && m->answers.size() == 1 && m->answers.front().rdata == a_rdata(9)); ++i) m = ask(port, "www.example.org");
  ASSERT_TRUE(m);
  EXPECT_EQ(m->answers.front().rdata, a_rdata(9));
  EXPECT_EQ(m->header.id, 0x2222);
  // A long answer: over UDP truncated to the client's limit; over TCP whole.
  m = ask(port, "big.example.org");
  ASSERT_TRUE(m);
  EXPECT_TRUE(m->header.tc);
  m = ask(port_of(resolver, true), "big.example.org", true);
  ASSERT_TRUE(m);
  EXPECT_EQ(m->answers.size(), 80u);

  // The resolver gone: what was cached is still answered; anything else, SERVFAIL.
  upstream->stop();
  upstream.reset();
  m = ask(port, "www.example.org");
  ASSERT_TRUE(m);
  EXPECT_EQ(m->answers.front().rdata, a_rdata(9));
  m = ask(port, "nothing.example.org");
  ASSERT_TRUE(m);
  EXPECT_EQ(m->header.rcode, dns::rcode::servfail);
  EXPECT_TRUE(m->header.ra);
  resolver.stop();
}

TEST(Forwarder, AsksOverTcpWhenTheClientDid) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  auto upstream = upstream_serving(io.io(), entropy, clocks, zone("example.org.", 9, 80));
  Forwarder forwarder(io.io(), ForwarderSettings{{"127.0.0.1:" + std::to_string(port_of(*upstream, true))}}, entropy, clocks.time);
  // Not asked over UDP first: the whole answer, untruncated, the client's ID kept.
  const auto m = resolve_with(forwarder, "big.example.org", true);
  ASSERT_TRUE(m);
  EXPECT_FALSE(m->header.tc);
  EXPECT_EQ(m->answers.size(), 80u);
  EXPECT_EQ(m->header.id, 0x3333);
  upstream->stop();
}

TEST(Forwarder, AsksAgainOnceWhatItCachedHasExpired) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  auto upstream = upstream_serving(io.io(), entropy, clocks, zone("example.org.", 9));
  // Expiry follows the injected time, not the process's clock.
  manannan::test::SteppedTime time;
  Forwarder forwarder(io.io(), ForwarderSettings{.servers = {"127.0.0.1:" + std::to_string(port_of(*upstream, true))}, .max_ttl = 1}, entropy, time);
  auto m = resolve_with(forwarder, "www.example.org", true);
  ASSERT_TRUE(m);
  ASSERT_EQ(m->answers.size(), 1u);
  EXPECT_EQ(m->answers.front().rdata, a_rdata(9));
  // The resolver's answer changes; within the TTL, capped at a second, the cached one is given.
  upstream->serve(zone("example.org.", 7));
  m = resolve_with(forwarder, "www.example.org", true);
  ASSERT_TRUE(m);
  ASSERT_EQ(m->answers.size(), 1u);
  EXPECT_EQ(m->answers.front().rdata, a_rdata(9));
  time.advance(std::chrono::milliseconds(999));
  m = resolve_with(forwarder, "www.example.org", true);
  ASSERT_TRUE(m);
  EXPECT_EQ(m->answers.front().rdata, a_rdata(9));
  // Past it, the resolver is asked again.
  time.advance(std::chrono::milliseconds(1));
  m = resolve_with(forwarder, "www.example.org", true);
  ASSERT_TRUE(m);
  ASSERT_EQ(m->answers.size(), 1u);
  EXPECT_EQ(m->answers.front().rdata, a_rdata(7));
  upstream->stop();
}

TEST(Forwarder, KeepsOneEntryForAQuestionAskedSeveralTimesAtOnce) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  auto upstream = upstream_serving(io.io(), entropy, clocks, zone("example.org.", 9));
  Forwarder forwarder(io.io(), ForwarderSettings{{"127.0.0.1:" + std::to_string(port_of(*upstream, true))}}, entropy, clocks.time);
  // Each is handed over before any is answered: each misses the cache, and each answer replaces the last kept.
  std::vector<std::future<std::vector<std::uint8_t>>> pending;
  for (int i = 0; i < 4; ++i) pending.push_back(resolve_async(forwarder, "www.example.org", true));
  for (auto& future : pending) {
    const auto m = answer_of(future);
    ASSERT_TRUE(m);
    ASSERT_EQ(m->answers.size(), 1u);
    EXPECT_EQ(m->answers.front().rdata, a_rdata(9));
  }
  // Kept: answered with the resolver gone.
  upstream->stop();
  upstream.reset();
  const auto m = resolve_with(forwarder, "www.example.org", true);
  ASSERT_TRUE(m);
  ASSERT_EQ(m->answers.size(), 1u);
  EXPECT_EQ(m->answers.front().rdata, a_rdata(9));
}

TEST(Forwarder, ForgetsTheOldestBeyondItsEntries) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  auto upstream = upstream_serving(io.io(), entropy, clocks, zone("example.org.", 9, 3));
  Forwarder forwarder(io.io(), ForwarderSettings{.servers = {"127.0.0.1:" + std::to_string(port_of(*upstream, true))}, .cache_entries = 1}, entropy,
                      clocks.time);
  auto m = resolve_with(forwarder, "www.example.org", true);
  ASSERT_TRUE(m);
  ASSERT_EQ(m->answers.size(), 1u);
  EXPECT_EQ(m->answers.front().rdata, a_rdata(9));
  // A second question takes the only entry.
  m = resolve_with(forwarder, "big.example.org", true);
  ASSERT_TRUE(m);
  EXPECT_EQ(m->answers.size(), 3u);
  // With the resolver gone, the second is still answered, and the first, forgotten, fails.
  upstream->stop();
  upstream.reset();
  m = resolve_with(forwarder, "big.example.org", true);
  ASSERT_TRUE(m);
  EXPECT_EQ(m->answers.size(), 3u);
  m = resolve_with(forwarder, "www.example.org", true);
  ASSERT_TRUE(m);
  EXPECT_EQ(m->header.rcode, dns::rcode::servfail);
  EXPECT_TRUE(m->answers.empty());
}

TEST(Forwarder, GivesUpOnAResolverThatDoesNotAnswerInTime) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  FakeResolver silent([](std::vector<std::uint8_t>) -> std::optional<std::vector<std::uint8_t>> { return std::nullopt; });
  Forwarder forwarder(io.io(), ForwarderSettings{.servers = {silent.server()}, .timeout = std::chrono::milliseconds(200)}, entropy, clocks.time);
  const auto started = std::chrono::steady_clock::now();
  const auto m = resolve_with(forwarder, "www.example.org");
  ASSERT_TRUE(m);
  EXPECT_EQ(m->header.rcode, dns::rcode::servfail);
  EXPECT_EQ(m->header.id, 0x3333);
  EXPECT_GE(std::chrono::steady_clock::now() - started, std::chrono::milliseconds(200));
  EXPECT_EQ(silent.asked(), 1);
}

TEST(Forwarder, TakesNoResponseToAnotherQuestionAndAsksTheNextResolver) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  // QR set and the query's ID, but another name in the question.
  FakeResolver wrong([](std::vector<std::uint8_t> query) -> std::optional<std::vector<std::uint8_t>> {
    dns::Message asked;
    if (dns::parse_message(query, asked) != dns::ParseError::none) return std::nullopt;
    dns::Writer writer;
    writer.header().id = asked.header.id;
    writer.header().qr = true;
    if (!writer.add_question({dns_name("other.example.org"), dns::rr_type::a, dns::rr_class::in})) return std::nullopt;
    return writer.finish();
  });
  auto upstream = upstream_serving(io.io(), entropy, clocks, zone("example.org.", 9));
  Forwarder forwarder(io.io(), ForwarderSettings{{wrong.server(), "127.0.0.1:" + std::to_string(port_of(*upstream, false))}}, entropy, clocks.time);
  const auto m = resolve_with(forwarder, "www.example.org");
  ASSERT_TRUE(m);
  ASSERT_EQ(m->answers.size(), 1u);
  EXPECT_EQ(m->answers.front().rdata, a_rdata(9));
  EXPECT_EQ(wrong.asked(), 1);
  upstream->stop();
}

TEST(Forwarder, ExchangesOverIpv6AndGivesNothingWhereItCannotConnect) {
  Io io;
  manannan::test::CountingEntropy entropy;
  manannan::test::RealClocks clocks;
  auto server = upstream_serving(io.io(), entropy, clocks, zone("example.org.", 9), "[::1]:0");
  std::vector<std::uint8_t> loopback6(16, 0);
  loopback6[15] = 1;
  const auto reply = network_exchange(port_of(*server, false), std::chrono::milliseconds(2000))(loopback6, query_for("www.example.org"));
  ASSERT_TRUE(reply);
  dns::Message m;
  ASSERT_EQ(dns::parse_message(*reply, m), dns::ParseError::none);
  ASSERT_EQ(m.answers.size(), 1u);
  EXPECT_EQ(m.answers.front().rdata, a_rdata(9));
  // Broadcast, without SO_BROADCAST: the connect itself is refused.
  EXPECT_FALSE(network_exchange(53, std::chrono::milliseconds(300))({255, 255, 255, 255}, query_for("www.example.org")));
  // Truncated over UDP, and nothing listening for TCP on that port: nothing.
  FakeResolver truncating([](std::vector<std::uint8_t> query) -> std::optional<std::vector<std::uint8_t>> {
    query[2] = static_cast<std::uint8_t>(query[2] | 0x82);  // QR and TC
    return query;
  });
  EXPECT_FALSE(network_exchange(truncating.port(), std::chrono::milliseconds(300))({127, 0, 0, 1}, query_for("www.example.org")));
  EXPECT_EQ(truncating.asked(), 1);
  // Truncated, and the TCP listener's queue full: the connect is not answered within the deadline.
  sockaddr_in at{};
  at.sin_family = AF_INET;
  at.sin_port = htons(truncating.port());
  at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  const int listener = ::socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_EQ(::bind(listener, reinterpret_cast<sockaddr*>(&at), sizeof at), 0);
  ASSERT_EQ(::listen(listener, 0), 0);
  const int filler = ::socket(AF_INET, SOCK_STREAM, 0);
  EXPECT_EQ(::connect(filler, reinterpret_cast<sockaddr*>(&at), sizeof at), 0);
  const auto started = std::chrono::steady_clock::now();
  EXPECT_FALSE(network_exchange(truncating.port(), std::chrono::milliseconds(300))({127, 0, 0, 1}, query_for("www.example.org")));
  EXPECT_GE(std::chrono::steady_clock::now() - started, std::chrono::milliseconds(300));
  EXPECT_EQ(truncating.asked(), 2);
  ::close(filler);
  ::close(listener);
  server->stop();
}

TEST(Forwarder, FitsAnAnswerToTheClientsEdnsLimit) {
  const std::vector<std::uint8_t> response(1000, 0);
  // Over 512 octets but within the client's EDNS size: as it is.
  EXPECT_EQ(fit_for_client(response, query_for("www.example.org", dns::Edns{.udp_payload_size = 4096}), false), response);
}

}  // namespace
