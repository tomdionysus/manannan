//
// Manannan - plugin-based dynamic DNS updater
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

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <optional>
#include <string>
#include <thread>
#include <vector>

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
  catalog->add(std::make_shared<const dns::Zone>(dns_name(origin), records));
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

TEST(Forwarder, KnowsAnInternalAddress) {
  for (const char* internal : {"127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.1", "192.168.1.1", "169.254.1.1", "100.64.0.1", "::1", "fd00::1", "fe80::1"})
    EXPECT_TRUE(internal_address(internal)) << internal;
  for (const char* external : {"8.8.8.8", "172.32.0.1", "192.0.2.1", "100.128.0.1", "2001:db8::1", "not an address"})
    EXPECT_FALSE(internal_address(external)) << external;
}

TEST(Forwarder, ExchangesWithAServerOverUdpThenTcp) {
  Io io;
  DnsServer server(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}, .rate = {.responses_per_second = 0}});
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
  // The resolver the operator named: here another server on loopback, holding example.org.
  auto upstream = std::make_unique<DnsServer>(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}, .rate = {.responses_per_second = 0}});
  upstream->start();
  upstream->serve(zone("example.org.", 9, 80));
  Forwarder forwarder(io.io(), ForwarderSettings{{"127.0.0.1:" + std::to_string(port_of(*upstream, false))}});
  DnsServer resolver(io.io(), DnsServerSettings{.listen = {"127.0.0.1:0"}, .rate = {.responses_per_second = 0}});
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

}  // namespace
