//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see
// <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The DNS server's listeners (spec 5.1 and 5.3): UDP and TCP on each address
// named, on the daemon's io context. Each UDP socket, TCP acceptor and TCP
// connection runs on a strand of its own and holds the catalog it answers
// from; serve() has each take the newer catalog on its strand, at most one
// such refresh pending per element, so answering takes no locks and never
// waits behind a burst of changes. Every connection has deadlines, TCP
// connections are bounded in total and per client address, and UDP responses
// are rate limited per client prefix unless a valid server cookie proves the
// address.
#pragma once
#include <array>
#include <boost/asio/io_context.hpp>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "dannan/contract/time_source.h"
#include "dannan/crypto/ports.h"
#include "manannan/dns/engine.h"
#include "manannan/dns/rate_limit.h"
#include "manannan/dns/zone.h"

namespace manannan::daemon {

struct DnsServerSettings {
  // HOST:PORT, with an IPv6 address in brackets ([::]:53). Port 0 takes a
  // free port, the same for UDP and TCP.
  std::vector<std::string> listen{};
  // UDP sockets per address, sharing its port (SO_REUSEPORT), so that
  // several io threads answer at once.
  std::size_t udp_sockets = 2;
  std::size_t tcp_connections = 256;
  std::size_t tcp_per_client = 16;
  // To wait for the next query on a connection, or to read or write one
  // (Knot's tcp-idle-timeout).
  std::chrono::milliseconds tcp_timeout{10000};
  // To write each message of a zone transfer (Knot's tcp-io-timeout).
  std::chrono::milliseconds transfer_timeout{500};
  dns::RateLimitSettings rate{};
  dns::EngineSettings engine{};
  // ADDRESS/PREFIX: queries from these are answered from the internal
  // catalog, with the internal record sets (spec 8.4).
  std::vector<std::string> internal_networks{};
  // The records an update may carry (dns.update_records), and the updates
  // waiting for the update thread past which more go unanswered
  // (dns.update_queue). The node reads them; the server does not.
  std::size_t update_records = 13104;
  std::size_t update_queue = 64;
  // How often a zone change is decided before it is given up
  // (dns.change_tries). The node reads it; the server does not.
  int change_tries = 8;
  // How long a change to a zone may take (dns.change_deadline): an update from
  // its arrival, its time in the queue included; each agreement and store
  // call a change makes; and a wait for a zone's reseed. The node reads it;
  // the server does not.
  std::chrono::milliseconds change_deadline{30000};
  // How long a bound or service set's stored value stands before the
  // materialiser may store another (dns.materialise_interval, Decision 121),
  // 1 s to 1 h. The node reads it; the server does not.
  std::chrono::milliseconds materialise_interval{60000};
  // A zone's snapshot every this many entries (dns.snapshot_entries), or once
  // this many octets of entries are applied since the last
  // (dns.snapshot_octets, 0 for none); the entries' octets kept below the
  // newest snapshot, for IXFR (dns.journal_octets), and the entries kept there
  // (dns.journal_depth). The node reads them; the server does not.
  std::uint64_t snapshot_entries = 1000;
  std::uint64_t snapshot_octets = 16u << 20;
  std::uint64_t journal_octets = 100u << 20;
  std::uint64_t journal_depth = 20;
};

// A network as dns.internal_networks names it.
struct Network {
  std::array<std::uint8_t, 16> address{};
  std::size_t size = 0;  // 4 or 16
  unsigned prefix = 0;

  // Whether `address` (4 or 16 octets) is in it.
  bool contains(std::span<const std::uint8_t> address) const;
};

// Reads ADDRESS/PREFIX; throws std::invalid_argument.
Network parse_network(const std::string& text);

// An address and port a listener is bound to.
struct Bound {
  std::string address;
  std::uint16_t port = 0;
  bool tcp = false;
};

class DnsServer {
 public:
  // `entropy`: the root's, drawn on here for the cookie secret and the rate
  // limiter's key. `time` paces the rate limiter; `wall` dates the cookies.
  DnsServer(boost::asio::io_context& io, DnsServerSettings settings, dannan::crypto::Entropy& entropy, const dannan::contract::TimeSource& time,
            const dannan::contract::WallClock& wall);
  ~DnsServer();
  DnsServer(const DnsServer&) = delete;
  DnsServer& operator=(const DnsServer&) = delete;

  // What takes a dynamic update (opcode 5): the message and the client's
  // address (4 or 16 octets), and a reply to call once, from any thread,
  // with the response (empty: none). It must not wait on the io thread it
  // is called from. Without one, an update is answered NOTIMP.
  using UpdateHandler =
      std::function<void(std::vector<std::uint8_t> message, std::vector<std::uint8_t> client, std::function<void(std::vector<std::uint8_t>)> reply)>;
  // Before start().
  void on_update(UpdateHandler handler);
  // What answers a query for a name in no zone the catalog holds, in place
  // of REFUSED: a resolver for internal clients (spec 8.4). The same shape
  // as an update's handler, with the transport the client used (true: TCP).
  using ResolveHandler = std::function<void(std::vector<std::uint8_t> query, bool tcp, std::function<void(std::vector<std::uint8_t>)> reply)>;
  // Before start().
  void on_resolve(ResolveHandler handler);

  // What answers a zone transfer: AXFR or IXFR over TCP, IXFR over UDP. The
  // query, the client's address, the transport (true: TCP), the outside
  // catalog of the client's view, never the internal one (internal sets are
  // never transferred), the view's name ("" for the default), and a reply to
  // call once, from any thread, with the messages of the answer, written in
  // order each within the transfer timeout (empty: the connection ends; over
  // UDP only the first is sent). Without one, every transfer is refused
  // (the engine refuses AXFR and IXFR): the node sets one wherever it serves
  // zones (the store open, under key custody), and it refuses what no rule
  // of the zone lets in.
  using TransferHandler =
      std::function<void(std::vector<std::uint8_t> query, std::vector<std::uint8_t> client, bool tcp, std::shared_ptr<const dns::Catalog> catalog,
                         std::string view, std::function<void(std::vector<std::vector<std::uint8_t>>)> reply)>;
  // Before start().
  void on_transfer(TransferHandler handler);

  // Binds every address and starts answering from an empty catalog (REFUSED
  // to every query). Throws std::runtime_error naming an address it cannot
  // read or bind; nothing is left listening then.
  void start();
  // A view (spec 8.4): the networks it answers, ADDRESS/PREFIX, its
  // catalogs, public and internal, and its name.
  struct ViewCatalogs {
    std::vector<std::string> networks;
    std::shared_ptr<const dns::Catalog> catalog;
    std::shared_ptr<const dns::Catalog> internal;
    std::string name{};
  };
  // Answers from `catalog` from now on, and the internal networks from
  // `internal` (`catalog` when none); a client in a view's networks from
  // that view's, the first that holds it. From any thread. A network that
  // cannot be read is passed over.
  void serve(std::shared_ptr<const dns::Catalog> catalog, std::shared_ptr<const dns::Catalog> internal = nullptr, std::vector<ViewCatalogs> views = {});
  // Closes every listener and connection and waits, up to a second, for
  // them to finish. From any thread but the io context's.
  void stop();

  std::vector<Bound> bound() const;
  // TCP connections closed at once for being past tcp_connections or
  // tcp_per_client, since start; and the addresses of their clients since
  // the last call, each once, in order.
  std::uint64_t refused_connections() const;
  std::vector<std::string> take_refused_clients();

  struct Shared;

 private:
  boost::asio::io_context& _io;
  std::shared_ptr<Shared> _shared;
};

// Reads HOST:PORT as dns.listen has it; throws std::invalid_argument.
std::pair<std::string, std::uint16_t> parse_listen(const std::string& text);

}  // namespace manannan::daemon
