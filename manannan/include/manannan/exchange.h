//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// One HTTP exchange through Dannan's Requester port, waited for. The service
// calls its sources and registries on its own thread, which may wait; the
// exchange itself runs on the executor's threads, which never do. Dannan's
// http::Client as that port, until Client derives from it. And the TLS an
// external system forces on its own connection, each classical part under
// that connection's Relaxation (Decision 39): the root hands in the Suite's
// groups and signature algorithms, and the logger the WARNs go to, as
// `tuning`; the kind adds what its system forces.
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <string>
#include <utility>

#include "dannan/crypto/relaxation.h"
#include "dannan/dns/resolver.h"
#include "dannan/http/client.h"
#include "dannan/http/requester.h"
#include "dannan/listen/certificates.h"
#include "dannan/listen/connector.h"

namespace manannan {

using HttpOutcome = dannan::contract::Outcome<dannan::http::ClientResponse>;

// Sends `request` and waits for its outcome. Must not be called on one of
// the executor's threads: it would wait on itself.
inline HttpOutcome exchange(dannan::http::Requester& http, const boost::asio::any_io_executor& executor, dannan::http::ClientRequest request,
                            std::chrono::milliseconds deadline) {
  auto promise = std::make_shared<std::promise<HttpOutcome>>();
  auto outcome = promise->get_future();
  http.send(std::move(request), deadline, executor, [promise](HttpOutcome done) { promise->set_value(std::move(done)); });
  return outcome.get();
}

// Dannan's http::Client as the Requester port: the adapter the root builds
// for each external system's connection.
class ClientRequester final : public dannan::http::Requester {
 public:
  // `names` looks the hosts up and `time` keeps the deadlines; both must outlive this.
  ClientRequester(boost::asio::any_io_executor executor, dannan::dns::Resolver& names, dannan::http::ClientOptions options,
                  const dannan::contract::TimeSource& time)
      : _client(std::move(executor), names, &time, std::move(options)) {}

  void send(dannan::http::ClientRequest request, std::chrono::milliseconds deadline, boost::asio::any_io_executor executor,
            std::function<void(HttpOutcome)> done) override {
    _client.send(std::move(request), deadline, std::move(executor), std::move(done));
  }

 private:
  dannan::http::Client _client;
};

// The handshake signatures of a WebPKI ECDSA chain, P-256 and P-384.
inline constexpr const char* ecdsa_signature_algorithms = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384";
// Those of an RSA chain: RSA-PSS for the handshake, PKCS#1 v1.5 for the chain's own signatures.
inline constexpr const char* rsa_signature_algorithms = "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pkcs1_sha256";
// The classical group taken after the hybrid, where the far end may offer none.
inline constexpr const char* classical_group = "X25519";

// TLS to an external system whose chain is WebPKI ECDSA and which offers the
// hybrid group: the key exchange stays the Suite's alone; the server's ECDSA
// chain is taken under `relaxation`, a WARN at each handshake. RSA anywhere in
// the chain stays refused.
inline dannan::listen::ClientTls ecdsa_external_tls(dannan::listen::TlsTuning tuning, dannan::crypto::Relaxation relaxation) {
  dannan::listen::ClientTls tls;
  tuning.signature_algorithms += std::string(":") + ecdsa_signature_algorithms;
  tuning.classical.peer = std::move(relaxation);
  tls.tuning = std::move(tuning);
  return tls;
}

// TLS to an external system that serves only RSA certificates and may offer
// no hybrid group: its RSA chain, and X25519 after the hybrid, each under
// `relaxation`, for that connection alone (the maintainer's rule: an external
// system that forces it and cannot change).
inline dannan::listen::ClientTls rsa_external_tls(dannan::listen::TlsTuning tuning, dannan::crypto::Relaxation relaxation) {
  dannan::listen::ClientTls tls;
  tuning.groups += std::string(":") + classical_group;
  tuning.signature_algorithms += std::string(":") + rsa_signature_algorithms;
  tuning.classical.groups = relaxation;
  tuning.classical.peer = std::move(relaxation);
  tls.tuning = std::move(tuning);
  tls.allow_rsa = true;
  return tls;
}

}  // namespace manannan
