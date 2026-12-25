//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#pragma once
// A loopback HTTPS server for tests, and the certificates it serves, made
// at run time: a CA, optionally an intermediate, and a leaf for 127.0.0.1,
// each with an ECDSA P-256, an ML-DSA-65 or an RSA-2048 key. RSA appears here only to
// prove that the code under test refuses it.

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <csignal>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace manannan::test {

enum class KeyKind { ecdsa, ml_dsa_65, rsa };

struct PkeyFree {
  void operator()(EVP_PKEY* key) const { EVP_PKEY_free(key); }
};
struct X509Free {
  void operator()(X509* certificate) const { X509_free(certificate); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using Certificate = std::unique_ptr<X509, X509Free>;

inline Pkey make_key(KeyKind kind) {
  EVP_PKEY* key = kind == KeyKind::ecdsa       ? EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256")
                  : kind == KeyKind::ml_dsa_65 ? EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65")
                                               : EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", std::size_t{2048});
  if (key == nullptr) throw std::runtime_error("test key generation failed");
  return Pkey(key);
}

// A certificate for `key`, named `name`, signed by `issuer_key` under
// `issuer` (or self-signed when issuer is null).
inline Certificate make_certificate(EVP_PKEY* key, const std::string& name, X509* issuer, EVP_PKEY* issuer_key, bool ca) {
  Certificate certificate(X509_new());
  X509* x = certificate.get();
  X509_set_version(x, 2);
  static long serial = 1;
  ASN1_INTEGER_set(X509_get_serialNumber(x), serial++);
  X509_gmtime_adj(X509_getm_notBefore(x), -3600);
  X509_gmtime_adj(X509_getm_notAfter(x), 86400);
  X509_set_pubkey(x, key);
  X509_NAME_add_entry_by_txt(X509_get_subject_name(x), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(name.c_str()), -1, -1, 0);
  X509_set_issuer_name(x, issuer != nullptr ? X509_get_subject_name(issuer) : X509_get_subject_name(x));
  X509V3_CTX context;
  X509V3_set_ctx_nodb(&context);
  X509V3_set_ctx(&context, issuer != nullptr ? issuer : x, x, nullptr, nullptr, 0);
  const std::vector<std::pair<int, const char*>> extensions =
      ca ? std::vector<std::pair<int, const char*>>{{NID_basic_constraints, "critical,CA:TRUE"}, {NID_key_usage, "critical,keyCertSign,cRLSign"}}
         : std::vector<std::pair<int, const char*>>{{NID_basic_constraints, "critical,CA:FALSE"}, {NID_subject_alt_name, "IP:127.0.0.1,IP:::1"}};
  for (const auto& [nid, value] : extensions) {
    X509_EXTENSION* extension = X509V3_EXT_conf_nid(nullptr, &context, nid, value);
    X509_add_ext(x, extension, -1);
    X509_EXTENSION_free(extension);
  }
  // EdDSA and ML-DSA sign the message itself, with no separate digest.
  const bool whole = EVP_PKEY_is_a(issuer_key, "ED25519") == 1 || EVP_PKEY_is_a(issuer_key, "ML-DSA-65") == 1;
  const EVP_MD* digest = whole ? nullptr : EVP_sha256();
  if (X509_sign(x, issuer_key, digest) == 0) throw std::runtime_error("test certificate signing failed");
  return certificate;
}

inline std::string pem_of(X509* certificate) {
  BIO* bio = BIO_new(BIO_s_mem());
  PEM_write_bio_X509(bio, certificate);
  char* data = nullptr;
  const long size = BIO_get_mem_data(bio, &data);
  std::string out(data, static_cast<std::size_t>(size));
  BIO_free(bio);
  return out;
}

// A root, an optional intermediate, and a leaf for 127.0.0.1.
struct TestChain {
  Pkey root_key, intermediate_key, leaf_key;
  Certificate root, intermediate, leaf;

  TestChain(KeyKind root_kind, KeyKind leaf_kind, std::optional<KeyKind> intermediate_kind = std::nullopt) {
    root_key = make_key(root_kind);
    root = make_certificate(root_key.get(), "Manannan test root", nullptr, root_key.get(), true);
    X509* issuer = root.get();
    EVP_PKEY* issuer_key = root_key.get();
    if (intermediate_kind) {
      intermediate_key = make_key(*intermediate_kind);
      intermediate = make_certificate(intermediate_key.get(), "Manannan test intermediate", issuer, issuer_key, true);
      issuer = intermediate.get();
      issuer_key = intermediate_key.get();
    }
    leaf_key = make_key(leaf_kind);
    leaf = make_certificate(leaf_key.get(), "127.0.0.1", issuer, issuer_key, false);
  }

  std::string root_pem() const { return pem_of(root.get()); }
};

// Serves one fixed answer over HTTPS on 127.0.0.1 with `chain`'s leaf, its
// intermediate sent beside it. A handshake the client refuses ends that
// connection and nothing else.
class TlsServer {
 public:
  TlsServer(const TestChain& chain, int status, std::string body, bool ipv6 = false) : _status(status), _body(std::move(body)), _ipv6(ipv6) {
    std::signal(SIGPIPE, SIG_IGN);  // a client that refuses mid-answer closes the socket under SSL_write
    _context = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(_context, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate(_context, chain.leaf.get()) != 1 || SSL_CTX_use_PrivateKey(_context, chain.leaf_key.get()) != 1)
      throw std::runtime_error("test TLS server set-up failed");
    if (chain.intermediate) SSL_CTX_add1_chain_cert(_context, chain.intermediate.get());
    _listener = ::socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    const int yes = 1;
    ::setsockopt(_listener, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (ipv6) {
      sockaddr_in6 address{};
      address.sin6_family = AF_INET6;
      address.sin6_addr = in6addr_loopback;
      if (::bind(_listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0 || ::listen(_listener, 16) < 0)
        throw std::runtime_error("bind or listen failed on ::1");
      socklen_t size = sizeof(address);
      ::getsockname(_listener, reinterpret_cast<sockaddr*>(&address), &size);
      _port = ntohs(address.sin6_port);
    } else {
      sockaddr_in address{};
      address.sin_family = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      if (::bind(_listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0 || ::listen(_listener, 16) < 0)
        throw std::runtime_error("bind or listen failed");
      socklen_t size = sizeof(address);
      ::getsockname(_listener, reinterpret_cast<sockaddr*>(&address), &size);
      _port = ntohs(address.sin_port);
    }
    if (::pipe(_wake) < 0) throw std::runtime_error("pipe failed");
    _thread = std::thread([this] { serve(); });
  }

  ~TlsServer() {
    const char byte = 0;
    (void)!::write(_wake[1], &byte, 1);
    _thread.join();
    ::close(_listener);
    ::close(_wake[0]);
    ::close(_wake[1]);
    SSL_CTX_free(_context);
  }

  TlsServer(const TlsServer&) = delete;
  TlsServer& operator=(const TlsServer&) = delete;

  // Another answer from here on: one that names url(), say, which is known only once this listens.
  void answer_with(std::string body) {
    const std::lock_guard lock(_body_mutex);
    _body = std::move(body);
  }

  std::string url(const std::string& path = "/cdn-cgi/trace") const {
    return std::string(_ipv6 ? "https://[::1]:" : "https://127.0.0.1:") + std::to_string(_port) + path;
  }

 private:
  void serve() {
    for (;;) {
      pollfd fds[2] = {{_listener, POLLIN, 0}, {_wake[0], POLLIN, 0}};
      if (::poll(fds, 2, -1) < 0) continue;
      if (fds[1].revents) return;
      if (!(fds[0].revents & POLLIN)) continue;
      const int connection = ::accept(_listener, nullptr, nullptr);
      if (connection < 0) continue;
      answer(connection);
      ::close(connection);
    }
  }

  void answer(int connection) {
    SSL* ssl = SSL_new(_context);
    SSL_set_fd(ssl, connection);
    if (SSL_accept(ssl) == 1) {
      std::string request;
      char buffer[4096];
      while (request.find("\r\n\r\n") == std::string::npos) {
        const int received = SSL_read(ssl, buffer, sizeof(buffer));
        if (received <= 0) break;
        request.append(buffer, static_cast<std::size_t>(received));
      }
      const std::string body = [this] {
        const std::lock_guard lock(_body_mutex);
        return _body;
      }();
      const std::string response =
          "HTTP/1.1 " + std::to_string(_status) + " Test\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
      SSL_write(ssl, response.data(), static_cast<int>(response.size()));
      SSL_shutdown(ssl);
    }
    SSL_free(ssl);
  }

  int _status;
  std::mutex _body_mutex;
  std::string _body;
  bool _ipv6;
  SSL_CTX* _context = nullptr;
  int _listener = -1;
  int _wake[2] = {-1, -1};
  std::uint16_t _port = 0;
  std::thread _thread;
};

}  // namespace manannan::test
