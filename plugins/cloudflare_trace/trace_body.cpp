//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "trace_body.h"

#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/objects.h>

#include <sstream>
#include <stdexcept>

namespace manannan::trace {

std::string parse_body(const std::string& body, Family family) {
  if (body.size() > max_body_bytes) throw std::runtime_error("trace answer longer than " + std::to_string(max_body_bytes) + " bytes");
  std::optional<std::string> address;
  std::istringstream lines(body);
  std::string line;
  while (std::getline(lines, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.rfind("ip=", 0) != 0) continue;
    if (address) throw std::runtime_error("trace answer names more than one address");
    address = line.substr(3);
  }
  if (!address) throw std::runtime_error("trace answer names no address");
  in6_addr parsed{};  // room for either
  const bool v6 = family == Family::ipv6;
  if (inet_pton(v6 ? AF_INET6 : AF_INET, address->c_str(), &parsed) != 1)
    throw std::runtime_error(std::string("trace answer's address is not ") + (v6 ? "IPv6" : "IPv4"));
  return *address;
}

std::optional<std::string> rsa_in_chain(const STACK_OF(X509) * chain) {
  if (chain == nullptr || sk_X509_num(chain) == 0) return "no verified certificate chain";
  // Only ECDSA and EdDSA are let through: RSA is named as such, anything else refused as unknown.
  auto allowed = [](int nid) { return nid == EVP_PKEY_EC || nid == EVP_PKEY_ED25519 || nid == EVP_PKEY_ED448; };
  auto is_rsa = [](int nid) { return nid == EVP_PKEY_RSA || nid == EVP_PKEY_RSA_PSS; };
  for (int i = 0; i < sk_X509_num(chain); ++i) {
    X509* certificate = sk_X509_value(chain, i);
    const std::string which = "certificate " + std::to_string(i) + " in the chain";
    const int key = EVP_PKEY_get_base_id(X509_get0_pubkey(certificate));
    if (is_rsa(key)) return which + " has an RSA key";
    if (!allowed(key)) return which + " has a key that is neither ECDSA nor EdDSA";
    int digest = NID_undef;
    int signer = NID_undef;
    if (OBJ_find_sigid_algs(X509_get_signature_nid(certificate), &digest, &signer) != 1 || !allowed(signer))
      return which + (is_rsa(signer) ? " is RSA-signed" : " is signed by neither ECDSA nor EdDSA");
  }
  return std::nullopt;
}

}  // namespace manannan::trace
