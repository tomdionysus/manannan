//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// A version 1 key custody as Dannan 0.14 wrote it for a 0.5 node: what
// `manannan upgrade-custody` starts from. Dannan's own test fixture
// (dannan/test/fixtures/custody_v1.h) is not installed, so it is kept here.
#pragma once

#include <dannan/identity/argon2.h>
#include <dannan/identity/crypto.h>
#include <dannan/identity/key_custody.h>
#include <dannan/identity/signing.h>
#include <dannan/net/codec.h>

#include <array>
#include <filesystem>
#include <fstream>
#include <optional>
#include <span>
#include <string_view>

namespace manannan::test {

// Under the passphrase `passphrase` (Argon2id at the cheapest costs), an
// ES256 node key, HKDF-SHA256 and AES-256-GCM, with `seal_root`.
inline void write_custody_v1(const std::filesystem::path& state, const dannan::identity::Secret& seal_root, const dannan::identity::Secret& passphrase) {
  const auto text = [](std::string_view s) { return std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(s.data()), s.size()); };
  const dannan::identity::Argon2Costs costs{1024, 1, 1};
  const std::array<std::uint8_t, 16> salt{7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7};
  const std::array<std::uint8_t, 16> file_id{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  dannan::net::Writer header;
  header.raw(text("DNNKEY01"));
  header.u8(static_cast<std::uint8_t>(dannan::identity::KeySource::Kind::passphrase));
  header.u32(costs.memory_kib);
  header.u32(costs.iterations);
  header.u32(costs.lanes);
  header.fixed(salt);
  const auto stretched = dannan::identity::argon2id(passphrase.reveal(), salt, costs);
  header.fixed(file_id);
  const auto pkcs8 = dannan::identity::SigningKey::generate(dannan::identity::SigningAlgorithm::es256).to_pkcs8();
  dannan::net::Writer body;
  body.u8(1);
  body.u32(static_cast<std::uint32_t>(pkcs8.size()));
  body.raw(pkcs8.reveal());
  body.raw(seal_root.reveal());
  const auto kek = dannan::identity::hkdf_sha256_secret(stretched.reveal(), file_id, text("dannan/custody/1"));
  const auto sealed = dannan::identity::aes_gcm_seal(std::span<const std::uint8_t, 32>(kek.reveal().data(), 32), body.data(), header.data());
  dannan::net::Writer file;
  file.raw(header.data());
  file.fixed(sealed.nonce);
  file.fixed(sealed.tag);
  file.bytes(sealed.ciphertext);
  std::filesystem::create_directories(state / "identity");
  std::ofstream(state / "identity" / "custody", std::ios::binary)
      .write(reinterpret_cast<const char*>(file.data().data()), static_cast<std::streamsize>(file.data().size()));
}

}  // namespace manannan::test
