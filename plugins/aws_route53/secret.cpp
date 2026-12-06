//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "secret.h"

#include <cstdint>
#include <span>

#include "dannan/identity/crypto.h"

namespace manannan::aws {
namespace {
std::span<const std::uint8_t> octets(std::string_view value) { return {reinterpret_cast<const std::uint8_t*>(value.data()), value.size()}; }
}  // namespace

Secret::Secret(std::string&& value) {
  if (!value.empty()) _bytes = dannan::identity::Secret(octets(value));
  dannan::identity::cleanse({reinterpret_cast<std::uint8_t*>(value.data()), value.size()});
  value.clear();
}

Secret::Secret(const Secret& other) {
  if (!other.empty()) _bytes = dannan::identity::Secret(other._bytes.reveal());
}

Secret& Secret::operator=(const Secret& other) {
  if (this != &other) _bytes = other.empty() ? dannan::identity::Secret() : dannan::identity::Secret(other._bytes.reveal());
  return *this;
}

}  // namespace manannan::aws
