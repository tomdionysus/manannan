//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Key material: a value that cannot be printed or turned into a string by
// accident, held in Dannan's secure memory (pages of its own, locked out of
// swap where the process may lock memory, left out of core dumps, wiped
// before they are released). reveal() is the one way to the bytes, for the
// code that signs with them or sends them.
#pragma once
#include <iosfwd>
#include <string>
#include <string_view>

#include "dannan/identity/secure_memory.h"

namespace manannan::aws {

class Secret {
 public:
  Secret() = default;
  // Copies the value into secure memory and cleanses the string it came from.
  explicit Secret(std::string&& value);
  Secret(const Secret& other);
  Secret& operator=(const Secret& other);
  Secret(Secret&& other) noexcept = default;
  Secret& operator=(Secret&& other) noexcept = default;
  ~Secret() = default;

  bool empty() const { return _bytes.size() == 0; }
  std::string_view reveal() const { return {reinterpret_cast<const char*>(_bytes.reveal().data()), _bytes.size()}; }

  friend std::ostream& operator<<(std::ostream&, const Secret&) = delete;

 private:
  dannan::identity::Secret _bytes;
};

}  // namespace manannan::aws
