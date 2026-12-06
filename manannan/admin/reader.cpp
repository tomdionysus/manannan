//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include "manannan/admin/reader.h"

#include <limits>

namespace manannan::admin {

json::value error_body(const std::string& code, const std::string& message) {
  return json::object{{"error", json::object{{"code", code}, {"message", message}}}};
}

Reader::Reader(const json::value& value, std::string what) : _object(value.if_object()), _what(std::move(what)) {
  if (!_object) throw ApiError(400, "not_an_object", _what + " is not a JSON object");
}

const json::value* Reader::find(const char* name) {
  _read.insert(name);
  const auto found = _object->find(name);
  return found == _object->end() ? nullptr : &found->value();
}

ApiError Reader::wrong_type(const char* name, const char* expected) const { return ApiError(400, "wrong_type", _what + ": " + name + " is not " + expected); }

const json::value& Reader::value(const char* name) {
  const auto found = find(name);
  if (!found) throw ApiError(400, "missing_field", _what + " has no " + name);
  return *found;
}

const json::value* Reader::optional_value(const char* name) { return find(name); }

std::optional<std::string> Reader::optional_string(const char* name) {
  const auto found = find(name);
  if (!found) return std::nullopt;
  if (!found->is_string()) throw wrong_type(name, "a string");
  return std::string(found->get_string());
}

std::string Reader::string(const char* name) {
  const auto& found = value(name);
  if (!found.is_string()) throw wrong_type(name, "a string");
  return std::string(found.get_string());
}

namespace {

// An integer from 0 to `most`, or none.
std::optional<std::uint64_t> whole(const json::value& value, std::uint64_t most) {
  if (value.is_uint64()) return value.get_uint64() <= most ? std::optional(value.get_uint64()) : std::nullopt;
  if (value.is_int64() && value.get_int64() >= 0 && static_cast<std::uint64_t>(value.get_int64()) <= most) return static_cast<std::uint64_t>(value.get_int64());
  return std::nullopt;
}

}  // namespace

std::uint32_t Reader::uint32(const char* name) {
  value(name);
  return *optional_uint32(name);
}

std::optional<std::uint32_t> Reader::optional_uint32(const char* name) {
  const auto found = find(name);
  if (!found) return std::nullopt;
  const auto read = whole(*found, std::numeric_limits<std::uint32_t>::max());
  if (!read) throw wrong_type(name, "an integer from 0 to 4294967295");
  return static_cast<std::uint32_t>(*read);
}

std::optional<std::uint16_t> Reader::optional_uint16(const char* name) {
  const auto found = find(name);
  if (!found) return std::nullopt;
  const auto read = whole(*found, std::numeric_limits<std::uint16_t>::max());
  if (!read) throw wrong_type(name, "an integer from 0 to 65535");
  return static_cast<std::uint16_t>(*read);
}

std::optional<bool> Reader::optional_boolean(const char* name) {
  const auto found = find(name);
  if (!found) return std::nullopt;
  if (!found->is_bool()) throw wrong_type(name, "true or false");
  return found->get_bool();
}

std::optional<std::vector<std::string>> Reader::optional_strings(const char* name) {
  const auto found = find(name);
  if (!found) return std::nullopt;
  if (!found->is_array()) throw wrong_type(name, "an array of strings");
  std::vector<std::string> read;
  for (const auto& item : found->get_array()) {
    if (!item.is_string()) throw wrong_type(name, "an array of strings");
    read.emplace_back(item.get_string());
  }
  return read;
}

void Reader::done() const {
  for (const auto& field : *_object)
    if (!_read.count(std::string(field.key())))
      throw ApiError(400, "unknown_field", _what + " has a field this route does not know: " + std::string(field.key()));
}

}  // namespace manannan::admin
