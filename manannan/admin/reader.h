//
// Manannan - plugin-based dynamic DNS updater
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// The admin API's failures and its strict reading of JSON bodies (spec 11.2):
// a field a route does not know is refused, never ignored.
#pragma once
#include <dannan/json/json.h>

#include <cstdint>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace manannan::admin {

namespace json = dannan::json;

// A failure the API answers with: its status, and the body
// {"error":{"code","message"}}.
class ApiError : public std::runtime_error {
 public:
  ApiError(int status, std::string code, const std::string& message) : std::runtime_error(message), _status(status), _code(std::move(code)) {}
  int status() const noexcept { return _status; }
  const std::string& code() const noexcept { return _code; }

 private:
  int _status;
  std::string _code;
};

// {"error":{"code":code,"message":message}}.
json::value error_body(const std::string& code, const std::string& message);

// Reads one JSON object's fields by name and type. Each failure is an
// ApiError, 400: "not_an_object", "missing_field", "wrong_type", and from
// done(), "unknown_field" for any field no call read.
class Reader {
 public:
  // `what` names the object in messages ("the record set").
  // `value` must outlive the reader, so a temporary is refused.
  Reader(const json::value& value, std::string what);
  Reader(json::value&& value, std::string what) = delete;

  std::string string(const char* name);
  std::optional<std::string> optional_string(const char* name);
  std::uint32_t uint32(const char* name);
  std::optional<std::uint32_t> optional_uint32(const char* name);
  std::optional<std::uint16_t> optional_uint16(const char* name);
  std::optional<bool> optional_boolean(const char* name);
  std::optional<std::vector<std::string>> optional_strings(const char* name);
  // A field's value as it is, for a nested object or array.
  const json::value& value(const char* name);
  const json::value* optional_value(const char* name);

  // Refuses the fields no call read.
  void done() const;

 private:
  const json::value* find(const char* name);
  ApiError wrong_type(const char* name, const char* expected) const;

  const json::object* _object;
  std::string _what;
  std::set<std::string> _read;
};

}  // namespace manannan::admin
