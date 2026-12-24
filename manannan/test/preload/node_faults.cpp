//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Faults of the machine under a running daemon, for daemon_node_test.cpp
// alone: preloaded into the daemon it starts, built with the tests and
// installed nowhere. Told by the environment:
//
//   MANANNAN_TEST_REFUSE_RENAME  a file; nothing is renamed onto it, as on a
//                                full disk, while the file beside it with
//                                ".refuse" added exists. Each refusal adds a
//                                line to the one with ".refused" added.
//   MANANNAN_TEST_CLOCK_BACK     seconds; the wall clock reads that far back.
//   MANANNAN_TEST_HOLD_BIND      PORT:FILE; a bind to that port waits until
//                                the file exists, for a minute at most.
//
// The calls go to the kernel and not to the next definition, so the library
// keeps no state and works under the sanitizers' own interceptors.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>

namespace {
time_t clock_back() {
  const char* seconds = std::getenv("MANANNAN_TEST_CLOCK_BACK");
  return seconds ? static_cast<time_t>(std::atoll(seconds)) : 0;
}

bool refused(const char* to) {
  const char* file = std::getenv("MANANNAN_TEST_REFUSE_RENAME");
  if (!file || std::string(to) != file || ::access((std::string(file) + ".refuse").c_str(), F_OK) != 0) return false;
  const int log = ::open((std::string(file) + ".refused").c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
  if (log < 0 || ::write(log, "refused\n", 8) != 8) std::abort();
  ::close(log);
  return true;
}

void hold(const sockaddr* address) {
  const char* told = std::getenv("MANANNAN_TEST_HOLD_BIND");
  if (!told || !address) return;
  const std::string value(told);
  const auto colon = value.find(':');
  if (colon == std::string::npos) return;
  in_port_t port = 0;
  if (address->sa_family == AF_INET) {
    sockaddr_in in{};
    std::memcpy(&in, address, sizeof in);
    port = in.sin_port;
  } else if (address->sa_family == AF_INET6) {
    sockaddr_in6 in6{};
    std::memcpy(&in6, address, sizeof in6);
    port = in6.sin6_port;
  } else {
    return;
  }
  if (ntohs(port) != std::atoi(value.substr(0, colon).c_str())) return;
  const std::string file = value.substr(colon + 1);
  const timespec pause{0, 20'000'000};
  for (int waited = 0; waited < 3000 && ::access(file.c_str(), F_OK) != 0; ++waited) ::syscall(SYS_nanosleep, &pause, nullptr);
}
}  // namespace

extern "C" {
int rename(const char* from, const char* to) noexcept {
  if (refused(to)) {
    errno = ENOSPC;
    return -1;
  }
  return static_cast<int>(::syscall(SYS_renameat, AT_FDCWD, from, AT_FDCWD, to));
}

int bind(int socket, const sockaddr* address, socklen_t length) noexcept {
  hold(address);
  return static_cast<int>(::syscall(SYS_bind, socket, address, length));
}

int clock_gettime(clockid_t clock, timespec* now) noexcept {
  const auto result = static_cast<int>(::syscall(SYS_clock_gettime, clock, now));
  if (result == 0 && (clock == CLOCK_REALTIME || clock == CLOCK_REALTIME_COARSE)) now->tv_sec -= clock_back();
  return result;
}

int gettimeofday(timeval* __restrict now, void* __restrict) noexcept {
  timespec read{};
  if (clock_gettime(CLOCK_REALTIME, &read) != 0) return -1;
  now->tv_sec = read.tv_sec;
  now->tv_usec = static_cast<suseconds_t>(read.tv_nsec / 1000);
  return 0;
}

time_t time(time_t* out) noexcept {
  timespec read{};
  if (clock_gettime(CLOCK_REALTIME, &read) != 0) return -1;
  if (out) *out = read.tv_sec;
  return read.tv_sec;
}
}
