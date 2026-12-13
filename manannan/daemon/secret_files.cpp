//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Each check is made on what was opened (O_NOFOLLOW, then fstat), so a file
// swapped in between a check and its use is refused too. Errors name the
// path and why, never the content.
#include "manannan/daemon/secret_files.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string>

namespace manannan::daemon {

namespace {

class Fd {
 public:
  explicit Fd(int fd) : _fd(fd) {}
  ~Fd() {
    if (_fd >= 0) ::close(_fd);
  }
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
  int get() const { return _fd; }

 private:
  int _fd;
};

[[noreturn]] void refuse(const std::filesystem::path& path, const std::string& why) { throw SecretFileRefused(path.string() + ": " + why); }

// What is wrong with an opened file or directory, kept by `owner`; empty when nothing is.
std::string unsafe(int fd, uid_t owner, bool directory) {
  struct stat st{};
  if (::fstat(fd, &st) != 0) return std::string("cannot be examined: ") + std::strerror(errno);  // LCOV_EXCL_LINE
  if (directory ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode)) return directory ? "its directory is not a directory" : "is not a regular file";
  if (st.st_uid != owner) return directory ? "its directory is owned by another user" : "is owned by another user";
  if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) return directory ? "its directory is writable by its group or others" : "is writable by its group or others";
  return {};
}

// The file's directory, opened and found safe.
void check_directory(const std::filesystem::path& path, uid_t owner) {
  const auto parent = path.parent_path().empty() ? std::filesystem::path(".") : path.parent_path();
  const Fd dir(::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  if (dir.get() < 0) refuse(path, std::string("its directory cannot be opened: ") + std::strerror(errno));
  if (const auto why = unsafe(dir.get(), owner, true); !why.empty()) refuse(path, why);
}

int open_checked(const std::filesystem::path& path, uid_t owner) {
  check_directory(path, owner);
  const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) refuse(path, errno == ELOOP ? std::string("is a symlink") : std::string("cannot be opened: ") + std::strerror(errno));
  if (const auto why = unsafe(fd, owner, false); !why.empty()) {
    ::close(fd);
    refuse(path, why);
  }
  return fd;
}

}  // namespace

std::string PosixSecretFiles::read(const std::filesystem::path& path) {
  const Fd fd(open_checked(path, _owner));
  std::string text;
  char buffer[4096];
  for (;;) {
    const auto got = ::read(fd.get(), buffer, sizeof buffer);
    if (got < 0 && errno == EINTR) continue;                                            // LCOV_EXCL_LINE
    if (got < 0) refuse(path, std::string("cannot be read: ") + std::strerror(errno));  // LCOV_EXCL_LINE
    if (got == 0) break;
    text.append(buffer, static_cast<std::size_t>(got));
    if (text.size() > 65536) refuse(path, "is larger than a credentials file");
  }
  return text;
}

void PosixSecretFiles::replace(const std::filesystem::path& path, const std::string& text) {
  {
    const Fd existing(open_checked(path, _owner));
  }
  auto staged = path;
  staged += ".manannan-new";
  ::unlink(staged.c_str());
  const Fd fd(::open(staged.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
  if (fd.get() < 0) refuse(path, std::string("its replacement cannot be made: ") + std::strerror(errno));  // LCOV_EXCL_LINE
  const auto fail = [&](const char* what) {
    const auto why = std::string(what) + std::strerror(errno);  // LCOV_EXCL_LINE
    ::unlink(staged.c_str());                                   // LCOV_EXCL_LINE
    refuse(path, why);                                          // LCOV_EXCL_LINE
  };
  if (::fchmod(fd.get(), 0600) != 0) fail("its replacement cannot be made private: ");  // LCOV_EXCL_LINE
  std::size_t done = 0;
  while (done < text.size()) {
    const auto put = ::write(fd.get(), text.data() + done, text.size() - done);
    if (put < 0 && errno == EINTR) continue;                   // LCOV_EXCL_LINE
    if (put < 0) fail("its replacement cannot be written: ");  // LCOV_EXCL_LINE
    done += static_cast<std::size_t>(put);
  }
  if (::fsync(fd.get()) != 0) fail("its replacement cannot be synced: ");                             // LCOV_EXCL_LINE
  if (::rename(staged.c_str(), path.c_str()) != 0) fail("its replacement cannot be put in place: ");  // LCOV_EXCL_LINE
}

}  // namespace manannan::daemon
