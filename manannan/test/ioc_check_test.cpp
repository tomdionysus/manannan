//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
// Inversion of control, enforced. Outside the composition root
// (manannan/daemon/node.cpp) and the adapters, nothing names a clock, the
// environment, a thread, a process, a file write, a socket, a cryptographic
// library, Dagda's store, or a concrete adapter or sink: everything else
// takes the port.
// After Lugh's node_ioc_check_test.cpp. The daemon, its libraries and the
// plugins are checked; the tests and fuzz targets are not the service.
// Comments are not searched: a comment naming getenv is not a call.

#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#ifndef MANANNAN_SOURCE_DIR
#error "MANANNAN_SOURCE_DIR must name the source tree"
#endif

namespace {

struct Pattern {
  std::string name;
  // Plain text every match contains: only a line holding one goes to the
  // regex, which is slow, and which stays the judge.
  std::vector<std::string> needles;
  std::regex regex;
  // A line the pattern must catch, so a pattern that has stopped matching
  // anything, or whose needles miss what its regex catches, fails here rather
  // than passing everything.
  std::string example;

  bool matches(const std::string& line) const {
    const auto holds = [&](const std::string& needle) { return line.find(needle) != std::string::npos; };
    return std::any_of(needles.begin(), needles.end(), holds) && std::regex_search(line, regex);
  }
};

std::vector<Pattern> patterns() {
  return {
      // A clock's now(), not a member of ours that happens to be called now.
      {"::now()", {"::now()"}, std::regex(R"(\b(?:\w+_clock|Clock)::now\(\))"), "auto t = std::chrono::system_clock::now();"},
      {"std::time(", {"std::time("}, std::regex(R"(std::time\()"), "const auto t = std::time(nullptr);"},
      {"getenv", {"getenv"}, std::regex(R"(\bgetenv\b)"), "const char* home = std::getenv(\"HOME\");"},
      {"gethostname", {"gethostname"}, std::regex(R"(\bgethostname\b)"), "gethostname(name, sizeof name);"},
      // A thread started, not a caller named (std::thread::id starts none).
      {"thread", {"thread"}, std::regex(R"(std::j?thread\b(?!::id\b)|\bthread_pool\b)"), "std::thread worker([] {});"},
      {"fork/exec/popen",
       {"fork", "exec", "popen", "posix_spawn", "system"},
       std::regex(R"(\b(?:fork|vfork|execv\w*|execl\w*|popen|posix_spawn\w*|system)\s*\()"),
       "if (fork() == 0) {"},
      // std::filesystem, or the fs alias this tree gives it.
      {"file write",
       {"ofstream", "fopen", "filesystem::", "fs::"},
       std::regex(
           R"(std::ofstream\b|\bfopen\s*\(|\b(?:std::filesystem|fs)::(?:rename|remove|remove_all|create_directories|create_directory|copy|copy_file|permissions)\b)"),
       "fs::rename(staged, path);"},
      {"randomness",
       {"RAND_bytes", "random_device", "randombytes"},
       std::regex(R"(\bRAND_bytes\b|std::random_device\b|\brandombytes\w*)"),
       "RAND_bytes(out, 32);"},
      // A POSIX call on a file, at global scope: ::open, ::write, ::rename and the rest.
      {"POSIX file call",
       {"::open", "::creat", "::write", "::unlink", "::rename", "::link", "::mkdir", "::fsync", "::ftruncate"},
       std::regex(R"((?:^|[^\w.>:])::(?:open|creat|write|unlink|rename|link|mkdir|fsync|ftruncate)\s*\()"),
       "const auto put = ::write(fd, data, size);"},
      // A POSIX socket call, at global scope. Asio, the servers' and the
      // forwarder's, is the network edge and is not named here.
      {"POSIX socket call",
       {"::socket", "::bind", "::connect", "::recv", "::send", "::poll", "::setsockopt", "::getsockopt", "::accept", "::listen"},
       std::regex(R"((?:^|[^\w.>:])::(?:socket|bind|connect|recv|recvfrom|send|sendto|poll|setsockopt|getsockopt|accept|listen)\s*\()"),
       "const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);"},
      {"terminal", {"isatty", "tcgetattr", "tcsetattr"}, std::regex(R"(\b(?:isatty|tcgetattr|tcsetattr)\b)"), "if (::isatty(1) == 1) {"},
      // The process's own memory: locking, mapping and limits.
      {"process memory",
       {"CRYPTO_secure_malloc_init", "mlock", "mmap", "setrlimit"},
       std::regex(R"(\bCRYPTO_secure_malloc_init\b|\bmlock(?:all)?\b|\bmmap\b|\bsetrlimit\b)"),
       "setrlimit(RLIMIT_CORE, &none);"},
      // A cryptographic library, reached past Dannan's ports and ours.
      {"crypto library", {"openssl/", "sodium"}, std::regex(R"(#\s*include\s*[<"](?:openssl/|sodium\.h|sodium/))"), "#include <openssl/sha.h>"},
      // The concrete adapters and sinks, by name, ours and Dannan's.
      {"concrete adapter",
       {"SystemClock", "ClientRequester", "HybridSealer", "SodiumBoxSealer", "FrostEd25519", "LoggerStdIO", "LoggerDannan", "SystemEntropy",
        "openssl::", "Evp"},
       std::regex(
           R"(\b(?:SystemClock|ClientRequester|HybridSealer|SodiumBoxSealer|FrostEd25519|LoggerStdIO|LoggerDannan|SystemEntropy)\b|\bopenssl::[A-Z]\w*|\bEvp[A-Z]\w*)"),
       "const auto sealer = std::make_unique<HybridSealer>(kem, hkdf, aead, custody);"},
      // Dannan's clocks, environment and disk, and Dagda's store files, are
      // the process's: only the composition root reaches for them.
      {"Dannan clock, environment or disk",
       {"SteadyTimeSource", "SystemWallClock", "steady_time_source", "system_wall_clock", "ProcessEnvironment", "PosixFileSystem", "PosixLocalStoreFiles"},
       std::regex(R"(\b(?:SteadyTimeSource|SystemWallClock|steady_time_source|system_wall_clock|ProcessEnvironment|PosixFileSystem|PosixLocalStoreFiles)\b)"),
       "const auto& wall = dannan::contract::system_wall_clock();"},
      // Dagda's store, reached past the Store port (Decision 125): its node,
      // its context, the adapter over it, or the context's own calls.
      {"Dagda store",
       {"dagda::Context", "dagda::Node", "DagdaStore", ".registers()", ".heads()", ".leases()", "->registers()", "->heads()", "->leases()"},
       std::regex(R"(\bdagda::(?:Context|Node)\b|\bDagdaStore\b|(?:\.|->)(?:registers|heads|leases)\(\))"),
       "const auto opened = _store.registers().open(space, options, wait);"},
  };
}

// Exempt from every pattern: the composition root, and the adapters, whose
// job is to be the one place that names the real thing.
const std::set<std::string> kAdapters = {
    "manannan/daemon/node.cpp",  // the composition root
    "manannan/daemon/clock.h",   // SystemClock: the wall clock and its waits
    "manannan/daemon/clock.cpp",
    "manannan/daemon/dagda_store.h",          // DagdaStore: Dagda's context, behind the Store port
    "manannan/daemon/forwarder_network.cpp",  // the recursor's sockets and their deadlines
    "manannan/daemon/sealing.h",              // HybridSealer and SodiumBoxSealer, behind the Sealer port
    "manannan/daemon/sealing.cpp",
    "manannan/daemon/secret_files.cpp",  // PosixSecretFiles: the certbot inis, behind the SecretFiles port
    "manannan/frost/frost.cpp",          // FROST on libsodium's Edwards25519, behind ThresholdScheme
    "manannan/frost/frost_ed25519.h",
    "manannan/frost/frost_ed25519.cpp",
    "manannan/include/manannan/exchange.h",  // ClientRequester: Dannan's HTTP client behind the Requester port
    "manannan/loggers/logger_dannan.h",      // the sink onto Dannan's status log
    "manannan/loggers/logger_stdio.h",       // the console sink
    "manannan/loggers/logger_stdio.cpp",
    "manannan/loggers/util.cpp",  // the console sink's timestamp
};

// The text with // and /* */ comments blanked, line breaks kept, string
// literals kept.
std::string strip_comments(const std::string& text) {
  std::string out;
  out.reserve(text.size());
  for (std::size_t i = 0; i < text.size();) {
    if (text[i] == '"') {
      std::size_t j = i + 1;
      while (j < text.size() && text[j] != '"') j += text[j] == '\\' ? 2 : 1;
      out.append(text, i, std::min(j + 1, text.size()) - i);
      i = j + 1;
    } else if (text.compare(i, 2, "//") == 0) {
      const auto end = text.find('\n', i);
      i = end == std::string::npos ? text.size() : end;
    } else if (text.compare(i, 2, "/*") == 0) {
      const auto close = text.find("*/", i + 2);
      const auto end = close == std::string::npos ? text.size() : close + 2;
      out.append(static_cast<std::size_t>(std::count(text.begin() + static_cast<std::ptrdiff_t>(i), text.begin() + static_cast<std::ptrdiff_t>(end), '\n')),
                 '\n');
      i = end;
    } else {
      out.push_back(text[i++]);
    }
  }
  return out;
}

// Every .cpp and .h of the daemon, its libraries and the plugins, by
// repository-relative path.
std::vector<std::string> service_sources(const std::filesystem::path& root) {
  std::vector<std::string> out;
  for (const auto* top : {"manannan", "plugins"}) {
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root / top)) {
      if (!entry.is_regular_file()) continue;
      const auto extension = entry.path().extension();
      if (extension != ".cpp" && extension != ".h") continue;
      const auto relative = entry.path().lexically_relative(root).generic_string();
      if (relative.rfind("manannan/test/", 0) == 0 || relative.rfind("manannan/fuzz/", 0) == 0) continue;
      out.push_back(relative);
    }
  }
  std::sort(out.begin(), out.end());
  return out;
}

const Pattern& named(const std::vector<Pattern>& all, const std::string& name) {
  return *std::find_if(all.begin(), all.end(), [&](const Pattern& p) { return p.name == name; });
}

}  // namespace

TEST(IocCheck, EveryPatternCatchesWhatItForbids) {
  for (const auto& pattern : patterns()) EXPECT_TRUE(pattern.matches(pattern.example)) << pattern.name;
}

TEST(IocCheck, OursAreNotTheirs) {
  // A member called now(), a namespace-qualified call, a word that only
  // contains one, a port by its interface, and a comment-free mention of a
  // library's name.
  const auto all = patterns();
  EXPECT_FALSE(named(all, "::now()").matches("const auto t = _time.now();"));
  EXPECT_FALSE(named(all, "POSIX file call").matches("socket.write(buffer);"));
  EXPECT_FALSE(named(all, "POSIX file call").matches("boost::asio::write(stream, buffer);"));
  EXPECT_FALSE(named(all, "POSIX socket call").matches("asio::connect(socket, endpoints);"));
  EXPECT_FALSE(named(all, "POSIX socket call").matches("_socket.send(buffer);"));
  EXPECT_FALSE(named(all, "fork/exec/popen").matches("const auto ecosystem = 1;"));
  EXPECT_FALSE(named(all, "file write").matches("std::ifstream in(path);"));
  EXPECT_FALSE(named(all, "concrete adapter").matches("const dannan::crypto::Hash& sha256;"));
  EXPECT_FALSE(named(all, "crypto library").matches("#include \"dannan/crypto/ports.h\""));
  EXPECT_FALSE(named(all, "Dagda store").matches("const auto opened = _store.open(space, wait);"));
  EXPECT_FALSE(named(all, "Dagda store").matches("dagda::RegisterRead get(const dagda::heads::SpaceId& space);"));
}

TEST(IocCheck, CommentsAreNotSearched) {
  EXPECT_EQ(strip_comments("a; // getenv\nb;"), "a; \nb;");
  EXPECT_EQ(strip_comments("a; /* getenv\n fork() */ b;"), "a; \n b;");
  EXPECT_EQ(strip_comments("auto s = \"// not a comment\";"), "auto s = \"// not a comment\";");
  EXPECT_EQ(strip_comments("auto s = \"a \\\" // b\"; // c"), "auto s = \"a \\\" // b\"; ");
}

TEST(IocCheck, NothingOutsideTheCompositionRootAndTheAdapters) {
  const std::filesystem::path root(MANANNAN_SOURCE_DIR);
  const auto sources = service_sources(root);
  ASSERT_GT(sources.size(), 80u) << "the source tree was not found at " << root;
  for (const auto& adapter : kAdapters) EXPECT_TRUE(std::filesystem::exists(root / adapter)) << adapter << " is listed as an adapter and does not exist";

  const auto all = patterns();
  std::vector<std::string> hits;
  for (const auto& relative : sources) {
    if (kAdapters.contains(relative)) continue;
    std::ifstream in(root / relative, std::ios::binary);
    std::stringstream text;
    text << in.rdbuf();
    std::istringstream lines(strip_comments(text.str()));
    std::string line;
    for (int number = 1; std::getline(lines, line); ++number) {
      for (const auto& pattern : all) {
        if (pattern.matches(line)) hits.push_back(relative + ":" + std::to_string(number) + ": " + pattern.name + ": " + line);
      }
    }
  }
  std::string report;
  for (const auto& hit : hits) report += hit + "\n";
  EXPECT_TRUE(hits.empty()) << "outside the composition root (manannan/daemon/node.cpp) and the adapters, nothing may name these:\n" << report;
}
