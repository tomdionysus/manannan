# Building from source

On Debian trixie and Raspberry Pi OS (trixie, 64-bit) on arm64, install the
package instead (see the [README](../README.md#install)). Build from source on
other distributions and architectures, or to work on Manannan.

## Requirements

- Linux with systemd. The package lists below cover Debian 13+, Raspberry Pi
  OS (trixie), Fedora, RHEL and its rebuilds, Arch and openSUSE Tumbleweed;
  check that the release carries OpenSSL 3.5.
- A C++20 compiler, CMake 3.24+, pkg-config, yaml-cpp 0.7+, OpenSSL 3.5+,
  zlib and libsodium; GoogleTest 1.12+ for the tests.
- Dannan and Dagda, installed: see [below](#dannan-and-dagda).
- For the admin screens only: Node.js 20.19+ and npm (`admin/`; the packages
  build them, a source build may leave them out).

```sh
# Debian, Raspberry Pi OS
sudo apt install build-essential cmake git pkg-config libyaml-cpp-dev libssl-dev zlib1g-dev libsodium-dev libgtest-dev

# Fedora
sudo dnf install gcc-c++ make cmake git pkgconf yaml-cpp-devel openssl-devel zlib-devel libsodium-devel gtest-devel

# Rocky Linux, AlmaLinux (yaml-cpp and libsodium come from EPEL)
sudo dnf install epel-release && sudo crb enable
sudo dnf install gcc-c++ make cmake git pkgconf yaml-cpp-devel openssl-devel zlib-devel libsodium-devel gtest-devel

# Arch Linux
sudo pacman -S --needed base-devel cmake git pkgconf yaml-cpp openssl zlib libsodium gtest

# openSUSE Tumbleweed
sudo zypper install gcc-c++ make cmake git pkg-config yaml-cpp-devel libopenssl-devel zlib-devel libsodium-devel gtest
```

On RHEL itself, enable CodeReady Builder with `subscription-manager` and
install the `epel-release` RPM from the Fedora project instead of the first
EL line.

## Dannan and Dagda

Manannan links Dannan (the network layer) and Dagda (the store), which the
Tir stack is built on, as installed libraries; its build never compiles their
sources. `CMakeLists.txt` names the release of each it needs, and any later
patch of the same minor does.

On Debian trixie they come from the [apt repository](../README.md#install):

```sh
sudo apt install libdannan-dev libdagda-dev
```

The admin API's sign-on also needs Lugh's client library (`lugh-dev`,
`find_package(lugh)`), installed into the same prefix when it is not a
package; `tools/siblings.sh` does not build it.

Elsewhere, or while the release Manannan needs is not out yet, clone both
beside this checkout and install them into a directory of their own:

```sh
git clone https://github.com/tomdionysus/dannan.git ../dannan
git clone https://github.com/tomdionysus/dagda.git ../dagda
sudo install -d -o "$USER" /opt/manannan-stack
tools/siblings.sh /opt/manannan-stack
```

`tools/siblings.sh` names the commit of each that Manannan is tested with. It
clones that commit from the checkout beside this one, or from the repository
or bundle that `MANANNAN_DANNAN_REPOSITORY` and `MANANNAN_DAGDA_REPOSITORY`
name, and builds and installs both. A directory that already holds them is
left as it is.

Then add these to the first `cmake` command below. The second keeps the
directory in the installed daemon, which loads both libraries from it:

```sh
-DCMAKE_PREFIX_PATH=/opt/manannan-stack -DCMAKE_INSTALL_RPATH_USE_LINK_PATH=ON
```

Dannan needs one exact release of Boost (headers only). On Debian,
`tools/ci.sh boost` in its checkout installs it; elsewhere, see its
`docs/building.md`.

## Build and install

```sh
git clone https://github.com/tomdionysus/manannan.git
cd manannan
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DMANANNAN_BUILD_TESTING=ON
cmake --build build
./build/manannan_tests
sudo cmake --install build
```

The tests need no network: every request they make goes to a server of their
own on the loopback interface. Leave out `-DMANANNAN_BUILD_TESTING=ON` to build
without GoogleTest.

The default prefix is `/usr/local`; set `-DCMAKE_INSTALL_PREFIX` to change it.
The installed configuration and unit file are generated with the actual install
paths, so they stay consistent under any prefix or libdir layout.

| Installed | Path (default prefix) |
| --- | --- |
| Daemon | `/usr/local/bin/manannan` |
| Manual page | `/usr/local/share/man/man8/manannan.8` |
| Admin screens (with `MANANNAN_ADMIN_SCREENS`) | `/usr/local/share/manannan/admin` |
| Configuration | `/usr/local/etc/manannan/config.yaml` |
| Secrets (you create them) | `/usr/local/etc/manannan/secrets.yaml` |
| systemd unit | `/usr/local/lib/systemd/system/manannan.service` |
| System user | `/usr/local/lib/sysusers.d/manannan.conf` |

Reinstalling never overwrites an existing `config.yaml`.

Configure as in [configuration.md](configuration.md), using these paths.
Create the service's user, and the secrets file readable by it alone:

```sh
sudo systemd-sysusers /usr/local/lib/sysusers.d/manannan.conf
sudo install -m 600 -o manannan -g manannan /dev/null /usr/local/etc/manannan/secrets.yaml
sudoedit /usr/local/etc/manannan/secrets.yaml
```

Then start the service:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now manannan
```

To upgrade, `git pull`, rebuild, run the tests and reinstall as above, then
`sudo systemctl restart manannan`.

## Uninstalling a source install

```sh
sudo systemctl disable --now manannan
sudo rm /usr/local/bin/manannan /usr/local/lib/systemd/system/manannan.service /usr/local/share/man/man8/manannan.8
sudo rm /usr/local/lib/sysusers.d/manannan.conf
sudo rm -rf /usr/local/lib*/manannan /usr/local/include/manannan /usr/local/etc/manannan
sudo systemctl daemon-reload
```

The last `rm` also removes the configuration and the secrets.

## Moving a source install to the package

The unit under `/usr/local/lib/systemd/system` overrides the package's, so the
source install has to go first.

1. Keep a copy of the configuration and secrets:

   ```sh
   sudo cp -a /usr/local/etc/manannan /root/manannan-backup
   ```

2. Uninstall the source install as above, then install the package (see the
   [README](../README.md#install)).
3. Copy the old configuration into `/etc/manannan/config.yaml`. Its
   `plugin_directories`, from before 0.6.0, is accepted and unused: the
   plugins are built in.
4. Copy the secrets over the package's, keeping their owner and mode:

   ```sh
   sudo install -m 600 -o manannan -g manannan /root/manannan-backup/secrets.yaml /etc/manannan/secrets.yaml
   ```

5. `sudo systemctl enable --now manannan` and check `journalctl -u manannan`.

## Development

| Option | Default | |
| --- | --- | --- |
| `MANANNAN_BUILD_TESTING` | `OFF` | Build `manannan_tests` (GoogleTest) |
| `MANANNAN_WARNINGS_AS_ERRORS` | `OFF` | Treat compiler warnings as errors |
| `MANANNAN_BUILD_FUZZING` | `OFF` | Build each fuzz target (clang and libFuzzer) |
| `MANANNAN_ADMIN_SCREENS` | `OFF` | Install the admin screens to `share/manannan/admin`; build them first with `cd admin && npm ci && npm run build` |
| `MANANNAN_BUILD_KEYCHECK` | `OFF` | Build `manannan-keycheck`, the upgrade steps' check of a copy of a node's state; never installed |

`tools/ci.sh <step>` runs one CI step on Debian trixie, the same in GitHub's
runner as on a build machine:

| Step | What it does |
| --- | --- |
| `check` | the header block on every source; clang-format |
| `release` | g++ release build, warnings as errors, `manannan-keycheck`, the tests |
| `clang` | the same with clang++ and its thread-safety analysis |
| `signed-char` | the release build and tests with `char` signed, as it is on x86-64 |
| `tidy` | clang-tidy's use-after-move check, `manannan-keycheck` included |
| `asan` | the tests under AddressSanitizer and UndefinedBehaviorSanitizer |
| `tsan` | the tests under ThreadSanitizer |
| `package` | install into a prefix, check what is there and run the daemon's `--version` |
| `coverage` | the tests in a coverage build, `manannan-keycheck` built too, with an lcov report |
| `fuzz` | each fuzz target for `FUZZ_SECONDS` (default 60) |

The `coverage` step prints two line figures from one run: unfiltered, and
with lcov's `brace` filter, which is the one the gate judges. g++ puts a
function's unwind landing pad on its closing brace, so a function that ran
can still show that line as missed; the filter drops only such a brace, in a
function that ran, and the pass mark is the same for both. On the run that
brought the filter in, lines were 98.4% (12947 of 13152) unfiltered and
99.0% (12594 of 12721) filtered: the filter dropped 431 lines, every one a
bare closing brace, 78 of them missed.

Hosted CI runs `check`, `release`, `package` and `coverage`; the others run on
a build machine.

Builds go under `build-ci/`, and every step but `check` first installs Dannan
and Dagda there with `tools/siblings.sh`: one prefix for the plain builds, and
one each for `signed-char`, `asan`, `tsan` and `fuzz`, built with their flags. With
`CI_SYSTEM_DEPENDENCIES=ON` the plain builds link the installed `libdannan-dev`
and `libdagda-dev` instead, as hosted CI does. `tools/build-deb.sh` builds the Debian packages;
see [packaging.md](packaging.md).

`.clang-format` is authoritative: run `clang-format -i` on the files you
change. CI fails any source that clang-format would change.

The code is written in inversion-of-control style. Every class takes what it
depends on through its constructor, as a port (an abstract interface or a
function). The composition root, `manannan/daemon/node.cpp`, constructs and
wires the concrete objects by hand. The `IocCheck` tests
(`manannan/test/ioc_check_test.cpp`) enforce this. They read every source
under `manannan/` and `plugins/`, except the tests and fuzz targets, and fail
on any of the following outside the root and the adapters it lists:

- a clock, the environment or the host name
- a thread or a child process
- a file write, a POSIX file or socket call, Dannan's real file system, or
  the terminal
- the process's memory
- randomness
- an OpenSSL or libsodium header
- Dagda's store (its node, its context, or the context's own calls): the
  daemon reaches the store only through the `Store` port
  (`manannan/daemon/store.h`), whose one adapter is `DagdaStore`
- a concrete adapter, named directly

A new adapter goes on that list with a one-line reason; anything else takes
the port.

The project also builds on macOS (`brew install cmake pkgconf yaml-cpp
googletest openssl boost libsodium`, with Boost at the release Dannan needs)
for development; there is no service integration there.
[PLUGINS.md](PLUGINS.md) describes the plugin contract.
