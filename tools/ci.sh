#!/bin/sh
#
# Manannan - distributed DNS backend
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#
# One CI step on Debian trixie, in GitHub's runner or on a build machine;
# .github/workflows/ci.yml runs each as its own job.
#
#   tools/ci.sh check      the header block on every source, and clang-format
#   tools/ci.sh release    g++ release build, warnings as errors, and the tests
#   tools/ci.sh clang      the same with clang++ (and -Wthread-safety)
#   tools/ci.sh signed-char  the release build and the tests with `char` signed,
#                          as on x86-64, the siblings too; arm64 has it unsigned
#   tools/ci.sh tidy       clang-tidy bugprone-use-after-move over every source
#   tools/ci.sh asan       AddressSanitizer and UndefinedBehaviorSanitizer
#   tools/ci.sh tsan       ThreadSanitizer
#   tools/ci.sh package    a release build installed into a prefix, checked to
#                          hold the daemon, its man page, API description and
#                          configuration, and no headers
#   tools/ci.sh coverage   a coverage build's tests; lcov report build-ci/coverage.info
#   tools/ci.sh fuzz       each fuzz target for FUZZ_SECONDS (default 60), with
#                          ASan and UBSan, under clang's libFuzzer
#
# Every step but check links the Dannan and Dagda tools/siblings.sh installs at
# their pins, under build-ci/siblings: one prefix for the plain builds, and one
# for each step whose flags they must share. CI_SYSTEM_DEPENDENCIES=ON links the
# plain builds with the installed libdannan-dev and libdagda-dev instead, as
# hosted CI does.
#
# Builds go under build-ci/ (CI_OUT to move it); CI_JOBS sets the parallel
# jobs (default: every core). Needs g++ cmake git pkg-config libgtest-dev
# libyaml-cpp-dev libssl-dev libsodium-dev zlib1g-dev, Dannan's Boost (its own
# tools/ci.sh boost), ninja-build if present, and for its step
# clang, clang-tidy, clang-format, libclang-rt-<version>-dev or lcov.

PROJECT=manannan
OPTION_PREFIX=MANANNAN
HEADER_LINE='// Manannan - distributed DNS backend'

set -eu

top=$(cd "$(dirname "$0")/.." && pwd)
out=${CI_OUT:-$top/build-ci}
jobs=${CI_JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}
step=${1:-}
system=${CI_SYSTEM_DEPENDENCIES:-OFF}
tests=${PROJECT}_tests
generator=
if command -v ninja >/dev/null 2>&1; then generator="-G Ninja"; fi

# Dannan and Dagda in a prefix of their own, for the builds that follow: the
# prefix's name, then the flags they are built with. The packages serve only the
# plain builds: a sanitizer needs the whole stack built with its flags.
siblings() {
  if [ "$1" = plain ] && [ "$system" = ON ]; then
    prefix=/usr
    return
  fi
  prefix="$out/siblings/$1"
  shift
  "$top/tools/siblings.sh" "$prefix" "$@"
}

# Warnings are errors in every build but the sanitizers': instrumented, g++ warns
# inside the standard library. The release and clang steps hold the warning gate.
# The plugins are modules, so every linker gets the flags.
configure() {
  dir="$1"
  shift
  # shellcheck disable=SC2086
  cmake -S "$top" -B "$out/$dir" $generator -D${OPTION_PREFIX}_BUILD_TESTING=ON -D${OPTION_PREFIX}_WARNINGS_AS_ERRORS=ON \
    -DCMAKE_PREFIX_PATH="$prefix" "$@"
  cmake --build "$out/$dir" -j "$jobs" --target "$tests"
}

case "$step" in
  check)
    cd "$top"
    missing=0
    for f in $(git ls-files '*.h' '*.cpp' '*.h.in'); do
      if ! head -3 "$f" | grep -qxF "$HEADER_LINE"; then
        echo "no header block: $f"
        missing=1
      fi
    done
    for f in $(git ls-files 'CMakeLists.txt' '*/CMakeLists.txt' '*.sh' '*.yml'); do
      if ! head -4 "$f" | grep -qxF "# ${HEADER_LINE#// }"; then
        echo "no header block: $f"
        missing=1
      fi
    done
    [ "$missing" = 0 ]
    git ls-files '*.h' '*.cpp' | xargs clang-format --dry-run -Werror
    ;;
  release)
    siblings plain
    configure release -DCMAKE_BUILD_TYPE=Release -D${OPTION_PREFIX}_BUILD_KEYCHECK=ON
    # manannan-keycheck, never installed, is built wherever the tree is (Decision 141).
    cmake --build "$out/release" -j "$jobs" --target manannan-keycheck
    "$out/release/$tests"
    ;;
  clang)
    siblings plain
    CXX=${CLANGXX:-clang++} configure clang -DCMAKE_BUILD_TYPE=Release
    "$out/clang/$tests"
    ;;
  signed-char)
    flags=-fsigned-char
    siblings signed-char -DCMAKE_CXX_FLAGS="$flags"
    configure signed-char -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_FLAGS="$flags"
    "$out/signed-char/$tests"
    ;;
  tidy)
    siblings plain
    # shellcheck disable=SC2086
    CXX=${CLANGXX:-clang++} cmake -S "$top" -B "$out/tidy" $generator -D${OPTION_PREFIX}_BUILD_TESTING=ON -D${OPTION_PREFIX}_BUILD_FUZZING=ON \
      -D${OPTION_PREFIX}_BUILD_KEYCHECK=ON -DCMAKE_PREFIX_PATH="$prefix" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
    cd "$top"
    git ls-files '*.cpp' | xargs clang-tidy -p "$out/tidy" --quiet --checks='-*,bugprone-use-after-move' --warnings-as-errors='*'
    ;;
  asan)
    flags="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined"
    siblings asan -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_CXX_FLAGS="$flags" -DCMAKE_EXE_LINKER_FLAGS="$flags" -DCMAKE_SHARED_LINKER_FLAGS="$flags"
    configure asan -DCMAKE_BUILD_TYPE=RelWithDebInfo -D${OPTION_PREFIX}_WARNINGS_AS_ERRORS=OFF -DCMAKE_CXX_FLAGS="$flags" \
      -DCMAKE_EXE_LINKER_FLAGS="$flags" -DCMAKE_SHARED_LINKER_FLAGS="$flags" -DCMAKE_MODULE_LINKER_FLAGS="$flags"
    ASAN_OPTIONS=detect_leaks=1:detect_stack_use_after_return=1 UBSAN_OPTIONS=print_stacktrace=1 "$out/asan/$tests"
    ;;
  tsan)
    flags="-fsanitize=thread -fno-omit-frame-pointer"
    siblings tsan -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_CXX_FLAGS="$flags" -DCMAKE_EXE_LINKER_FLAGS="$flags" -DCMAKE_SHARED_LINKER_FLAGS="$flags"
    configure tsan -DCMAKE_BUILD_TYPE=RelWithDebInfo -D${OPTION_PREFIX}_WARNINGS_AS_ERRORS=OFF -DCMAKE_CXX_FLAGS="$flags" \
      -DCMAKE_EXE_LINKER_FLAGS="$flags" -DCMAKE_SHARED_LINKER_FLAGS="$flags" -DCMAKE_MODULE_LINKER_FLAGS="$flags"
    # The stack's suppressions (Asio's), which Dannan installs.
    suppressions="$prefix/share/dannan/tsan-suppressions.txt"
    test -f "$suppressions"
    TSAN_OPTIONS="halt_on_error=1 second_deadlock_stack=1 suppressions=$suppressions" "$out/tsan/$tests"
    ;;
  package)
    siblings plain
    rm -rf "$out/package"
    # The installed daemon runs against the prefix. Its library directory is named outright:
    # CMAKE_INSTALL_RPATH_USE_LINK_PATH leaves out one inside the source tree, as build-ci is.
    # shellcheck disable=SC2086
    cmake -S "$top" -B "$out/package/build" $generator -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$out/package/prefix" \
      -DCMAKE_PREFIX_PATH="$prefix" -DCMAKE_INSTALL_RPATH="$prefix/lib"
    cmake --build "$out/package/build" -j "$jobs"
    cmake --install "$out/package/build"
    installed="$out/package/prefix"
    "$installed/bin/manannan" --version
    test -f "$installed/share/man/man8/manannan.8"
    test -f "$installed/share/manannan/openapi.json"
    test -f "$installed/etc/manannan/config.yaml"
    # The kinds are built in (0.6.0): nothing installs plugin headers. Nor do
    # Dannan and Dagda come with it: they are linked, not part of this build.
    test ! -e "$installed/include"
    ;;
  coverage)
    flags=--coverage
    siblings plain
    configure coverage -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_FLAGS="$flags" \
      -DCMAKE_EXE_LINKER_FLAGS="$flags" -DCMAKE_SHARED_LINKER_FLAGS="$flags" -DCMAKE_MODULE_LINKER_FLAGS="$flags" -D${OPTION_PREFIX}_BUILD_KEYCHECK=ON
    cmake --build "$out/coverage" -j "$jobs" --target manannan-keycheck
    find "$out/coverage" -name '*.gcda' -delete
    (cd "$out/coverage" && "./$tests")
    ignore=inconsistent,inconsistent,mismatch,negative,unused
    lcov --quiet --capture --directory "$out/coverage" --ignore-errors "$ignore" --output-file "$out/all.info"
    lcov --quiet --extract "$out/all.info" "$top/$PROJECT/*" "$top/plugins/*" --ignore-errors "$ignore" --output-file "$out/project.info"
    lcov --quiet --remove "$out/project.info" "$top/$PROJECT/test/*" "$top/$PROJECT/fuzz/*" --ignore-errors "$ignore" --output-file "$out/unfiltered.info"
    # g++ puts a function's unwind landing pad on its closing brace, a line no
    # normal return reaches; the brace filter drops such a line only in a
    # function that ran. The gate is judged on the filtered figure.
    lcov --quiet --filter brace --add-tracefile "$out/unfiltered.info" --ignore-errors "$ignore" --output-file "$out/coverage.info"
    rm "$out/all.info" "$out/project.info"
    echo "unfiltered:"
    lcov --summary "$out/unfiltered.info" --ignore-errors "$ignore"
    echo "filtered (brace), the gate's figure:"
    lcov --summary "$out/coverage.info" --ignore-errors "$ignore"
    ;;
  fuzz)
    flags="-fsanitize=address,undefined,fuzzer-no-link -fno-omit-frame-pointer -fno-sanitize-recover=undefined"
    CXX=${CLANGXX:-clang++}
    CC=${CLANG:-clang}
    export CC CXX
    siblings fuzz -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_CXX_FLAGS="$flags" -DCMAKE_EXE_LINKER_FLAGS="$flags" -DCMAKE_SHARED_LINKER_FLAGS="$flags"
    # shellcheck disable=SC2086
    cmake -S "$top" -B "$out/fuzz" $generator -DCMAKE_BUILD_TYPE=RelWithDebInfo -D${OPTION_PREFIX}_BUILD_FUZZING=ON \
      -DCMAKE_PREFIX_PATH="$prefix" -DCMAKE_CXX_FLAGS="$flags" -DCMAKE_EXE_LINKER_FLAGS="$flags" -DCMAKE_SHARED_LINKER_FLAGS="$flags" -DCMAKE_MODULE_LINKER_FLAGS="$flags"
    cmake --build "$out/fuzz" -j "$jobs"
    for target in "$out"/fuzz/*_fuzz; do
      corpus="$out/fuzz/corpus/$(basename "$target")"
      mkdir -p "$corpus"
      "$target" -max_total_time="${FUZZ_SECONDS:-60}" -print_final_stats=1 "$corpus"
    done
    ;;
  *)
    echo "usage: tools/ci.sh check|release|clang|signed-char|tidy|asan|tsan|package|coverage|fuzz" >&2
    exit 2
    ;;
esac
