#!/bin/sh
#
# Manannan - distributed DNS backend
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#
# Installs the Dannan and Dagda that Manannan is developed against into a
# prefix, for its build to link: Manannan's own build finds them installed and
# never compiles their sources. The Debian packages take libdannan-dev and
# libdagda-dev instead.
#
#   tools/siblings.sh <prefix> [cmake arguments for both, a sanitizer's flags]
#   cmake -S . -B build -DCMAKE_PREFIX_PATH=<prefix>
#
# Each is cloned at its pin from the checkout beside this one, or from the
# repository or bundle MANANNAN_DANNAN_REPOSITORY and MANANNAN_DAGDA_REPOSITORY
# name; the checkout itself is never touched. A prefix that already holds the
# same pins, built with the same arguments and compiler, is left as it is.
# CI_JOBS sets the parallel jobs (default: every core). Dannan also needs its
# Boost, which its own `tools/ci.sh boost` installs, and zlib.

set -eu

# Dannan 0.15.0's tag, and until Dagda 0.9.0 is tagged, Dagda's develop on it (wrap/2, the
# cluster fixture's agreement genesis for tests on a real Agreement, and 0.8.6's fixes merged).
# Dagda 0.9.0 stays on Dannan 0.15; nothing moves to Dannan 0.16 before the Dagda cut after 0.9.0.
DANNAN_PIN=01acfe945d7682e0819b8fe4efa1889137ed6262
DAGDA_PIN=574fbe1f2f77e6857b7f8337156924981561122d

if [ $# -lt 1 ]; then
  echo "usage: tools/siblings.sh <prefix> [cmake arguments]" >&2
  exit 2
fi
top=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$1"
prefix=$(cd "$1" && pwd)
shift
jobs=${CI_JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}
generator=
if command -v ninja >/dev/null 2>&1; then generator="-G Ninja"; fi

# The releases Manannan asks find_package for.
version() { sed -nE "s/^set\(MANANNAN_$1_VERSION \"([0-9.]+)\"\)\$/\1/p" "$top/CMakeLists.txt"; }
dannan_version=$(version DANNAN)
dagda_version=$(version DAGDA)
if [ -z "$dannan_version" ] || [ -z "$dagda_version" ]; then
  echo "siblings.sh: CMakeLists.txt names no version for Dannan or Dagda" >&2
  exit 1
fi

# The recipe's number is raised when what this script installs changes for the same pins.
stamp="recipe 2
dannan $DANNAN_PIN $dannan_version
dagda $DAGDA_PIN $dagda_version
compiler ${CC:-} ${CXX:-}
arguments $*"
if [ -f "$prefix/siblings" ] && [ "$(cat "$prefix/siblings")" = "$stamp" ]; then
  echo "Dannan $dannan_version and Dagda $dagda_version are in $prefix"
  exit 0
fi
# What an earlier pin installed must not be found beside this one.
if [ -n "$(ls -A "$prefix")" ] && [ ! -f "$prefix/siblings" ] && [ ! -f "$prefix/siblings.partial" ]; then
  echo "siblings.sh: $prefix holds something else; name an empty directory" >&2
  exit 1
fi
find "$prefix" -mindepth 1 -delete
touch "$prefix/siblings.partial"

install_sibling() { # name, repository, commit, version, then cmake arguments
  name=$1
  repository=$2
  commit=$3
  release=$4
  shift 4
  source="$prefix/work/$name"
  git clone --quiet --no-checkout "$repository" "$source"
  git -C "$source" checkout --quiet --detach "$commit"
  # shellcheck disable=SC2086
  cmake -S "$source" -B "$source-build" $generator -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_PREFIX_PATH="$prefix" \
    -DCMAKE_PROJECT_"$name"_INCLUDE="$top/tools/sibling-version.cmake" -DMANANNAN_SIBLING_VERSION="$release" "$@"
  cmake --build "$source-build" -j "$jobs"
  cmake --install "$source-build"
}
install_sibling dannan "${MANANNAN_DANNAN_REPOSITORY:-$top/../dannan}" "$DANNAN_PIN" "$dannan_version" -DDANNAN_BUILD_TOOLS=OFF "$@"
install_sibling dagda "${MANANNAN_DAGDA_REPOSITORY:-$top/../dagda}" "$DAGDA_PIN" "$dagda_version" "$@"
# Dagda's pin installs its cluster fixture without the fixture header that one includes. Goes once
# the pin has it in DAGDA_INSTALLED_FIXTURES.
fixture=dagda/test/fixtures/crypto.h
if [ ! -f "$prefix/include/$fixture" ]; then
  echo "dagda's pin does not install $fixture: taken from its source"
  cp "$prefix/work/dagda/$fixture" "$prefix/include/$fixture"
fi
rm -rf "$prefix/work"
printf '%s\n' "$stamp" >"$prefix/siblings"
rm "$prefix/siblings.partial"
