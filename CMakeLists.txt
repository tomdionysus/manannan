#
# Manannan - plugin-based dynamic DNS updater
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#
cmake_minimum_required(VERSION 3.24)
project(Manannan VERSION 0.5.0 LANGUAGES CXX)

include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(MANANNAN_BUILD_TESTING "Build manannan_tests (GoogleTest)" OFF)
option(MANANNAN_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(MANANNAN_BUILD_FUZZING "Build each fuzz target as its own binary (clang and libFuzzer)" OFF)
# On: build against the installed Dannan and Dagda (libdannan-dev, libdagda-dev), as the Debian
# package does. Off: each is fetched at its pin from the sibling checkout (or a git bundle of the
# pinned tag), cloned into the build tree so building never touches it. A sanitizer build always
# fetches, so the stack is built with the same flags.
option(MANANNAN_SYSTEM_DEPENDENCIES "Build against the installed Dannan and Dagda" OFF)

find_package(yaml-cpp 0.6 CONFIG REQUIRED)
# yaml-cpp before 0.8 exports its target without the yaml-cpp:: namespace.
if(NOT TARGET yaml-cpp::yaml-cpp)
  if(TARGET yaml-cpp)
    add_library(yaml-cpp::yaml-cpp ALIAS yaml-cpp)
  else()
    add_library(yaml-cpp::yaml-cpp INTERFACE IMPORTED)
    target_include_directories(yaml-cpp::yaml-cpp INTERFACE ${YAML_CPP_INCLUDE_DIR})
    target_link_libraries(yaml-cpp::yaml-cpp INTERFACE ${YAML_CPP_LIBRARIES})
  endif()
endif()

# Dannan, the network layer Manannan hosts on, and Dagda, its store. Now: Dannan's
# feature/crypto-ports (0.14 on Boost 1.92, with the crypto ports 0.15.0 will release) and Dagda
# 0.7.0 (0.6.1's register maps and head-backed leases on Dannan 0.14), built from source against
# it. The ref is what is fetched; the version is what an installed package must be. Not cache
# variables: a moved pin must take effect without clearing the build tree.
# The repositories default to the sibling checkouts, or to $MANANNAN_DANNAN_REPOSITORY and
# $MANANNAN_DAGDA_REPOSITORY where a build machine holds bundles of the pinned tags instead.
foreach(dependency DANNAN DAGDA)
  string(TOLOWER ${dependency} sibling)
  if(DEFINED ENV{MANANNAN_${dependency}_REPOSITORY})
    set(manannan_default_repository "$ENV{MANANNAN_${dependency}_REPOSITORY}")
  else()
    set(manannan_default_repository "${CMAKE_CURRENT_SOURCE_DIR}/../${sibling}")
  endif()
  set(MANANNAN_${dependency}_REPOSITORY "${manannan_default_repository}" CACHE STRING "${sibling}'s repository, or a bundle of its pinned tag")
endforeach()
set(MANANNAN_DANNAN_REF "cca29884df9708de9864fdeb4b5cb206e09f20a5")
set(MANANNAN_DANNAN_VERSION "0.14.0")
set(MANANNAN_DAGDA_REF "0.7.0")
include(FetchContent)
if(MANANNAN_SYSTEM_DEPENDENCIES)
  find_package(dannan ${MANANNAN_DANNAN_VERSION} CONFIG REQUIRED)
  # Dagda's package matches its release exactly.
  find_package(dagda ${MANANNAN_DAGDA_REF} EXACT CONFIG REQUIRED)
else()
  # OVERRIDE_FIND_PACKAGE: Dagda's find_package(dannan) takes this one, not an installed one.
  FetchContent_Declare(dannan GIT_REPOSITORY "${MANANNAN_DANNAN_REPOSITORY}" GIT_TAG "${MANANNAN_DANNAN_REF}" OVERRIDE_FIND_PACKAGE)
  set(DANNAN_BUILD_TESTING OFF CACHE BOOL "" FORCE)
  set(DANNAN_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(dannan)
  FetchContent_Declare(dagda GIT_REPOSITORY "${MANANNAN_DAGDA_REPOSITORY}" GIT_TAG "${MANANNAN_DAGDA_REF}")
  set(DAGDA_BUILD_TESTING OFF CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(dagda)
endif()

add_library(manannan_warnings INTERFACE)
target_compile_options(manannan_warnings INTERFACE -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  target_compile_options(manannan_warnings INTERFACE -Wthread-safety)
endif()
if(MANANNAN_WARNINGS_AS_ERRORS)
  target_compile_options(manannan_warnings INTERFACE -Werror)
endif()

configure_file(manannan/include/manannan/version.h.in ${PROJECT_BINARY_DIR}/generated/manannan/version.h @ONLY)

# Executables at the top of the build tree, so the core's binary directory
# cannot share the daemon's name.
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR})
add_subdirectory(manannan core)

# Plugins install here; the generated configuration and unit file refer to the
# same install directories so they agree on every prefix and libdir layout.
set(MANANNAN_PLUGIN_INSTALL_DIR ${CMAKE_INSTALL_LIBDIR}/manannan/plugins)
set(MANANNAN_PLUGIN_DIR ${CMAKE_INSTALL_FULL_LIBDIR}/manannan/plugins)
configure_file(config/config.yaml.in config.yaml @ONLY)
configure_file(man/manannan.8.in manannan.8 @ONLY)

add_subdirectory(plugins)
if(MANANNAN_BUILD_FUZZING)
  add_subdirectory(manannan/fuzz fuzz)
endif()

install(TARGETS manannan RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/manannan.8 DESTINATION ${CMAKE_INSTALL_MANDIR}/man8)
install(DIRECTORY manannan/include/manannan DESTINATION ${CMAKE_INSTALL_INCLUDEDIR} PATTERN "*.in" EXCLUDE)
install(FILES ${PROJECT_BINARY_DIR}/generated/manannan/version.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/manannan)
# The admin API's description, beside the dashboard (spec 11.2 and 11.3).
install(FILES manannan/admin/openapi.json DESTINATION ${CMAKE_INSTALL_DATADIR}/manannan)
# Never overwrite an existing configuration: it holds the site's records. The
# template is installed only on a fresh install. The secrets file is never
# installed: the package's postinst creates it, and a source install by hand.
install(CODE "
  set(manannan_config \"\$ENV{DESTDIR}${CMAKE_INSTALL_FULL_SYSCONFDIR}/manannan/config.yaml\")
  if(EXISTS \"\${manannan_config}\")
    message(STATUS \"Keeping existing configuration: \${manannan_config}\")
  else()
    # file(INSTALL) applies DESTDIR itself.
    file(INSTALL \"${CMAKE_CURRENT_BINARY_DIR}/config.yaml\"
         DESTINATION \"${CMAKE_INSTALL_FULL_SYSCONFDIR}/manannan\")
  endif()")
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  configure_file(packaging/manannan.service.in manannan.service @ONLY)
  # systemd reads units and sysusers.d from <prefix>/lib, never lib64 or a multiarch libdir.
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/manannan.service DESTINATION lib/systemd/system)
  install(FILES packaging/manannan.sysusers DESTINATION lib/sysusers.d RENAME manannan.conf)
endif()

if(MANANNAN_BUILD_TESTING)
  find_package(GTest 1.12 CONFIG REQUIRED)
  add_subdirectory(manannan/test test)
endif()
