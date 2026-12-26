#
# Manannan - distributed DNS backend
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#
# The interfaces the sources, registries, registrars and authentication implement.
add_library(manannan_api INTERFACE)
target_include_directories(manannan_api INTERFACE
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<BUILD_INTERFACE:${PROJECT_BINARY_DIR}/generated>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_link_libraries(manannan_api INTERFACE yaml-cpp::yaml-cpp)

# Everything but main(), so the tests drive the same code the daemon runs.
add_library(manannan_core STATIC
  daemon/admin_certificate.cpp
  daemon/admin_log.cpp
  daemon/agreed_registers.cpp
  daemon/clock.cpp
  daemon/config.cpp
  daemon/dns_server.cpp
  daemon/duration.cpp
  daemon/forwarder.cpp
  daemon/forwarder_network.cpp
  daemon/key_roll.cpp
  daemon/key_set.cpp
  daemon/migrate.cpp
  daemon/owed_writes.cpp
  daemon/register_space.cpp
  daemon/keycheck.cpp
  daemon/late.cpp
  daemon/late_inbox.cpp
  daemon/rollover.cpp
  daemon/sealing.cpp
  daemon/secret_files.cpp
  daemon/service.cpp
  daemon/threshold.cpp
  daemon/transfers.cpp
  daemon/updates.cpp
  daemon/upstream.cpp
  daemon/zones.cpp
  loggers/logger_scoped.cpp
  loggers/logger_stdio.cpp
  loggers/util.cpp)
target_include_directories(manannan_core PUBLIC ${PROJECT_SOURCE_DIR})
target_compile_definitions(manannan_core PRIVATE MANANNAN_DEFAULT_CONFIG="${CMAKE_INSTALL_FULL_SYSCONFDIR}/manannan/config.yaml"
                                                 MANANNAN_DEFAULT_SECRETS="${CMAKE_INSTALL_FULL_SYSCONFDIR}/manannan/secrets.yaml"
                                                 MANANNAN_DEFAULT_STATE="${CMAKE_INSTALL_FULL_LOCALSTATEDIR}/lib/manannan")
# The daemon is a Dannan node with Dagda's store beside it (dagda::dagda brings dannan::dannan).
# No crypto library of its own: every primitive goes through Dannan's crypto ports, whose OpenSSL
# adapters the root names.
target_link_libraries(manannan_core PUBLIC manannan_api manannan_dns manannan_frost dagda::dagda PRIVATE manannan_warnings)

# The DNS server's core: the wire format, zones, the query engine, cookies and rate limiting.
add_library(manannan_dns STATIC
  dns/cookie.cpp
  dns/dnssec.cpp
  dns/engine.cpp
  dns/message.cpp
  dns/name.cpp
  dns/rate_limit.cpp
  dns/recursor.cpp
  dns/transfer.cpp
  dns/tsig.cpp
  dns/update.cpp
  dns/validator.cpp
  dns/writer.cpp
  dns/zone.cpp
  dns/zone_file.cpp)
target_include_directories(manannan_dns PUBLIC ${PROJECT_SOURCE_DIR})
target_link_libraries(manannan_dns PUBLIC dannan::dannan PRIVATE manannan_warnings)

# FROST, the threshold key-signing key, on libsodium's Edwards25519 group (Decision 29).
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
add_library(manannan_frost STATIC frost/frost.cpp frost/frost_ed25519.cpp)
target_include_directories(manannan_frost PUBLIC ${PROJECT_SOURCE_DIR})
target_link_libraries(manannan_frost PUBLIC PkgConfig::SODIUM dannan::dannan PRIVATE manannan_warnings)

# The admin API's resources, roles and routes, as pure functions over a backend (spec 11.2),
# mounted on Dannan's HTTP server.
add_library(manannan_admin STATIC
  admin/model.cpp
  admin/mount.cpp
  admin/reader.cpp
  admin/roles.cpp
  admin/routes.cpp
  admin/local_administrator.cpp
  admin/store_backend.cpp)
target_include_directories(manannan_admin PUBLIC ${PROJECT_SOURCE_DIR})
target_link_libraries(manannan_admin PUBLIC manannan_core PRIVATE manannan_warnings)

# The node: everything above composed and run (the admin API's library depends on the core, so
# the node that serves it is a library of its own).
add_library(manannan_node STATIC daemon/node.cpp)
target_compile_definitions(manannan_node PRIVATE MANANNAN_DEFAULT_CONFIG="${CMAKE_INSTALL_FULL_SYSCONFDIR}/manannan/config.yaml"
                                                 MANANNAN_DEFAULT_STATE="${CMAKE_INSTALL_FULL_LOCALSTATEDIR}/lib/manannan"
                                                 MANANNAN_DEFAULT_PLUGIN="${CMAKE_INSTALL_FULL_DATADIR}/manannan/admin")
# The kinds it builds by name from the configuration (plugins/).
target_link_libraries(manannan_node PUBLIC manannan_admin manannan_core manannan_source_amazon_check_ip manannan_source_cloudflare_trace
                                           manannan_registry_aws_route53 PRIVATE manannan_warnings)

add_executable(manannan daemon/main.cpp)
target_link_libraries(manannan PRIVATE manannan_node manannan_warnings)

# What 0.6 reads of a copy of a node's store (tools/keycheck): built on request, never installed.
option(MANANNAN_BUILD_KEYCHECK "Build manannan-keycheck" OFF)
if(MANANNAN_BUILD_KEYCHECK)
  add_executable(manannan-keycheck ${PROJECT_SOURCE_DIR}/tools/keycheck/keycheck.cpp)
  target_link_libraries(manannan-keycheck PRIVATE manannan_node manannan_warnings)
endif()
