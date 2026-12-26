#
# Manannan - distributed DNS backend
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#
# The HTTPS fixture serves with OpenSSL.
find_package(OpenSSL REQUIRED)

add_executable(manannan_tests
  admin_mount_test.cpp
  admin_store_test.cpp
  admin_local_administrator_test.cpp
  admin_test.cpp
  daemon_admin_certificate_test.cpp
  daemon_agreed_registers_test.cpp
  daemon_config_test.cpp
  daemon_dns_server_test.cpp
  daemon_duration_test.cpp
  daemon_forwarder_test.cpp
  daemon_migrate_test.cpp
  daemon_node_test.cpp
  daemon_key_roll_test.cpp
  daemon_owed_writes_test.cpp
  daemon_rollover_test.cpp
  daemon_sealing_test.cpp
  daemon_service_test.cpp
  daemon_late_inbox_test.cpp
  daemon_late_test.cpp
  daemon_spaces_test.cpp
  daemon_threshold_test.cpp
  daemon_transfers_test.cpp
  daemon_updates_test.cpp
  daemon_upstream_test.cpp
  daemon_zones_test.cpp
  dns_cookie_test.cpp
  dns_dnssec_answers_test.cpp
  dns_dnssec_test.cpp
  dns_engine_test.cpp
  dns_message_test.cpp
  dns_name_test.cpp
  dns_rate_limit_test.cpp
  dns_recursor_test.cpp
  dns_transfer_test.cpp
  dns_tsig_test.cpp
  dns_update_test.cpp
  dns_validation_test.cpp
  dns_validator_test.cpp
  dns_writer_test.cpp
  dns_zone_file_test.cpp
  dns_zone_test.cpp
  frost_ed25519_test.cpp
  frost_test.cpp
  ioc_check_test.cpp
  loggers_logger_test.cpp
  plugins_check_ip_test.cpp
  plugins_cloudflare_trace_test.cpp
  plugins_route53_test.cpp
  plugins_secret_test.cpp
  plugins_sigv4_test.cpp)

# Faults of the machine, preloaded into the daemon by daemon_node_test.cpp
# alone; installed nowhere. Built without sanitizers, which it stands before.
add_library(manannan_node_faults MODULE preload/node_faults.cpp)
target_compile_options(manannan_node_faults PRIVATE -fno-sanitize=all)
target_link_options(manannan_node_faults PRIVATE -fno-sanitize=all)
target_link_libraries(manannan_node_faults PRIVATE manannan_warnings)

# The daemon with its serials' agreement served from memory, for the
# whole-daemon tests that found and agree (fixtures/daemon_serials_main.cpp).
add_executable(manannan_serials_daemon fixtures/daemon_serials_main.cpp)
target_link_libraries(manannan_serials_daemon PRIVATE manannan_node manannan_warnings)

# The daemon told by a file how it stands with its cluster's founding
# (fixtures/daemon_founding_main.cpp).
add_executable(manannan_founding_daemon fixtures/daemon_founding_main.cpp)
target_link_libraries(manannan_founding_daemon PRIVATE manannan_node manannan_warnings)

target_include_directories(manannan_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(manannan_tests PRIVATE manannan_admin manannan_core manannan_dns manannan_frost manannan_aws manannan_check_ip manannan_trace
                                             manannan_source_amazon_check_ip manannan_source_cloudflare_trace manannan_registry_aws_route53 OpenSSL::SSL manannan_warnings
                                             dagda::test_fixtures GTest::gtest_main)
target_compile_definitions(manannan_tests PRIVATE
  MANANNAN_TEST_WORK_DIR="${PROJECT_BINARY_DIR}/test-work"
  MANANNAN_TEST_DAEMON="$<TARGET_FILE:manannan>"
  MANANNAN_TEST_SERIALS_DAEMON="$<TARGET_FILE:manannan_serials_daemon>"
  MANANNAN_TEST_FOUNDING_DAEMON="$<TARGET_FILE:manannan_founding_daemon>"
  MANANNAN_TEST_NODE_FAULTS="$<TARGET_FILE:manannan_node_faults>"
  MANANNAN_TEST_OPENAPI="${PROJECT_SOURCE_DIR}/manannan/admin/openapi.json"
  # The tree the IoC check reads (ioc_check_test.cpp).
  MANANNAN_SOURCE_DIR="${PROJECT_SOURCE_DIR}"
  # Where Dagda's in-process cluster keeps its nodes' state.
  DANNAN_TEST_TEMP_ROOT="${PROJECT_BINARY_DIR}/test-tmp")
add_dependencies(manannan_tests manannan manannan_serials_daemon manannan_founding_daemon manannan_node_faults)

