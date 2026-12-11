#
# Manannan - plugin-based dynamic DNS updater
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#
# The HTTPS fixture serves with OpenSSL; the trace tests ask libcurl which TLS library it uses.
find_package(OpenSSL REQUIRED)
find_package(CURL REQUIRED)
set(manannan_test_plugins ${PROJECT_BINARY_DIR}/test-plugins)

# One directory per scan the loader's tests make: the good plugins, two
# libraries claiming one name, and each malformed library on its own.
function(manannan_test_plugin target directory)
  add_library(${target} MODULE plugins/test_plugin.cpp)
  target_link_libraries(${target} PRIVATE manannan_api)
  target_compile_definitions(${target} PRIVATE ${ARGN})
  set_target_properties(${target} PROPERTIES PREFIX "" LIBRARY_OUTPUT_DIRECTORY ${manannan_test_plugins}/${directory})
  # Without GNU unique symbols, dlclose unloads the library, so each test sees the file on disk.
  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    target_compile_options(${target} PRIVATE -fno-gnu-unique)
  endif()
  add_dependencies(manannan_tests ${target})
endfunction()

add_executable(manannan_tests
  admin_mount_test.cpp
  admin_store_test.cpp
  admin_sessions_test.cpp
  admin_test.cpp
  daemon_admin_certificate_test.cpp
  daemon_config_test.cpp
  daemon_dns_server_test.cpp
  daemon_duration_test.cpp
  daemon_forwarder_test.cpp
  daemon_migrate_test.cpp
  daemon_node_test.cpp
  daemon_owed_writes_test.cpp
  daemon_plugin_loader_test.cpp
  daemon_rollover_test.cpp
  daemon_service_test.cpp
  daemon_key_records_test.cpp
  daemon_threshold_test.cpp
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
  dns_tsig_test.cpp
  dns_update_test.cpp
  dns_validation_test.cpp
  dns_validator_test.cpp
  dns_writer_test.cpp
  dns_zone_file_test.cpp
  dns_zone_test.cpp
  frost_test.cpp
  loggers_logger_test.cpp
  plugins_check_ip_test.cpp
  plugins_cloudflare_trace_test.cpp
  plugins_route53_test.cpp
  plugins_secret_test.cpp
  plugins_sigv4_test.cpp)
target_include_directories(manannan_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(manannan_tests PRIVATE manannan_admin manannan_core manannan_dns manannan_frost manannan_aws manannan_check_ip manannan_trace OpenSSL::SSL CURL::libcurl manannan_warnings
                                             dagda::test_fixtures GTest::gtest_main)
target_compile_definitions(manannan_tests PRIVATE
  MANANNAN_TEST_WORK_DIR="${PROJECT_BINARY_DIR}/test-work"
  MANANNAN_TEST_PLUGIN_DIR="${manannan_test_plugins}"
  MANANNAN_TEST_CHECK_IP_DIR="$<TARGET_FILE_DIR:manannan_source_amazon_check_ip>"
  MANANNAN_TEST_ROUTE53_DIR="$<TARGET_FILE_DIR:manannan_registry_aws_route53>"
  MANANNAN_TEST_TRACE_DIR="$<TARGET_FILE_DIR:manannan_source_cloudflare_trace>"
  MANANNAN_TEST_DAEMON="$<TARGET_FILE:manannan>"
  MANANNAN_TEST_OPENAPI="${PROJECT_SOURCE_DIR}/manannan/admin/openapi.json"
  # Where Dagda's in-process cluster keeps its nodes' state.
  DANNAN_TEST_TEMP_ROOT="${PROJECT_BINARY_DIR}/test-tmp")
add_dependencies(manannan_tests manannan manannan_source_amazon_check_ip manannan_registry_aws_route53 manannan_source_cloudflare_trace)

manannan_test_plugin(manannan_test_source good TEST_PLUGIN_SOURCE TEST_PLUGIN_NAME="test_source")
manannan_test_plugin(manannan_test_registry good TEST_PLUGIN_NAME="test_registry")
manannan_test_plugin(manannan_test_duplicate_a duplicate TEST_PLUGIN_SOURCE TEST_PLUGIN_NAME="test_source")
manannan_test_plugin(manannan_test_duplicate_b duplicate TEST_PLUGIN_SOURCE TEST_PLUGIN_NAME="test_source")
manannan_test_plugin(manannan_test_no_entrypoint no_entrypoint TEST_PLUGIN_NAME="broken" VARIANT_NO_ENTRYPOINT)
manannan_test_plugin(manannan_test_null_descriptor null_descriptor TEST_PLUGIN_NAME="broken" VARIANT_NULL_DESCRIPTOR)
manannan_test_plugin(manannan_test_wrong_abi wrong_abi TEST_PLUGIN_NAME="broken" VARIANT_WRONG_ABI)
manannan_test_plugin(manannan_test_no_create no_create TEST_PLUGIN_NAME="broken" VARIANT_NO_CREATE)
manannan_test_plugin(manannan_test_registrar good TEST_PLUGIN_REGISTRAR TEST_PLUGIN_NAME="test_registrar")
manannan_test_plugin(manannan_test_authentication good TEST_PLUGIN_AUTHENTICATION TEST_PLUGIN_NAME="test_authentication")
manannan_test_plugin(manannan_test_settings_missing settings_missing TEST_PLUGIN_NAME="broken" VARIANT_SETTINGS_MISSING)
manannan_test_plugin(manannan_test_unknown_kind unknown_kind TEST_PLUGIN_NAME="broken" VARIANT_UNKNOWN_KIND)
