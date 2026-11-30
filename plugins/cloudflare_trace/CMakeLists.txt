#
# Manannan - plugin-based dynamic DNS updater
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#
find_package(CURL REQUIRED)
find_package(OpenSSL REQUIRED)
# The readers are a library of their own, so the tests and the fuzz target reach them.
add_library(manannan_trace STATIC trace_body.cpp)
target_include_directories(manannan_trace PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(manannan_trace PUBLIC OpenSSL::Crypto PRIVATE manannan_warnings)
add_library(manannan_source_cloudflare_trace MODULE cloudflare_trace.cpp)
target_link_libraries(manannan_source_cloudflare_trace PRIVATE manannan_api manannan_warnings manannan_trace OpenSSL::SSL CURL::libcurl)
set_target_properties(manannan_source_cloudflare_trace PROPERTIES PREFIX "" OUTPUT_NAME "manannan_source_cloudflare_trace")
install(TARGETS manannan_source_cloudflare_trace LIBRARY DESTINATION ${MANANNAN_PLUGIN_INSTALL_DIR})
