#
# Manannan - plugin-based dynamic DNS updater
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#
# The body reader is a library of its own, so the tests and the fuzz target reach it.
add_library(manannan_trace STATIC trace_body.cpp)
target_include_directories(manannan_trace PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(manannan_trace PRIVATE manannan_warnings)
# The source, built into the daemon and constructed by node.cpp's root.
add_library(manannan_source_cloudflare_trace STATIC cloudflare_trace.cpp)
target_include_directories(manannan_source_cloudflare_trace PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(manannan_source_cloudflare_trace PUBLIC manannan_api manannan_trace dagda::dagda PRIVATE manannan_warnings)
