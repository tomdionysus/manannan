#
# Manannan - plugin-based dynamic DNS updater
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#
# The body reader is a library of its own, so the fuzz target reaches it.
add_library(manannan_check_ip STATIC check_ip_body.cpp)
target_include_directories(manannan_check_ip PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(manannan_check_ip PRIVATE manannan_warnings)
# The source, built into the daemon and constructed by node.cpp's root.
add_library(manannan_source_amazon_check_ip STATIC amazon_check_ip.cpp)
target_include_directories(manannan_source_amazon_check_ip PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(manannan_source_amazon_check_ip PUBLIC manannan_api manannan_check_ip dagda::dagda PRIVATE manannan_warnings)
