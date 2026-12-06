#
# Manannan - plugin-based dynamic DNS updater
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#
# Signing, secrets and the response reader are a library of their own, so the
# tests can check signing against fixed times and the fuzz targets reach the
# reader.
add_library(manannan_aws STATIC aws_sigv4.cpp route53_response.cpp secret.cpp)
target_include_directories(manannan_aws PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
# Its SHA-256, HMAC and wiping are Dannan's crypto ports (0.6.0), given by the root.
target_link_libraries(manannan_aws PUBLIC dannan::dannan PRIVATE manannan_warnings)
# The registry, built into the daemon and constructed by node.cpp's root.
add_library(manannan_registry_aws_route53 STATIC aws_route53.cpp)
target_include_directories(manannan_registry_aws_route53 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(manannan_registry_aws_route53 PUBLIC manannan_api manannan_aws dagda::dagda PRIVATE manannan_warnings)
