#
# Manannan - distributed DNS backend
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#
# Run by CMake straight after the project() call of a sibling that
# tools/siblings.sh builds. A commit pinned before its release still carries
# the last release's version, while Manannan, and Dagda of Dannan, ask
# find_package for the release it leads to. Such a commit is installed as that
# release, MANANNAN_SIBLING_VERSION. At a release's tag this changes nothing.
if(PROJECT_VERSION VERSION_LESS MANANNAN_SIBLING_VERSION)
  message(STATUS "${PROJECT_NAME} ${PROJECT_VERSION} pinned ahead of its release: installed as ${MANANNAN_SIBLING_VERSION}")
  string(REPLACE "." ";" manannan_sibling_parts "${MANANNAN_SIBLING_VERSION}")
  list(GET manannan_sibling_parts 0 PROJECT_VERSION_MAJOR)
  list(GET manannan_sibling_parts 1 PROJECT_VERSION_MINOR)
  list(GET manannan_sibling_parts 2 PROJECT_VERSION_PATCH)
  set(PROJECT_VERSION "${MANANNAN_SIBLING_VERSION}")
  foreach(part "" _MAJOR _MINOR _PATCH)
    set(${PROJECT_NAME}_VERSION${part} "${PROJECT_VERSION${part}}")
  endforeach()
endif()
