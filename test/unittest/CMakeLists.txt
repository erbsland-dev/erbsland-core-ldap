# Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.28)

add_executable(erbsland-ldap-unittest)
target_link_libraries(erbsland-ldap-unittest PRIVATE erbsland::ldap)
target_include_directories(erbsland-ldap-unittest PRIVATE "${PROJECT_SOURCE_DIR}/src")
add_subdirectory(src)
erbsland_unittest(TARGET erbsland-ldap-unittest)
add_test(NAME erbsland-ldap-unittest COMMAND erbsland-ldap-unittest --no-color)
