# Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
# SPDX-License-Identifier: Apache-2.0

add_executable(erbsland-ldap-query)
target_link_libraries(erbsland-ldap-query PRIVATE erbsland::ldap)
target_compile_features(erbsland-ldap-query PRIVATE cxx_std_20)
add_subdirectory(src)

find_package(Python3 QUIET COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(
        NAME erbsland-ldap-query
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/test_query.py" "$<TARGET_FILE:erbsland-ldap-query>"
    )
    set_tests_properties(erbsland-ldap-query PROPERTIES TIMEOUT 60)
endif()
