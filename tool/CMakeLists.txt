# Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.28...3.29)

add_executable(erbsland-ldap-tool)
erbsland_core_setup_application(TARGET erbsland-ldap-tool)
target_link_libraries(erbsland-ldap-tool PRIVATE
        erbsland-core-tool-anti_patterns
        erbsland-core-tool-cleanup
        erbsland-core-tool-doc
        erbsland-core-tool-elcl_format
        erbsland-core-tool-github_workflows
        erbsland-core-tool-headers
        erbsland-core-tool-pre_commit
        erbsland-core-tool-security_hashes
)
add_subdirectory(app/src)
