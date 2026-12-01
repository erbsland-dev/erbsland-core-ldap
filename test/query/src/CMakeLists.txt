# Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
# SPDX-License-Identifier: Apache-2.0

target_sources(erbsland-ldap-query PRIVATE
        LdifWriter.cpp
        LdifWriter.hpp
        main.cpp
        QueryApplication.cpp
        QueryApplication.hpp
        QueryApplication_options.cpp
)
