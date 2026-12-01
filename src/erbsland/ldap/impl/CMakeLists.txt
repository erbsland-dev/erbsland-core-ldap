# Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.28)

target_sources(erbsland-core-ldap PRIVATE
        Codec.cpp
        Codec.hpp
        Codec_fwd.hpp
        DnParser.cpp
        DnParser.hpp
        FilterParser.cpp
        FilterParser.hpp
        SessionState.cpp
        SessionState.hpp
        SessionState_fwd.hpp
        Syntax.cpp
        Syntax.hpp
)
