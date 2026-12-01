# Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.28)

add_subdirectory(impl)

target_sources(erbsland-core-ldap PRIVATE
        Attribute.cpp
        Attribute.hpp
        Authentication.hpp
        ConnectionOptions.cpp
        ConnectionOptions.hpp
        ConnectionOptionsParser.cpp
        ConnectionOptionsParser.hpp
        Error.cpp
        Error.hpp
        ErrorKind.hpp
        EventFn.hpp
        Filter.cpp
        Filter.hpp
        GetOptions.cpp
        GetOptions.hpp
        Object.cpp
        Object.hpp
        Object_fwd.hpp
        ObjectPtr.hpp
        Path.cpp
        Path.hpp
        ReadResult.cpp
        ReadResult.hpp
        ReadResult_fwd.hpp
        ReadResultFn.hpp
        ReadResultPtr.hpp
        Request.cpp
        Request.hpp
        Request_fwd.hpp
        RequestErrorFn.hpp
        RequestEventEditor.cpp
        RequestEventEditor.hpp
        RequestPtr.hpp
        SearchOptions.cpp
        SearchOptions.hpp
        SearchScope.hpp
        Session.cpp
        Session.hpp
        Session_fwd.hpp
        SessionErrorFn.hpp
        SessionEventEditor.cpp
        SessionEventEditor.hpp
        SessionPtr.hpp
        Transport.hpp
        Value.cpp
        Value.hpp
)
