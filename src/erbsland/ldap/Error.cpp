// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "Error.hpp"

#include <utility>

namespace erbsland::ldap {

Error::Error(const ErrorKind kind, text::String title, text::String message) :
    _kind{kind}, _title{std::move(title)}, _message{std::move(message)} {
}

}
