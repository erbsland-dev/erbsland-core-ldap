// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "Error.hpp"

namespace erbsland::ldap {

Error::Error(const ErrorKind kind, text::String message) : _kind{kind}, _message{std::move(message)} {
}

}
