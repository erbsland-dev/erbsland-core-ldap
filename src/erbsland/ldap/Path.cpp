// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "Path.hpp"

#include "impl/DnParser.hpp"
#include "impl/Syntax.hpp"

#include <erbsland/Literals.hpp>
#include <erbsland/ParseError.hpp>
#include <erbsland/StringEditor.hpp>

namespace erbsland::ldap {

using text::String;
using text::StringEditor;
using unit::ByteCount;
using unit::ByteIndex;
using namespace text::literals;

Path::Path(String value, const ByteIndex parentStart) : _text{std::move(value)}, _parentStart{parentStart} {
}

auto Path::parent() const -> std::optional<Path> {
    if (isRoot()) {
        return std::nullopt;
    }
    return fromStringOrThrow(_text.slice(text::StringSide::Back, _parentStart));
}

auto Path::child(const String &attributeType, const String &value) const -> Path {
    if (!impl::isIdentifier(attributeType) || !value.isEncodingValid()) {
        throw err::ParseError{"Invalid LDAP relative distinguished name attribute or text."_el};
    }
    auto result = StringEditor{attributeType};
    if (value.isSensitive()) {
        result.markAsSensitive();
    }
    result.append(U'=');
    auto index = ByteIndex::zero();
    const auto end = ByteIndex::end(value.length());
    while (index < end) {
        const auto first = index.isZero();
        const auto character = value.readCharAndAdvance(index);
        if (character == U'\0') {
            result.append("\\00"_el);
            continue;
        }
        switch (character.toRawValue()) {
        case U'"':
        case U'+':
        case U',':
        case U';':
        case U'<':
        case U'>':
        case U'\\':
            result.append(U'\\');
            break;
        case U' ':
            if (first || index == end) {
                result.append(U'\\');
            }
            break;
        case U'#':
            if (first) {
                result.append(U'\\');
            }
            break;
        default:
            break;
        }
        result.append(character);
    }
    auto parentStart = ByteIndex::end(result.length());
    if (!isRoot()) {
        result.append(U',').append(_text);
        parentStart += ByteCount::one();
    }
    return Path{result, parentStart};
}

auto Path::fromString(const String &value) -> std::optional<Path> {
    try {
        return fromStringOrThrow(value);
    } catch (const err::ParseError &) {
        return std::nullopt;
    }
}

auto Path::fromStringOrThrow(const String &value) -> Path {
    return Path{value, impl::parseDn(value)};
}

}
