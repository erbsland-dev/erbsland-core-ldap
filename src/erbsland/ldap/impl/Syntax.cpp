// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "Syntax.hpp"

#include <erbsland/CharSet.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/ParseError.hpp>
#include <erbsland/RegEx.hpp>
#include <erbsland/StringTransformations.hpp>

namespace erbsland::ldap::impl {

using namespace text;
using namespace text::literals;

auto isNumericOid(const String &value) -> bool {
    static const auto pattern = re::RegEx::compile(R"((0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))+)"_el);
    return pattern->fullMatch(value) != nullptr;
}

auto isIdentifier(const String &value) -> bool {
    static const auto descriptor = re::RegEx::compile(R"([A-Za-z][A-Za-z0-9\-]*)"_el);
    if (value.charAt(unit::ByteIndex::zero()).isAsciiDigit()) {
        return isNumericOid(value);
    }
    return descriptor->fullMatch(value) != nullptr;
}

auto isAttribute(const String &value, const bool allowRange) -> bool {
    static const auto option = re::RegEx::compile(R"([A-Za-z0-9\-]+)"_el);
    static const auto range = re::RegEx::compile(R"(range=[0-9]+-([0-9]+|\*))"_el);
    auto parts = StringList::fromSplit(value, CharSet{U';'}, unit::ItemCount::infinite(), true);
    if (parts.isEmpty() || !isIdentifier(parts.takeFirst())) {
        return false;
    }
    return parts.allOf([allowRange](const String &part) -> bool {
        if (option->fullMatch(part)) {
            return true;
        }
        return allowRange && range->fullMatch(toAsciiLowercase(part));
    });
}

void requireFilterAttribute(const String &attribute) {
    if (!isAttribute(attribute)) {
        throw err::ParseError{"Invalid LDAP filter attribute description."_el};
    }
}

void validateSelectors(const StringList &attributes) {
    if (!attributes.allOf([](const String &name) -> bool { return name == "*"_el || isAttribute(name); })) {
        throw err::ParseError{"Invalid LDAP attribute selector."_el};
    }
}

auto attributeKey(const String &value) -> String {
    const auto lower = toAsciiLowercase(value);
    if (!lower.contains(";"_el)) {
        return lower;
    }
    auto parts = StringList::fromSplit(lower, CharSet{U';'}, unit::ItemCount::infinite(), true);
    auto type = parts.takeFirst();
    parts.sort().collapse();
    parts.prepend(std::move(type));
    return parts.join(";"_el);
}

void appendHexEscape(StringEditor &result, const mem::Byte byte) {
    const auto octet = byte.toUInt8();
    result.append(U'\\').append(Char::fromDigitValue(octet >> 4U)).append(Char::fromDigitValue(octet & 0x0fU));
}

}
