// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "Value.hpp"

#include <erbsland/Literals.hpp>
#include <erbsland/ParseError.hpp>
#include <erbsland/StringEncoder.hpp>

namespace erbsland::ldap {

using namespace text;
using namespace text::literals;

Value::Value(String text) : _text{std::move(text)} {
}

auto Value::raw() const -> mem::ByteBlock {
    if (!_text) {
        return {};
    }
    return StringEncoder{*_text}.encode(StringEncoding::Utf8);
}

auto Value::toString() const -> std::optional<String> {
    return _text;
}

auto Value::toStringOrThrow() const -> String {
    const auto result = toString();
    if (!result) {
        throw err::ParseError{"The LDAP value is absent."_el};
    }
    return *result;
}

auto Value::toInteger() const -> std::optional<std::int64_t> {
    if (!_text || _text->isEmpty()) {
        return std::nullopt;
    }
    if (*_text == "0"_el) {
        return 0;
    }
    if (_text->startsWith("0"_el) || _text->startsWith("-0"_el)) {
        return std::nullopt;
    }
    constexpr auto options =
        IntegerParseOptions{}.setFixedBase(IntegerBase::Decimal).setFlags(IntegerParseFlag::AcceptMinusSign);
    // The only valid spelling of zero was handled above, so zero can signal a failed conversion.
    const auto number = _text->toInteger<std::int64_t>(0, options);
    if (number == 0) {
        return std::nullopt;
    }
    return number;
}

auto Value::toIntegerOrThrow() const -> std::int64_t {
    const auto result = toInteger();
    if (!result) {
        throw err::ParseError{"The LDAP value is not a signed 64-bit LDAP integer."_el};
    }
    return *result;
}

auto Value::toBoolean() const -> std::optional<bool> {
    if (!_text) {
        return std::nullopt;
    }
    if (*_text == "TRUE"_el) {
        return true;
    }
    if (*_text == "FALSE"_el) {
        return false;
    }
    return std::nullopt;
}

auto Value::toBooleanOrThrow() const -> bool {
    const auto result = toBoolean();
    if (!result) {
        throw err::ParseError{"The LDAP value is not an LDAP boolean."_el};
    }
    return *result;
}

}
