// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "Filter.hpp"

#include "impl/FilterParser.hpp"
#include "impl/Syntax.hpp"

#include <erbsland/Literals.hpp>
#include <erbsland/ParseError.hpp>
#include <erbsland/StringEditor.hpp>

namespace erbsland::ldap {

using text::String;
using text::StringEditor;
using namespace text::literals;

Filter::Filter(String value) : _text{std::move(value)} {
}

auto Filter::fromString(const String &value) -> std::optional<Filter> {
    try {
        return fromStringOrThrow(value);
    } catch (const err::ParseError &) {
        return std::nullopt;
    }
}

auto Filter::fromStringOrThrow(const String &value) -> Filter {
    impl::FilterParser{value}.parse();
    return Filter{value};
}

auto Filter::present(const String &attribute) -> Filter {
    impl::requireFilterAttribute(attribute);
    return Filter{String::fromJoined({"("_el, attribute, "=*)"_el})};
}

auto Filter::equal(const String &attribute, const String &value) -> Filter {
    impl::requireFilterAttribute(attribute);
    if (!value.isEncodingValid()) {
        throw err::ParseError{"Invalid UTF-8 in LDAP filter assertion."_el};
    }
    auto escaped = StringEditor{value};
    // Escape the original backslashes before introducing escapes for the other syntax characters.
    escaped.replaceAll("\\"_el, "\\5c"_el)
        .replaceAll("\0"_el, "\\00"_el)
        .replaceAll("("_el, "\\28"_el)
        .replaceAll(")"_el, "\\29"_el)
        .replaceAll("*"_el, "\\2a"_el);
    return Filter{String::fromJoined({"("_el, attribute, "="_el, escaped, ")"_el})};
}

auto Filter::equal(const String &attribute, const mem::ByteBlock &value) -> Filter {
    impl::requireFilterAttribute(attribute);
    auto result = StringEditor{"("_el};
    if (value.isSensitive()) {
        result.markAsSensitive();
    }
    result.append(attribute).append(U'=');
    for (const auto byte : value.span()) {
        const auto c = byte.toUInt8();
        if (c < 0x20U || c >= 0x7fU || c == '(' || c == ')' || c == '*' || c == '\\') {
            impl::appendHexEscape(result, byte);
        } else {
            result.append(static_cast<char32_t>(c));
        }
    }
    return Filter{result.append(U')')};
}

}
