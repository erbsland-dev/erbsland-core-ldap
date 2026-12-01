// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "DnParser.hpp"

#include "Syntax.hpp"

#include <erbsland/AnyString.hpp>
#include <erbsland/CharSet.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/ParseError.hpp>
#include <erbsland/StringCharReader.hpp>

namespace erbsland::ldap::impl {

using namespace text;
using namespace text::literals;
using err::ParseError;

/// Consume one DN value, leaving the reader at its separator.
/// @tested{SyntaxTest}
void readDnValue(StringCharReader &reader) {
    static const auto separators = CharSet{U',', U'+'};
    static const auto specials = CharSet{U'"', U'+', U',', U';', U'<', U'>', U'\\'};
    static const auto escapable = CharSet{U'"', U'+', U',', U';', U'<', U'>', U'\\', U' ', U'#', U'='};
    if (reader.advanceIf(U'#')) {
        const auto digits = reader.advanceWhile(AsciiCategory::HexDigit);
        if (digits.isZero() || digits.toRawValue() % 2 != 0 ||
            (!reader.isAtEnd() && !separators.contains(reader.peek()))) {
            throw ParseError{"Invalid hexadecimal value in LDAP distinguished name."_el};
        }
        return;
    }
    if (reader.peek() == U' ') {
        throw ParseError{"Unescaped leading space in LDAP distinguished name."_el};
    }
    auto trailingSpace = false;
    while (!reader.isAtEnd() && !separators.contains(reader.peek())) {
        const auto c = reader.read();
        trailingSpace = c == U' ';
        if (c == U'\\') {
            if (!reader.advanceIf(escapable) && !(reader.read().isAsciiHexDigit() && reader.read().isAsciiHexDigit())) {
                throw ParseError{"Invalid escape in LDAP distinguished name."_el};
            }
        } else if (c == U'\0' || specials.contains(c)) {
            throw ParseError{"Unescaped character in LDAP distinguished name."_el};
        }
    }
    if (trailingSpace) {
        throw ParseError{"Unescaped trailing space in LDAP distinguished name."_el};
    }
}

auto parseDn(const String &value) -> unit::ByteIndex {
    if (!value.isEncodingValid()) {
        throw ParseError{"Invalid UTF-8 in LDAP distinguished name."_el};
    }
    auto reader = StringCharReader{value};
    auto parent = unit::ByteIndex::end(value.length());
    while (!reader.isAtEnd()) {
        reader.startCapture();
        reader.advanceUntil(CharSet{U'='});
        const auto type = reader.takeCapture().toString();
        if (!reader.advanceIf(U'=') || !isIdentifier(type)) {
            throw ParseError{"Invalid attribute type in LDAP distinguished name."_el};
        }
        readDnValue(reader);
        if (reader.isAtEnd()) {
            break;
        }
        if (reader.read() == U',' && parent == unit::ByteIndex::end(value.length())) {
            parent = reader.u8Position();
        }
        if (reader.isAtEnd()) {
            throw ParseError{"Missing relative name component in LDAP distinguished name."_el};
        }
    }
    return parent;
}

}
