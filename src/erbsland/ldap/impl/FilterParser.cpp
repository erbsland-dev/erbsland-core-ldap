// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "FilterParser.hpp"

#include "Syntax.hpp"

#include <erbsland/AnyString.hpp>
#include <erbsland/ByteWriter.hpp>
#include <erbsland/List.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/ParseError.hpp>
#include <erbsland/StringEncoder.hpp>

#include <utility>

namespace erbsland::ldap::impl {

using namespace text;
using namespace text::literals;
using data::asn1::Asn1Tag;
using data::asn1::Asn1TagClass;
using mem::ByteBlock;

/// Construct a context-specific filter tag.
/// @tested{WireTest}
constexpr auto filterTag(const unsigned number) noexcept -> Asn1Tag {
    return {Asn1TagClass::Context, number};
}

FilterParser::FilterParser(const String &value, EncoderPtr encoder) :
    _reader{value}, _encoder{std::move(encoder)}, _sensitive{value.isSensitive()} {
    if (!value.isEncodingValid()) {
        invalid();
    }
}

void FilterParser::invalid() {
    throw err::ParseError{"Invalid LDAP search filter."_el};
}

void FilterParser::require(const Char expected) {
    if (!_reader.advanceIf(expected)) {
        invalid();
    }
}

auto FilterParser::readToken(const CharSet &delimiters) -> String {
    _reader.startCapture();
    _reader.advanceUntil(delimiters);
    return _reader.takeCapture().toString();
}

auto FilterParser::readAssertionPart() -> ByteBlock {
    static const auto special = CharSet{U'\\', U'*', U'(', U')', U'\0'};
    static constexpr auto hexPair = IntegerParseOptions::fixedHex(unit::CpCount{2});
    auto bytes = mem::ByteWriter{};
    if (_encoder && _sensitive) {
        bytes.markAsSensitive();
    }
    while (true) {
        const auto literal = readToken(special);
        if (_encoder && !literal.isEmpty()) {
            bytes.writeBytes(StringEncoder{literal}.encode(StringEncoding::Utf8));
        }
        if (!_reader.advanceIf(U'\\')) {
            return bytes.toByteBlock();
        }
        const auto octet = _reader.parseInteger(hexPair);
        if (octet.status != ReadNumberStatus::Success) {
            invalid();
        }
        if (_encoder) {
            bytes.writeByte(mem::Byte{static_cast<uint8_t>(octet.value)});
        }
    }
}

void FilterParser::readExtensible(const String &attribute) {
    static const auto delimiters = CharSet{U':', U'=', U')'};
    auto rule = String{};
    auto dn = false;
    if (_reader.peek() != U'=') {
        const auto token = readToken(delimiters);
        require(U':');
        if (token.isEmpty()) {
            invalid();
        }
        dn = token.compare("dn"_el, Char::compareAsciiFolded) == std::strong_ordering::equal &&
            (!attribute.isEmpty() || _reader.peek() != U'=');
        if (!dn) {
            rule = token;
        } else if (_reader.peek() != U'=') {
            rule = readToken(delimiters);
            if (rule.isEmpty()) {
                invalid();
            }
            require(U':');
        }
    }
    require(U'=');
    if ((attribute.isEmpty() && rule.isEmpty()) || (!rule.isEmpty() && !isIdentifier(rule))) {
        invalid();
    }
    const auto value = readAssertionPart();
    if (_encoder) {
        const auto scope = _encoder->beginConstructed(filterTag(9));
        if (!rule.isEmpty()) {
            _encoder->appendOctetText(rule, filterTag(1));
        }
        if (!attribute.isEmpty()) {
            _encoder->appendOctetText(attribute, filterTag(2));
        }
        _encoder->appendOctetString(value.span(), filterTag(3));
        if (dn) {
            _encoder->appendBoolean(true, filterTag(4));
        }
        _encoder->end(scope);
    }
}

void FilterParser::readComparison(const String &attribute, const unsigned tag) {
    const auto first = readAssertionPart();
    if (tag != 3 || !_reader.advanceIf(U'*')) {
        if (_encoder) {
            const auto scope = _encoder->beginConstructed(filterTag(tag));
            _encoder->appendOctetText(attribute);
            _encoder->appendOctetString(first.span());
            _encoder->end(scope);
        }
        return;
    }
    if (_reader.peek() == U')' && first.isEmpty()) {
        if (_encoder) {
            _encoder->appendOctetText(attribute, filterTag(7));
        }
        return;
    }
    auto filter = std::optional<Encoder::Scope>{};
    auto sequence = std::optional<Encoder::Scope>{};
    if (_encoder) {
        filter = _encoder->beginConstructed(filterTag(4));
        _encoder->appendOctetText(attribute);
        sequence = _encoder->beginSequence();
        if (!first.isEmpty()) {
            _encoder->appendOctetString(first.span(), filterTag(0));
        }
    }
    while (true) {
        const auto part = readAssertionPart();
        if (!_reader.advanceIf(U'*')) {
            if (_encoder) {
                if (!part.isEmpty()) {
                    _encoder->appendOctetString(part.span(), filterTag(2));
                }
                _encoder->end(*sequence);
                _encoder->end(*filter);
            }
            return;
        }
        if (_encoder) {
            _encoder->appendOctetString(part.span(), filterTag(1));
        }
    }
}

void FilterParser::readLeaf() {
    static const auto operators = CharSet{U':', U'=', U'>', U'<', U'~', U')'};
    const auto attribute = readToken(operators);
    if (!attribute.isEmpty() && !isAttribute(attribute)) {
        invalid();
    }
    if (_reader.advanceIf(U':')) {
        readExtensible(attribute);
        return;
    }
    if (attribute.isEmpty()) {
        invalid();
    }
    auto tag = 3U;
    if (_reader.advanceIf(U'>')) {
        tag = 5;
    } else if (_reader.advanceIf(U'<')) {
        tag = 6;
    } else if (_reader.advanceIf(U'~')) {
        tag = 8;
    }
    require(U'=');
    readComparison(attribute, tag);
}

void FilterParser::parse() {
    auto groups = util::List<Group>{};
    do {
        require(U'(');
        auto tag = std::optional<unsigned>{};
        if (_reader.advanceIf(U'&')) {
            tag = 0;
        } else if (_reader.advanceIf(U'|')) {
            tag = 1;
        } else if (_reader.advanceIf(U'!')) {
            tag = 2;
        }
        if (tag) {
            auto group = Group{*tag, std::nullopt};
            if (_encoder) {
                group.scope = _encoder->beginConstructed(filterTag(*tag));
            }
            groups.append(group);
            continue;
        }
        readLeaf();
        require(U')');
        while (!groups.isEmpty()) {
            if (!_reader.advanceIf(U')')) {
                if (groups.last().tag == 2) {
                    invalid();
                }
                break;
            }
            const auto group = groups.takeLast();
            if (_encoder) {
                _encoder->end(*group.scope);
            }
        }
    } while (!groups.isEmpty());
    if (!_reader.isAtEnd()) {
        invalid();
    }
}

}
