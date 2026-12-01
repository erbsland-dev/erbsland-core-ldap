// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <erbsland/ber/BerEncoder.hpp>
#include <erbsland/StringCharReader.hpp>

#include <memory>
#include <optional>

namespace erbsland::ldap::impl {

/// Parse one complete LDAP filter, optionally writing its BER representation.
/// @tested{SyntaxTest WireTest}
class FilterParser final {
    /// BER output for the parsed expression.
    using Encoder = data::ber::BerEncoder;
    /// Shared BER output for the filter encoding path.
    using EncoderPtr = std::shared_ptr<Encoder>;
    /// An open boolean group and its optional encoder scope.
    struct Group {
        unsigned tag;                        ///< Boolean operator tag.
        std::optional<Encoder::Scope> scope; ///< Open BER container during encoding.
    };

public:
    /// Share the filter text and validate its encoding.
    /// @param value Complete filter expression.
    /// @param encoder Shared encoder, or empty to validate the filter without encoding it.
    /// @throws err::ParseError If the input encoding is invalid.
    explicit FilterParser(const text::String &value, EncoderPtr encoder = {});

public: // parsing
    /// Consume the complete expression.
    /// @throws err::ParseError If the filter is malformed.
    void parse();

private:
    /// Read one assertion or matching-rule expression.
    void readLeaf();
    /// Read the matching rule, DN flag and assertion following the first colon.
    void readExtensible(const text::String &attribute);
    /// Read the assertion and emit a comparison, presence or substring filter.
    void readComparison(const text::String &attribute, unsigned tag);
    /// Capture the characters preceding the first delimiter.
    [[nodiscard]] auto readToken(const text::CharSet &delimiters) -> text::String;
    /// Read one literal or escaped substring up to the next grammar delimiter.
    [[nodiscard]] auto readAssertionPart() -> mem::ByteBlock;
    /// Consume a required grammar character.
    void require(text::Char expected);
    /// Report a syntax error without including the filter contents.
    [[noreturn]] static void invalid();

private:
    text::StringCharReader _reader; ///< Cursor shared by all grammar productions.
    EncoderPtr _encoder;            ///< Optional output for this parse.
    const bool _sensitive;          ///< Protect decoded binary assertions from a marked filter.
};

}
