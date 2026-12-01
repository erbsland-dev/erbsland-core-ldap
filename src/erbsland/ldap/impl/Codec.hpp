// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "Codec_fwd.hpp"

#include "../ObjectPtr.hpp"
#include "../SearchOptions.hpp"

#include <erbsland/asn1/Asn1Node.hpp>
#include <erbsland/ByteBlock.hpp>

#include <cstdint>
#include <optional>

namespace erbsland::ldap::impl {

/// Encode requests and validate response fields at the LDAP BER boundary.
/// @tested{WireTest SessionTest}
class Codec final {
public:
    /// A decoded LDAP envelope.
    struct Message {
        std::int32_t id;                ///< LDAP message identifier.
        data::asn1::Asn1Node operation; ///< Application operation.
    };
    /// The common result fields of an LDAP response.
    struct Result {
        std::int32_t code;          ///< Numeric LDAP result code.
        text::String matchedDn;     ///< Matched entry name.
        text::String diagnostic;    ///< Server diagnostic.
        text::StringList referrals; ///< Referral URI alternatives.
    };
    /// LDAP application operation numbers supported by the session.
    enum Operation : uint32_t {
        BindResponse = 1,      ///< Response to simple bind.
        SearchEntry = 4,       ///< One search entry.
        SearchDone = 5,        ///< Final search status.
        SearchReference = 19,  ///< Directory continuation reference.
        ExtendedResponse = 24, ///< Unsolicited notification.
    };

public: // encoding
    /// Encode a sensitive LDAPv3 simple bind request.
    [[nodiscard]] static auto bind(std::int32_t id, const text::String &username, const text::String &password)
        -> mem::ByteBlock;
    /// Encode one LDAP search with no alias dereferencing.
    [[nodiscard]] static auto search(std::int32_t id, const SearchOptions &options) -> mem::ByteBlock;
    /// Encode an UnbindRequest, which receives no reply.
    [[nodiscard]] static auto unbind(std::int32_t id) -> mem::ByteBlock;

public: // decoding
    /// Get the length of the first frame if available.
    /// @throws err::ParseError For an invalid header or codec limit.
    [[nodiscard]] static auto frameLength(const mem::ByteBlock &bytes) -> std::optional<unit::ByteCount>;
    /// Decode one complete envelope.
    /// @throws err::ParseError For an invalid envelope.
    [[nodiscard]] static auto message(const mem::ByteBlock &bytes) -> Message;
    /// Decode and preserve the result fields of a bind, search, or extended response.
    [[nodiscard]] static auto result(const data::asn1::Asn1Node &operation) -> Result;
    /// Decode an immutable search entry.
    [[nodiscard]] static auto entry(const data::asn1::Asn1Node &operation) -> ObjectPtr;
    /// Decode the alternatives within one search reference.
    [[nodiscard]] static auto reference(const data::asn1::Asn1Node &operation) -> text::StringList;
    /// Verify the unsolicited extension name and detect a Notice of Disconnection.
    [[nodiscard]] static auto isDisconnectNotice(const data::asn1::Asn1Node &operation) -> bool;

private:
    /// Read a component from a BER sequence.
    /// @param node The containing sequence.
    /// @param index The zero-based component index.
    /// @return The requested node, or an empty node if absent.
    [[nodiscard]] static auto child(const data::asn1::Asn1Node &node, unsigned index) -> data::asn1::Asn1Node;
    /// Read an LDAP UTF-8 string.
    /// @param node The encoded octet string.
    /// @param tag The expected BER tag.
    /// @return The decoded text.
    /// @throws err::ParseError If the field is absent or has the wrong tag or form.
    [[nodiscard]] static auto ldapString(
        const data::asn1::Asn1Node &node, data::asn1::Asn1Tag tag = data::asn1::Asn1UniversalType::OctetString)
        -> text::String;
    /// Validate the structure of the response controls.
    /// @param controls The context-tagged control sequence.
    /// @throws err::ParseError If a control is malformed.
    static void validateControls(const data::asn1::Asn1Node &controls);
};

}
