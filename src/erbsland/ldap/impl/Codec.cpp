// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "Codec.hpp"

#include "FilterParser.hpp"
#include "Syntax.hpp"

#include "../Object.hpp"

#include <erbsland/ber/BerEncoder.hpp>
#include <erbsland/ber/BerParser.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/ParseError.hpp>
#include <erbsland/StringMap.hpp>

#include <limits>
#include <memory>

namespace erbsland::ldap::impl {

using mem::ByteBlock;
using text::String;
using text::StringList;
using text::StringMap;
using namespace text::literals;
using data::asn1::Asn1Node;
using data::asn1::Asn1Tag;
using data::asn1::Asn1TagClass;
using data::asn1::Asn1UniversalType;
using data::ber::BerEncoder;
using data::ber::BerParser;

/// Construct an LDAP protocol operation tag.
/// @tested{WireTest}
constexpr auto application(const unsigned number) noexcept -> Asn1Tag {
    return {Asn1TagClass::Application, number};
}

/// Construct an LDAP context-specific tag.
/// @tested{WireTest}
constexpr auto context(const unsigned number) noexcept -> Asn1Tag {
    return {Asn1TagClass::Context, number};
}

/// Report an invalid server message.
/// @tested{WireTest SessionTest}
[[noreturn]] void malformed(const String &reason) {
    throw err::ParseError{reason};
}

auto Codec::bind(const std::int32_t id, const String &username, const String &password) -> ByteBlock {
    auto encoder = BerEncoder{};
    encoder.markAsSensitive();
    const auto envelope = encoder.beginSequence();
    encoder.appendInteger(id);
    const auto operation = encoder.beginConstructed(application(0));
    encoder.appendInteger(3);
    encoder.appendOctetText(username);
    encoder.appendOctetText(password, context(0));
    encoder.end(operation);
    encoder.end(envelope);
    return encoder.encoded();
}

auto Codec::search(const std::int32_t id, const SearchOptions &options) -> ByteBlock {
    const auto encoder = std::make_shared<BerEncoder>();
    const auto envelope = encoder->beginSequence();
    encoder->appendInteger(id);
    const auto operation = encoder->beginConstructed(application(3));
    encoder->appendOctetText(options.base().toString());
    encoder->appendEnumerated(static_cast<std::int64_t>(options.scope()));
    encoder->appendEnumerated(0);
    const auto size = options.sizeLimit();
    encoder->appendInteger(size.isInfinite() ? 0 : static_cast<std::int64_t>(size.toRawValue()));
    encoder->appendInteger(options.timeLimit().toRawValue());
    encoder->appendBoolean(false);
    FilterParser{options.filter().toString(), encoder}.parse();
    const auto attributes = encoder->beginSequence();
    const auto names = options.attributes();
    const auto dnOnly = !names.isEmpty() && names.allOf([](const String &name) -> bool { return name == "1.1"_el; });
    if (dnOnly) {
        encoder->appendOctetText("1.1"_el);
    } else {
        for (const auto &name : names) {
            if (name != "1.1"_el) {
                encoder->appendOctetText(name);
            }
        }
    }
    encoder->end(attributes);
    encoder->end(operation);
    encoder->end(envelope);
    return encoder->encoded();
}

auto Codec::unbind(const std::int32_t id) -> ByteBlock {
    auto encoder = BerEncoder{};
    const auto envelope = encoder.beginSequence();
    encoder.appendInteger(id);
    encoder.appendNull(application(2));
    encoder.end(envelope);
    return encoder.encoded();
}

auto Codec::frameLength(const ByteBlock &bytes) -> std::optional<unit::ByteCount> {
    if (!bytes.isEmpty() && bytes.span().front().toUInt8() != 0x30U) {
        malformed("Expected an LDAP message envelope."_el);
    }
    return BerParser::frameLength(bytes);
}

auto Codec::child(const Asn1Node &node, const unsigned index) -> Asn1Node {
    return node.child(unit::ItemIndex::fromInteger(index));
}

auto Codec::ldapString(const Asn1Node &node, const Asn1Tag tag) -> String {
    if (auto value = node.toOctetText(tag)) {
        return *value;
    }
    malformed("Expected an LDAP octet string."_el);
}

void Codec::validateControls(const Asn1Node &controls) {
    if (!controls.matches(context(0), true)) {
        malformed("Invalid LDAP response controls."_el);
    }
    for (const auto &control : controls.children()) {
        if (!control.matches(Asn1UniversalType::Sequence, true)) {
            malformed("Invalid LDAP response control."_el);
        }
        const auto type = ldapString(child(control, 0));
        if (!isNumericOid(type)) {
            malformed("Invalid LDAP control identifier."_el);
        }
        auto field = child(control, 1);
        if (field.tag() == Asn1Tag{Asn1UniversalType::Boolean}) {
            if (!field.toBoolean()) {
                malformed("Invalid LDAP control criticality."_el);
            }
            field = child(control, 2);
        }
        if (field.tag() == Asn1Tag{Asn1UniversalType::OctetString} && !field.toOctetString()) {
            malformed("Invalid LDAP control value."_el);
        }
    }
}

auto Codec::message(const ByteBlock &bytes) -> Message {
    const auto root = BerParser::parseOrThrow(bytes);
    const auto id = child(root, 0).toInteger();
    const auto op = child(root, 1);
    if (!root.matches(Asn1UniversalType::Sequence, true) || !id || *id < 0 ||
        *id > std::numeric_limits<std::int32_t>::max() || op.tagClass() != Asn1TagClass::Application ||
        !op.isConstructed()) {
        malformed("Invalid LDAP message envelope or operation."_el);
    }
    const auto controls = child(root, 2);
    if (!controls.isEmpty() && controls.tag() == context(0)) {
        validateControls(controls);
    }
    return {static_cast<std::int32_t>(*id), op};
}

auto Codec::reference(const Asn1Node &operation) -> StringList {
    auto result = StringList{};
    for (const auto &node : operation.children()) {
        auto uri = ldapString(node);
        if (uri.isEmpty()) {
            malformed("Empty LDAP reference URI."_el);
        }
        result.append(std::move(uri));
    }
    if (result.isEmpty()) {
        malformed("Missing LDAP reference URI."_el);
    }
    return result;
}

auto Codec::result(const Asn1Node &operation) -> Result {
    const auto code = child(operation, 0).toEnumerated();
    if (!code || *code < 0 || *code > std::numeric_limits<std::int32_t>::max()) {
        malformed("Invalid LDAP result code."_el);
    }
    auto decoded = Result{
        .code = static_cast<std::int32_t>(*code),
        .matchedDn = ldapString(child(operation, 1)),
        .diagnostic = ldapString(child(operation, 2)),
        .referrals = {}};
    const auto referrals = child(operation, 3);
    if (referrals.tag() == context(3)) {
        if (!referrals.isConstructed()) {
            malformed("Invalid LDAP result referral."_el);
        }
        decoded.referrals = reference(referrals);
    }
    return decoded;
}

auto Codec::entry(const Asn1Node &operation) -> ObjectPtr {
    auto path = Path::fromStringOrThrow(ldapString(child(operation, 0)));
    const auto attributes = child(operation, 1);
    if (!attributes.matches(Asn1UniversalType::Sequence, true)) {
        malformed("Invalid LDAP search entry attribute list."_el);
    }
    auto names = StringList{};
    auto values = StringMap<Attribute>{};
    for (const auto &attribute : attributes.children()) {
        if (!attribute.matches(Asn1UniversalType::Sequence, true)) {
            malformed("Invalid LDAP search entry attribute."_el);
        }
        auto name = ldapString(child(attribute, 0));
        if (!isAttribute(name, true)) {
            malformed("Invalid LDAP search entry attribute description."_el);
        }
        const auto set = child(attribute, 1);
        if (!set.matches(Asn1UniversalType::Set, true)) {
            malformed("Invalid LDAP attribute value set."_el);
        }
        auto list = util::List<Value>{};
        for (const auto &node : set.children()) {
            auto value = node.toOctetText();
            if (!value) {
                malformed("Invalid LDAP attribute value octets."_el);
            }
            list.append(Value{std::move(*value)});
        }
        auto key = attributeKey(name);
        if (values.contains(key)) {
            malformed("Duplicate LDAP search entry attribute description."_el);
        }
        values.set(std::move(key), Attribute{std::move(list)});
        names.append(std::move(name));
    }
    return std::make_shared<Object>(std::move(path), std::move(names), std::move(values), Object::PrivateTag{});
}

auto Codec::isDisconnectNotice(const Asn1Node &operation) -> bool {
    auto index = 3U;
    if (child(operation, index).tag() == context(3)) {
        ++index;
    }
    const auto oid = ldapString(child(operation, index), context(10));
    if (oid != "1.3.6.1.4.1.1466.20036"_el) {
        return false;
    }
    if (child(operation, index + 1).tag() == context(11)) {
        malformed("Unexpected value on an LDAP disconnect notice."_el);
    }
    return true;
}

}
