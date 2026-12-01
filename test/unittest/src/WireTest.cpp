// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0

#include <erbsland/asn1/Asn1Tag.hpp>
#include <erbsland/ber/BerEncoder.hpp>
#include <erbsland/ber/BerParser.hpp>
#include <erbsland/ldap/impl/Codec.hpp>
#include <erbsland/ldap/Object.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/ParseError.hpp>
#include <erbsland/StringDecoder.hpp>
#include <erbsland/unittest/UnitTest.hpp>

#include <limits>
#include <string_view>

using namespace el::text::literals;

TESTED_TARGETS(Codec Attribute Object Value)
class WireTest final : public el::UnitTest {
    using Codec = el::ldap::impl::Codec;
    using Tag = el::data::asn1::Asn1Tag;
    using TagClass = el::data::asn1::Asn1TagClass;
    using Encoder = el::data::ber::BerEncoder;
    using Parser = el::data::ber::BerParser;

public:
    void testBindIsSensitive() {
        const auto encoded = Codec::bind(17, "user@example.test"_el, "secret"_el);
        REQUIRE(encoded.isSensitive());
        const auto root = Parser::parseOrThrow(encoded);
        REQUIRE_EQUAL(root.child(el::ItemIndex{0U}).toInteger().value(), 17);
        const auto bind = root.child(el::ItemIndex{1U});
        REQUIRE(bind.matches(Tag{TagClass::Application, 0}, true));
        REQUIRE_EQUAL(bind.child(el::ItemIndex{0U}).toInteger().value(), 3);
        const auto password = bind.child(el::ItemIndex{2U}).toOctetString(Tag{TagClass::Context, 0});
        REQUIRE(password.has_value());
        REQUIRE_EQUAL(*password, el::ByteBlock::fromSpan(std::span{"secret", 6U}));
    }

    void testSearchWire() {
        auto options = el::ldap::SearchOptions{el::ldap::Path::fromStringOrThrow("dc=test"_el)};
        options.setScope(el::ldap::SearchScope::OneLevel)
            .setFilter(el::ldap::Filter::fromStringOrThrow("(&(|(cn=a*b*c)(sn=\\ff))(cn:dn:2.5.13.2:=A))"_el))
            .setAttributes(el::StringList{"1.1"_el, "cn"_el})
            .setSizeLimit(el::ItemCount::infinite())
            .setTimeLimit(el::Seconds{9});
        const auto root = Parser::parseOrThrow(Codec::search(2, options));
        const auto search = root.child(el::ItemIndex{1U});
        REQUIRE(search.matches(Tag{TagClass::Application, 3}, true));
        REQUIRE_EQUAL(search.child(el::ItemIndex{1U}).toEnumerated().value(), 1);
        REQUIRE_EQUAL(search.child(el::ItemIndex{2U}).toEnumerated().value(), 0);
        REQUIRE_EQUAL(search.child(el::ItemIndex{3U}).toInteger().value(), 0);
        REQUIRE_EQUAL(search.child(el::ItemIndex{4U}).toInteger().value(), 9);
        REQUIRE_FALSE(search.child(el::ItemIndex{5U}).toBoolean().value());
        const auto filter = search.child(el::ItemIndex{6U});
        REQUIRE(filter.matches(Tag{TagClass::Context, 0}, true));
        REQUIRE(filter.child(el::ItemIndex{1U}).matches(Tag{TagClass::Context, 9}, true));
        const auto attrs = search.child(el::ItemIndex{7U});
        REQUIRE_EQUAL(attrs.childCount(), el::ItemCount{1U});
        REQUIRE_EQUAL(
            attrs.child(el::ItemIndex{0U}).toOctetString().value(), el::ByteBlock::fromSpan(std::span{"cn", 2U}));
    }

    void testSensitiveFilterBuilders() {
        auto text = el::String{"\\(*)"_el};
        text.markAsSensitive();
        const auto filter = el::ldap::Filter::equal("cn"_el, text);
        REQUIRE_EQUAL(filter.toString(), "(cn=\\5c\\28\\2a\\29)"_el);
        REQUIRE(filter.toString().isSensitive());
        auto options = el::ldap::SearchOptions{el::ldap::Path{}};
        options.setFilter(filter);
        REQUIRE(Codec::search(1, options).isSensitive());
    }

    void testSubstringOctets() {
        auto options = el::ldap::SearchOptions{el::ldap::Path{}};
        options.setFilter(el::ldap::Filter::fromStringOrThrow("(cn=é\\ff**\\00星)"_el));
        const auto search = Parser::parseOrThrow(Codec::search(1, options)).child(el::ItemIndex{1U});
        const auto filter = search.child(el::ItemIndex{6U});
        REQUIRE(filter.matches(Tag{TagClass::Context, 4}, true));
        const auto parts = filter.child(el::ItemIndex{1U});
        REQUIRE_EQUAL(parts.childCount(), el::ItemCount{3U});
        const auto octets = [&](unsigned index) {
            return parts.child(el::ItemIndex::fromInteger(index)).toOctetString(Tag{TagClass::Context, index}).value();
        };
        REQUIRE_EQUAL(octets(0), (el::ByteBlock{0xc3U, 0xa9U, 0xffU}));
        REQUIRE(octets(1).isEmpty());
        REQUIRE_EQUAL(octets(2), (el::ByteBlock{0U, 0xe6U, 0x98U, 0x9fU}));
    }

    void testSnapshotsAndConversions() {
        auto encoder = Encoder{};
        const auto operation = encoder.beginConstructed(Tag{TagClass::Application, 4});
        encoder.appendOctetText("cn=entry"_el);
        const auto attrs = encoder.beginSequence();
        addAttribute(encoder, "empty"_el, {});
        addAttribute(encoder, "name;LANG-en;binary"_el, {""_el});
        addAttribute(encoder, "member;range=0-*"_el, {"cn=member"_el});
        addAttribute(
            encoder,
            "values"_el,
            {"9223372036854775807"_el,
                "-9223372036854775808"_el,
                "9223372036854775808"_el,
                "-0"_el,
                "007"_el,
                "+9"_el,
                "TRUE"_el,
                "FALSE"_el,
                "false"_el,
                " 3"_el,
                el::String{std::string_view{"A\0B", 3}},
                el::StringDecoder{el::ByteBlock{0xffU}}.decodeUtf8Bytes()});
        encoder.end(attrs);
        encoder.end(operation);
        const auto entry = Codec::entry(Parser::parseOrThrow(encoder.encoded()));
        REQUIRE(entry->attribute("missing"_el).isNull());
        REQUIRE(entry->attribute("missing"_el).first().isNull());
        REQUIRE_FALSE(entry->attribute("missing"_el).first().toString().has_value());
        REQUIRE_THROWS_AS(el::ParseError, entry->attribute("missing"_el).first().toStringOrThrow());
        REQUIRE(entry->hasAttribute("empty"_el));
        REQUIRE_FALSE(entry->attribute("empty"_el).isNull());
        REQUIRE(entry->attribute("empty"_el).isEmpty());
        REQUIRE_EQUAL(entry->attribute("NAME;Binary;lang-en"_el).first().toStringOrThrow(), ""_el);
        REQUIRE(entry->hasAttribute("NAME;binary;lang-en;BINARY"_el));
        REQUIRE(entry->attributeNames().contains("name;LANG-en;binary"_el));
        REQUIRE_EQUAL(entry->attribute("Member;RANGE=0-*"_el).first().toStringOrThrow(), "cn=member"_el);
        const auto values = entry->attribute("values"_el).values();
        REQUIRE_EQUAL(values.first().toIntegerOrThrow(), std::numeric_limits<std::int64_t>::max());
        REQUIRE_EQUAL(values.get(el::ItemIndex{1U}).toIntegerOrThrow(), std::numeric_limits<std::int64_t>::min());
        for (const auto index : {2U, 3U, 4U, 5U, 9U}) {
            REQUIRE_FALSE(values.get(el::ItemIndex::fromInteger(index)).toInteger().has_value());
        }
        REQUIRE(values.get(el::ItemIndex{6U}).toBooleanOrThrow());
        REQUIRE_FALSE(values.get(el::ItemIndex{7U}).toBooleanOrThrow());
        REQUIRE_FALSE(values.get(el::ItemIndex{8U}).toBoolean().has_value());
        REQUIRE_EQUAL(values.get(el::ItemIndex{10U}).toStringOrThrow().length(), el::ByteCount{3U});
        const auto binary = values.get(el::ItemIndex{11U});
        REQUIRE(binary.toString().has_value());
        REQUIRE_FALSE(binary.toStringOrThrow().isEncodingValid());
        auto copy = binary.raw();
        copy.secureErase();
        REQUIRE_EQUAL(binary.raw(), el::ByteBlock{0xffU});
    }

private:
    static void addAttribute(Encoder &encoder, const el::String &name, std::initializer_list<el::String> values) {
        const auto attribute = encoder.beginSequence();
        encoder.appendOctetText(name);
        const auto set = encoder.beginSetOf();
        for (const auto &value : values) {
            encoder.appendOctetText(value);
        }
        encoder.end(set);
        encoder.end(attribute);
    }
};
