// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0

#include <erbsland/ByteBlock.hpp>
#include <erbsland/ldap/Filter.hpp>
#include <erbsland/ldap/Path.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/ParseError.hpp>
#include <erbsland/StringList.hpp>
#include <erbsland/unittest/UnitTest.hpp>

#include <string_view>

using namespace el::text::literals;
using el::ldap::Filter;
using el::ldap::Path;

TESTED_TARGETS(Path Filter)
class SyntaxTest final : public el::UnitTest {
public:
    void testDistinguishedNames() {
        const auto text = "CN=A\\,B+UID=7,OU=People,DC=example"_el;
        const auto path = Path::fromStringOrThrow(text);
        REQUIRE_EQUAL(path.toString(), text);
        REQUIRE_EQUAL(path.parent()->toString(), "OU=People,DC=example"_el);
        REQUIRE(path.parent()->parent()->parent()->isRoot());
        REQUIRE_FALSE(Path{}.parent().has_value());
        REQUIRE_EQUAL(
            path.parent()->child("cn"_el, "Lake, Ada"_el).toString(), "cn=Lake\\, Ada,OU=People,DC=example"_el);
        REQUIRE(Path::fromString("1.2.3=#0403414243,cn="_el).has_value());
        REQUIRE(Path::fromString("cn=x=y"_el).has_value());
        REQUIRE_EQUAL(Path::fromStringOrThrow("cn=雪\\,é+uid=7,ou=Grün"_el).parent()->toString(), "ou=Grün"_el);
        REQUIRE_EQUAL(Path{}.child("cn"_el, el::String{std::string_view{" a\0 ", 4U}}).toString(), "cn=\\ a\\00\\ "_el);
    }

    void testInvalidDistinguishedNames() {
        for (
            const auto &input : el::StringList{
                "cn"_el,
                "cn=x,"_el,
                "cn=x+"_el,
                "cn= x"_el,
                "cn=x "_el,
                "cn=#1"_el,
                "cn=\\zz"_el,
                "cn=x;dc=y"_el,
                "1.02=x"_el,
                "cn=x,,dc=y"_el}) {
            REQUIRE_FALSE(Path::fromString(input).has_value());
        }
        REQUIRE_THROWS_AS(el::ParseError, Path{}.child("cn;binary"_el, "x"_el));
    }

    void testFilters() {
        for (
            const auto &input : el::StringList{
                "(&(objectClass=person)(|(sn=Kw*)(!(cn=Bad))))"_el,
                "(cn=*)"_el,
                "(cn=**)"_el,
                "(cn=)"_el,
                "(cn<='z')"_el,
                "(cn>=1)"_el,
                "(cn~=X)"_el,
                "(cn:=x)"_el,
                "(cn:dn:=x)"_el,
                "(:DN:1.2.3:=x)"_el,
                "(:caseExactMatch:=x)"_el,
                "(cn;lang-en=\\00\\ff)"_el,
                "(cn=a=b)"_el}) {
            REQUIRE_EQUAL(Filter::fromStringOrThrow(input).toString(), input);
        }
        REQUIRE_EQUAL(Filter::present("objectClass"_el).toString(), "(objectClass=*)"_el);
        REQUIRE_EQUAL(Filter::equal("cn"_el, "A*"_el).toString(), "(cn=A\\2a)"_el);
        REQUIRE_EQUAL(Filter::equal("cn"_el, el::ByteBlock{0xffU, 0U, 0x2aU}).toString(), "(cn=\\ff\\00\\2a)"_el);
        REQUIRE_EQUAL(Filter::equal("cn"_el, el::String{std::string_view{"x\0y", 3U}}).toString(), "(cn=x\\00y)"_el);
    }

    void testInvalidFilters() {
        for (
            const auto &input : el::StringList{
                ""_el,
                "cn=foo"_el,
                "(&)"_el,
                "(|)_el"_el,
                "(!(a=b)(a=c))"_el,
                "(cn=\\x1)"_el,
                "(cn>=*)"_el,
                "(:=x)"_el,
                "(:dn::=x)"_el,
                "(cn:rule:dn:=x)"_el,
                "(cn=x)(cn=y)"_el,
                "(cn;(x=y)"_el,
                "(cn;=x)"_el,
                "(&(&(x=y))"_el}) {
            REQUIRE_FALSE(Filter::fromString(input).has_value());
        }
        REQUIRE_THROWS_AS(el::ParseError, Filter::present("cn=bad"_el));
        REQUIRE_THROWS_AS(el::ParseError, Filter::equal("cn>"_el, "bad"_el));
    }
};
