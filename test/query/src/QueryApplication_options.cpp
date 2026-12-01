// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "QueryApplication.hpp"

#include <erbsland/base_n/BaseNDecoder.hpp>
#include <erbsland/conf/ConfError.hpp>
#include <erbsland/conf/ConfErrorContext.hpp>
#include <erbsland/conf/Document.hpp>
#include <erbsland/conf/Parser.hpp>
#include <erbsland/CryptologyConfiguration.hpp>
#include <erbsland/cterm/ReadSecret.hpp>
#include <erbsland/ldap/ConnectionOptionsParser.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/OptionChoices.hpp>
#include <erbsland/OptionEditor.hpp>
#include <erbsland/OptionError.hpp>
#include <erbsland/OptionModule.hpp>
#include <erbsland/Options.hpp>
#include <erbsland/OptionValues.hpp>
#include <erbsland/ParameterFailure.hpp>
#include <erbsland/Path.hpp>
#include <erbsland/SensitiveInputScope.hpp>
#include <erbsland/StandardStreams.hpp>
#include <erbsland/StringTransformations.hpp>
#include <erbsland/TextInputStream.hpp>
#include <erbsland/TlsConfigurationParser.hpp>

#include <array>
#include <limits>

namespace erbsland::ldap::query {

using options::OptionChoices;
using options::OptionError;
using options::OptionModule;
using options::OptionsPtr;
using options::OptionValuesPtr;
using text::StringSide;
using text::toAsciiUppercase;
using unit::ArgumentCount;
using unit::ByteCount;
using unit::ItemCount;
using namespace text::literals;
using text::String;

constexpr auto cConfig = "config"_el;
constexpr auto cHost = "host"_el;
constexpr auto cEndpoint = "endpoint"_el;
constexpr auto cTransport = "transport"_el;
constexpr auto cTlsProfile = "tls-profile"_el;
constexpr auto cBindUser = "bind-user"_el;
constexpr auto cPasswordStdin = "password-stdin"_el;
constexpr auto cPassword = "unsafe-password"_el;
constexpr auto cAttributes = "attribute"_el;
constexpr auto cShowTypes = "show-types"_el;
constexpr auto cSearch = "search"_el;
constexpr auto cGet = "get"_el;
constexpr auto cBase = "base"_el;
constexpr auto cDn = "dn"_el;
constexpr auto cScope = "scope"_el;
constexpr auto cFilter = "filter"_el;
constexpr auto cPresent = "present"_el;
constexpr auto cEqual = "equal"_el;
constexpr auto cEqualHex = "equal-hex"_el;
constexpr auto cFilterAttribute = "filter-attribute"_el;
constexpr auto cSizeLimit = "size-limit"_el;
constexpr auto cTimeLimit = "time-limit"_el;

void QueryApplication::registerCommandLineOptions(const OptionsPtr &options) {
    using options::OptionType;

    options->setHelpTitle("LDAP query tool"_el);
    options->setHelpDescription("Search or retrieve entries from an LDAPv3 directory."_el);
    options->addOption({"--config"_el, cConfig})
        .setType(OptionType::Text)
        .setValueName("file"_el)
        .setHelpTitle("Load an ELCL configuration"_el)
        .setHelpDescription("Read optional LDAP connection settings and Core TLS profiles."_el);
    options->addOption({"--host"_el, cHost})
        .setType(OptionType::Text)
        .setValueName("host"_el)
        .setHelpTitle("Connect to a host"_el)
        .setHelpDescription("Use a DNS name or IP address with the transport's default port."_el);
    options->addOption({"--endpoint"_el, cEndpoint})
        .setType(OptionType::Text)
        .setValueName("host:port"_el)
        .setHelpTitle("Connect to an explicit endpoint"_el)
        .setHelpDescription("Include the port and enclose an IPv6 address in brackets."_el);
    auto transports = OptionChoices::create();
    transports->addChoice("tls"_el)
        .setHelpTitle("Use implicit TLS"_el)
        .setHelpDescription("Verify the server identity. This is the default."_el);
    transports->addChoice("tcp"_el)
        .setHelpTitle("Use plain TCP"_el)
        .setHelpDescription("Send LDAP messages without transport encryption."_el);
    options->addOption({"--transport"_el, cTransport})
        .setChoices(transports)
        .setHelpTitle("Select TLS or TCP"_el)
        .setHelpDescription("The default ports are 636 for TLS and 389 for TCP."_el);
    options->addOption({"--tls-profile"_el, cTlsProfile})
        .setType(OptionType::Text)
        .setValueName("label"_el)
        .setHelpTitle("Select a Core TLS profile"_el)
        .setHelpDescription("Use the named client trust profile. The default label is tls."_el);
    options->addOption({"--bind-user"_el, cBindUser})
        .setType(OptionType::Text)
        .setValueName("identity"_el)
        .setHelpTitle("Use LDAP simple bind"_el)
        .setHelpDescription("Supply a bind DN or an identity accepted by the server."_el);
    options->addOption({"--password-stdin"_el, cPasswordStdin})
        .setHelpTitle("Read the bind password from stdin"_el)
        .setHelpDescription("Read one line instead of opening the interactive password prompt."_el);
    options->addOption({"--unsafe-password"_el, cPassword})
        .setType(OptionType::SensitiveText)
        .setValueName("password"_el)
        .setHelpTitle("Pass the bind password in plaintext for testing"_el)
        .setHelpDescription("Shell history and process arguments can expose the password."_el);
    options->addOption({"-a"_el, "--attribute"_el, cAttributes})
        .setType(OptionType::Text)
        .setMaximum(ArgumentCount::infinite())
        .setValueName("attribute"_el)
        .setHelpTitle("Request an attribute"_el)
        .setHelpDescription(
            "Repeat to select several attributes. Use * for user attributes or 1.1 alone for DN-only output."_el);
    options->addOption({"--show-types"_el, cShowTypes})
        .setHelpTitle("Annotate typed value conversions"_el)
        .setHelpDescription("Add LDIF comments for values convertible to UTF-8, LDAP integers, or LDAP booleans."_el);

    auto get = OptionModule::create(cGet);
    get->setHelpTitle("Retrieve entries by DN"_el);
    get->addOption(cDn)
        .setRequired()
        .setMaximum(ArgumentCount::infinite())
        .setValueName("dn"_el)
        .setHelpTitle("Entry distinguished names"_el)
        .setHelpDescription("Pass an empty string for the root DSE."_el);

    auto search = OptionModule::create(cSearch);
    search->setHelpTitle("Search below one or more base DNs"_el);
    search->addOption(cBase)
        .setRequired()
        .setMaximum(ArgumentCount::infinite())
        .setValueName("base"_el)
        .setHelpTitle("Search base distinguished names"_el)
        .setHelpDescription("Pass an empty string for the root DSE."_el);
    auto scopes = OptionChoices::create();
    scopes->addChoice("base"_el).setHelpTitle("Search only the base entry"_el);
    scopes->addChoice("one"_el).setHelpTitle("Search immediate children of the base"_el);
    scopes->addChoice("subtree"_el).setHelpTitle("Search the whole subtree, including the base"_el);
    search->addOption({"--scope"_el, cScope})
        .setChoices(scopes)
        .setHelpTitle("Select the search scope"_el)
        .setHelpDescription("Select base, one, or subtree. The default is subtree."_el);
    search->addOption({"--filter"_el, cFilter})
        .setType(OptionType::Text)
        .setValueName("expression"_el)
        .setHelpTitle("Use a complete LDAP filter"_el)
        .setHelpDescription("The default is (objectClass=*)."_el);
    search->addOption({"--present"_el, cPresent})
        .setType(OptionType::Text)
        .setValueName("attribute"_el)
        .setHelpTitle("Match the presence of an attribute"_el)
        .setHelpDescription("Use an attribute description to build a presence filter."_el);
    search->addOption({"--filter-attribute"_el, cFilterAttribute})
        .setType(OptionType::Text)
        .setValueName("attribute"_el)
        .setHelpTitle("Set the attribute for equality matching"_el)
        .setHelpDescription("Combine with --equal or --equal-hex."_el);
    search->addOption({"--equal"_el, cEqual})
        .setType(OptionType::Text)
        .setValueName("text"_el)
        .setHelpTitle("Match a literal text value"_el)
        .setHelpDescription("Escapes LDAP filter characters in the supplied text."_el);
    search->addOption({"--equal-hex"_el, cEqualHex})
        .setType(OptionType::Text)
        .setValueName("hex"_el)
        .setHelpTitle("Match a literal binary value"_el)
        .setHelpDescription("Provide two hexadecimal digits per byte."_el);
    search->addOption({"--size-limit"_el, cSizeLimit})
        .setType(OptionType::Integer)
        .setValueName("entries"_el)
        .setHelpTitle("Limit the number of entries"_el)
        .setHelpDescription("Request a server-side limit. Zero uses the server default."_el);
    search->addOption({"--time-limit"_el, cTimeLimit})
        .setType(OptionType::Integer)
        .setValueName("seconds"_el)
        .setHelpTitle("Limit server processing time"_el)
        .setHelpDescription("Request a limit in whole seconds. Zero uses the server default."_el);

    options->addModule(std::move(get));
    options->addModule(std::move(search));
}

void QueryApplication::handleCommandLineOptions(const OptionValuesPtr &values) {
    enableTerminal();
    auto interactiveTerminal = cterm::TerminalPtr{};
    if (terminal()->isInteractive()) {
        interactiveTerminal = terminal();
    }
    _output.emplace(std::move(interactiveTerminal), values->getFlag(cShowTypes));
    try {
        readQueries(values);
        readConnectionOptions(values);
    } catch (const err::ParameterFailure &error) {
        throw OptionError{error.reason()};
    }
}

void QueryApplication::readConnectionOptions(const OptionValuesPtr &values) {
    if (const auto config = values->value(cConfig)) {
        auto document = conf::DocumentPtr{};
        try {
            document = conf::Parser{}.parseFileOrThrow(path::Path{config->getText()});
        } catch (const conf::ConfError &error) {
            auto context = conf::ConfErrorContext{
                error.category(), "Unable to parse the query configuration."_el, error.filePath()};
            if (error.context().location()) {
                context.setLocation(error.location());
            }
            throw conf::ConfError{std::move(context)};
        }
        if (const auto tls = document->value("tls"_el)) {
            cryptologyConfiguration().replaceTlsConfigurations(cryptology::TlsConfigurationParser{}.parse(tls));
        }
        if (const auto settings = document->value("ldap"_el)) {
            for (
                const auto &name :
                std::array{cHost, cEndpoint, cTransport, cTlsProfile, cBindUser, cPasswordStdin, cPassword}) {
                if (const auto value = values->value(name)) {
                    throw OptionError{
                        "LDAP connection arguments conflict with the LDAP configuration section."_el, value};
                }
            }
            _connection = ConnectionOptionsParser{settings}.parse();
            return;
        }
    }
    if (const auto endpoint = values->value(cEndpoint)) {
        if (values->value(cHost)) {
            throw OptionError{"Choose either --host or --endpoint."_el, endpoint};
        }
        _connection = ConnectionOptions{network::HostEndpoint::fromStringOrThrow(endpoint->getText())};
    } else if (const auto host = values->value(cHost)) {
        const auto target = network::Host::fromStringOrThrow(host->getText());
        if (const auto name = target.name()) {
            _connection = ConnectionOptions{*name};
        } else {
            _connection = ConnectionOptions{*target.address()};
        }
    }
    if (values->getText(cTransport) == "tcp"_el) {
        _connection.setTransport(Transport::Tcp);
    }
    if (const auto profile = values->value(cTlsProfile)) {
        _connection.setTlsProfile(profile->getText());
    }
    if (const auto user = values->value(cBindUser)) {
        const auto identity = user->getText();
        if (identity.isEmpty()) {
            throw OptionError{"The bind identity must be nonempty."_el, user};
        }
        _connection.setSimpleBind(identity, readBindPassword(values));
    } else if (values->value(cPassword) || values->getFlag(cPasswordStdin)) {
        throw OptionError{"A password source requires --bind-user."_el};
    }
}

auto QueryApplication::readBindPassword(const OptionValuesPtr &values) -> String {
    if (const auto password = values->value(cPassword)) {
        if (values->getFlag(cPasswordStdin)) {
            throw OptionError{"Choose only one password source."_el, password};
        }
        return password->getText();
    }
    if (values->getFlag(cPasswordStdin)) {
        const auto sensitive = stream::io::SensitiveInputScope{};
        auto result = stream::stdIn()->readLine();
        if (!result.hasData()) {
            throw OptionError{"Could not read a bind password from stdin."_el, values->value(cPasswordStdin)};
        }
        auto secret = result.takeData();
        if (secret.charAt(StringSide::Back) == U'\n') {
            secret = secret.slice(StringSide::Front, secret.length() - ByteCount::one());
        }
        if (secret.charAt(StringSide::Back) == U'\r') {
            secret = secret.slice(StringSide::Front, secret.length() - ByteCount::one());
        }
        return secret;
    }
    if (!terminal()->isInteractive()) {
        throw OptionError{
            "Use --password-stdin or --unsafe-password for a noninteractive bind."_el, values->value(cBindUser)};
    }
    auto prompt = cterm::ReadLineOptions{}.setTitle("LDAP bind password"_el).setPlaceholder("Password"_el);
    auto result = cterm::ReadSecret::create(terminal(), std::move(prompt))->waitForInput();
    if (!result.isCommitted()) {
        throw OptionError{"LDAP password entry cancelled."_el, values->value(cBindUser)};
    }
    return result.takeData();
}

void QueryApplication::readQueries(const OptionValuesPtr &values) {
    const auto attributes = values->getTextList(cAttributes);
    if (values->moduleName() == cGet) {
        for (const auto &dn : values->getTextList(cDn)) {
            auto options = GetOptions{Path::fromStringOrThrow(dn)};
            options.setAttributes(attributes);
            _reads.push_back(Read{std::move(options), {}, {}});
        }
        return;
    }
    const auto scopeName = values->getText(cScope);
    auto scope = SearchScope::Subtree;
    if (scopeName == "base"_el) {
        scope = SearchScope::Base;
    } else if (scopeName == "one"_el) {
        scope = SearchScope::OneLevel;
    }
    const auto full = values->value(cFilter);
    const auto present = values->value(cPresent);
    const auto equal = values->value(cEqual);
    const auto hex = values->value(cEqualHex);
    const auto attribute = values->value(cFilterAttribute);
    if (static_cast<int>(bool(full)) + static_cast<int>(bool(present)) + static_cast<int>(bool(equal)) +
                static_cast<int>(bool(hex)) >
            1 ||
        bool(attribute) != (bool(equal) || bool(hex))) {
        throw OptionError{"Choose one filter form and supply --filter-attribute for equality matching."_el};
    }
    auto filter = Filter::present("objectClass"_el);
    if (full) {
        filter = Filter::fromStringOrThrow(full->getText());
    } else if (present) {
        filter = Filter::present(present->getText());
    } else if (equal) {
        filter = Filter::equal(attribute->getText(), equal->getText());
    } else if (hex) {
        const auto bytes =
            text::base_n::BaseNDecoder{toAsciiUppercase(hex->getText()), text::base_n::BaseNFormat::base16()}
                .toDataOrThrow();
        filter = Filter::equal(attribute->getText(), bytes);
    }
    const auto limit = [&values](const String &name) -> std::int64_t {
        const auto value = values->getInteger(name);
        if (value < 0 || value > std::numeric_limits<std::int32_t>::max()) {
            throw OptionError{"The limit must be between 0 and 2147483647."_el, values->value(name)};
        }
        return value;
    };
    const auto sizeLimit = ItemCount::fromInteger(limit(cSizeLimit));
    const auto timeLimit = time::Seconds{limit(cTimeLimit)};
    for (const auto &base : values->getTextList(cBase)) {
        auto options = SearchOptions{Path::fromStringOrThrow(base)};
        options.setAttributes(attributes)
            .setFilter(filter)
            .setScope(scope)
            .setSizeLimit(sizeLimit)
            .setTimeLimit(timeLimit);
        _reads.push_back(Read{std::move(options), {}, {}});
    }
}

}
