// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "LdifWriter.hpp"

#include <erbsland/base_n/BaseNEncoder.hpp>
#include <erbsland/CharSet.hpp>
#include <erbsland/ldap/Object.hpp>
#include <erbsland/Literals.hpp>
#include <erbsland/StandardStreams.hpp>
#include <erbsland/StringEncoder.hpp>

namespace erbsland::ldap::query {

using namespace text;
using namespace text::literals;

LdifWriter::LdifWriter(cterm::TerminalPtr terminal, const bool showTypes) :
    _terminal{std::move(terminal)}, _showTypes{showTypes} {
}

void LdifWriter::writeLine(const String &line, const cterm::Foreground color) {
    if (_terminal) {
        _terminal->printLine(color, line);
    } else {
        (void)stream::io::printLine(line);
    }
}

void LdifWriter::writeVersion() {
    if (!_started) {
        _started = true;
        writeLine("version: 1"_el, cterm::fg::Default);
        writeLine({}, cterm::fg::Default);
    }
}

void LdifWriter::writeField(const String &name, const String &value, const cterm::Foreground color) {
    auto delimiter = String{":"_el};
    auto content = String{};
    if (!value.isEmpty()) {
        static const auto printable = CharSet{CharRange{U' ', U'~'}};
        static const auto unsafeFirst = CharSet{U':', U'<', U' '};
        const auto safe = !unsafeFirst.contains(value.charAt(unit::ByteIndex::zero())) && !value.endsWith(" "_el) &&
            value.containsOnly(printable);
        if (safe) {
            delimiter = ": "_el;
            content = value;
        } else {
            delimiter = ":: "_el;
            content = base_n::BaseNEncoder{StringEncoder{value}.encode(StringEncoding::Utf8)}.toString();
        }
    }
    if (_terminal) {
        _terminal->printLine(color, name, cterm::fg::Default, delimiter, content);
    } else {
        (void)stream::io::printLine(name, delimiter, content);
    }
}

void LdifWriter::write(const ReadResult &result) {
    for (const auto &entry : result.list()) {
        writeVersion();
        const auto dn = entry->path().toString();
        writeField("dn"_el, dn, cterm::fg::BrightCyan);
        for (const auto &name : entry->attributeNames()) {
            const auto attribute = entry->attribute(name);
            if (attribute.isEmpty()) {
                writeLine(String::fromJoined({"# No values for "_el, name}), cterm::fg::BrightYellow);
            }
            for (const auto &value : attribute.values()) {
                const auto text = value.toStringOrThrow();
                writeField(name, text, cterm::fg::Green);
                if (_showTypes) {
                    if (text.isEncodingValid()) {
                        writeLine("# UTF-8 string"_el, cterm::fg::BrightYellow);
                    }
                    if (const auto integer = value.toInteger()) {
                        writeLine(
                            String::fromJoined({"# Integer: "_el, String::fromInteger(*integer)}),
                            cterm::fg::BrightYellow);
                    }
                    if (const auto boolean = value.toBoolean()) {
                        writeLine(*boolean ? "# Boolean: TRUE"_el : "# Boolean: FALSE"_el, cterm::fg::BrightYellow);
                    }
                }
            }
        }
        writeLine({}, cterm::fg::Default);
    }
    for (const auto &alternatives : result.references()) {
        writeVersion();
        writeLine("# Search reference"_el, cterm::fg::BrightYellow);
        for (const auto &uri : alternatives) {
            writeField("# URI"_el, uri, cterm::fg::BrightYellow);
        }
        writeLine({}, cterm::fg::Default);
    }
    if (_terminal) {
        _terminal->flush();
    }
}

}
