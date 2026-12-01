// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <erbsland/cterm/Terminal.hpp>
#include <erbsland/ldap/ReadResult.hpp>
#include <erbsland/String.hpp>

namespace erbsland::ldap::query {

/// Write LDIF records and optional terminal styling.
class LdifWriter final {
public:
    /// Select the optional interactive terminal renderer.
    /// @param terminal Terminal for colored output, or null for plain stdout.
    /// @param showTypes Include typed value comments.
    LdifWriter(cterm::TerminalPtr terminal, bool showTypes);

public: // output
    /// Write the entries and search references.
    /// @param result The snapshot to render.
    void write(const ReadResult &result);

private:
    /// Emit an LDIF field with any required base64 encoding.
    /// @param name The field name.
    /// @param value The exact bytes to emit.
    /// @param color The interactive foreground color for the field name.
    void writeField(const text::String &name, const text::String &value, cterm::Foreground color);
    /// Write a complete output line.
    /// @param text The line content.
    /// @param color The interactive foreground color.
    void writeLine(const text::String &text, cterm::Foreground color);
    /// Write the LDIF version header once.
    void writeVersion();

private:
    cterm::TerminalPtr _terminal; ///< Optional color output.
    bool _showTypes;              ///< Whether to show typed interpretations.
    bool _started = false;        ///< Whether the LDIF header has been emitted.
};

}
