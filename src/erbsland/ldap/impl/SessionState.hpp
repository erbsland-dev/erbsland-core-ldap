// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "SessionState_fwd.hpp"

#include "../ConnectionOptions.hpp"
#include "../RequestPtr.hpp"
#include "../SessionPtr.hpp"

#include <erbsland/ByteBlockEditor.hpp>
#include <erbsland/ByteIndex.hpp>
#include <erbsland/Connection.hpp>
#include <erbsland/Map.hpp>

#include <cstdint>
#include <deque>

namespace erbsland::ldap::impl {

/// Own connection state, encoded output, and active LDAP reads.
/// @tested{SessionTest}
struct SessionState {
    /// Track startup, readiness, and termination of the LDAP session.
    enum class Phase : uint8_t {
        Inactive,      ///< Created without network I/O.
        Connecting,    ///< Establishing transport.
        Connected,     ///< Transport established, startup callbacks pending.
        Binding,       ///< Simple bind submitted.
        Authenticated, ///< Bind succeeded, startup callbacks pending.
        Ready,         ///< Reads may be sent.
        Terminal,      ///< Terminal outcome selected.
    };
    /// Create inactive connection state.
    /// @param options The settings retained for this connection.
    explicit SessionState(ConnectionOptions options);

    /// Allocate a positive message ID that is not pending.
    /// @return The message ID.
    [[nodiscard]] auto allocateId() -> std::int32_t;

    ConnectionOptions options;                   ///< Session configuration.
    Phase phase = Phase::Inactive;               ///< Current state.
    SessionPtr activeSession;                    ///< Session retained between connect and final delivery.
    network::ConnectionPtr connection;           ///< Core transport.
    mem::ByteBlockEditor input;                  ///< Incomplete messages and bytes awaiting dispatch.
    std::deque<mem::ByteBlock> output;           ///< Encoded messages in submission order.
    unit::ByteIndex outputOffset;                ///< Already accepted prefix of the first message.
    util::Map<std::int32_t, RequestPtr> pending; ///< Submitted reads without a terminal outcome.
    std::int64_t nextId = 1;                     ///< Next candidate message ID.
    std::int32_t bindId = 0;                     ///< Outstanding simple bind ID.
    bool waitForTransport = false;               ///< Graceful local closure is in progress.
};

}
