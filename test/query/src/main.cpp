// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0
#include "QueryApplication.hpp"

/// Run the standalone LDAP test tool.
auto main(const int argc, char *argv[]) -> int {
    auto app = erbsland::ldap::query::QueryApplication{argc, argv};
    return app.run();
}
