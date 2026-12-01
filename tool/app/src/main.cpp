// Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
// SPDX-License-Identifier: Apache-2.0

#include <tool/anti_patterns/AntiPatternsTool.hpp>
#include <tool/cleanup/CodeCleanupTool.hpp>
#include <tool/doc/ApiGuidelinesTool.hpp>
#include <tool/doc/ApiTestStatusTool.hpp>
#include <tool/doc/BuildDocTool.hpp>
#include <tool/doc/PreprocessSourcesTool.hpp>
#include <tool/doc/ProcessRstTool.hpp>
#include <tool/doc/UpdateReferenceTool.hpp>
#include <tool/elcl_format/ElclFormatTool.hpp>
#include <tool/frame/ToolApplication.hpp>
#include <tool/github_workflows/GitHubWorkflowsTool.hpp>
#include <tool/headers/PublicHeadersTool.hpp>
#include <tool/pre_commit/PreCommitTool.hpp>
#include <tool/security_hashes/SecurityHashesTool.hpp>

/// Main method.
/// Registers built-in commands and runs the LDAP maintenance application.
auto main(const int argc, char *argv[]) -> int {
    using namespace el::text::literals;
    auto app = tool::frame::ToolApplication{
        argc,
        argv,
        {"Erbsland LDAP"_el, "erbsland-core-ldap"_el, "erbsland-ldap-tool"_el, "tool/conf/erbsland-ldap-tool.elcl"_el}};
    app.registerTool<tool::elcl_format::ElclFormatTool>();
    app.registerTool<tool::doc::PreprocessSourcesTool>();
    app.registerTool<tool::doc::ProcessRstTool>();
    app.registerTool<tool::doc::BuildDocTool>();
    app.registerTool<tool::github_workflows::GitHubWorkflowsTool>();
    app.registerPreCommitTask<tool::headers::PublicHeadersTool>();
    app.registerPreCommitTask<tool::cleanup::CodeCleanupTool>();
    app.registerPreCommitTask<tool::anti_patterns::AntiPatternsTool>();
    app.registerPreCommitTask<tool::doc::ApiGuidelinesTool>();
    app.registerPreCommitTask<tool::doc::ApiTestStatusTool>();
    app.registerPreCommitTask<tool::doc::UpdateReferenceTool>();
    app.registerPreCommitTask<tool::security_hashes::SecurityHashesTool>();
    app.registerTool<tool::pre_commit::PreCommitTool>();
    return app.run();
}
