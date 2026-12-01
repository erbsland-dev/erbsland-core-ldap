# Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
# SPDX-License-Identifier: Apache-2.0

import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
# Local setup records the selected Core checkout. CI supplies its plugins through PYTHONPATH.
plugin_path = root / ".venv/erbsland-sphinx.path"
if plugin_path.is_file():
    sys.path.insert(0, plugin_path.read_text(encoding="utf-8").strip())

project = "Erbsland Core LDAP"
release = "1.0.0"
author = "Tobias Erbsland"
extensions = ["breathe", "erbsland_breathe", "erbsland_badges", "erbsland_doxygen"]
html_theme = "sphinx_rtd_theme"
breathe_default_project = "erbsland-core-ldap"
breathe_projects = {breathe_default_project: root / "_build/breathe/doxygen" / breathe_default_project / "xml"}
erbsland_doc_tool = "erbsland-ldap-tool"
from erbsland_doxygen import default_config_options

breathe_doxygen_config_options = default_config_options(root / "_doxygen_input")
