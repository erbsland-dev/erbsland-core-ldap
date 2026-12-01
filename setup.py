#!/usr/bin/env python3
# Copyright (c) 2026 Tobias Erbsland - https://erbsland.dev
# SPDX-License-Identifier: Apache-2.0

"""Prepare the LDAP development checkout using the selected Core release's shared setup helper."""

import re
import subprocess
import sys
import tempfile
from pathlib import Path

CORE_URL = "https://github.com/erbsland-dev/erbsland-core.git"


def select_core(root: Path, repository: str = CORE_URL) -> Path:
    """Prefer the sibling checkout, reusing or creating the local release clone as needed."""
    local = root / "test/erbsland-core"
    for candidate in (root.parent / "erbsland-core", local):
        if (candidate / "CMakeLists.txt").is_file():
            return candidate
    if local.exists():
        raise RuntimeError(f"Expected a Core checkout at {local}.")
    listing = subprocess.check_output(["git", "ls-remote", "--tags", "--refs", repository], text=True)
    tags = re.findall(r"^[0-9a-f]+\s+refs/tags/(v(\d+)\.(\d+)\.(\d+))$", listing, re.MULTILINE)
    if not tags:
        raise RuntimeError(f"No release tags found in {repository}.")
    tag = max(tags, key=lambda entry: tuple(map(int, entry[1:])))[0]
    local.parent.mkdir(parents=True, exist_ok=True)
    print(f"Cloning Erbsland Core {tag} into {local}", flush=True)
    with tempfile.TemporaryDirectory(dir=local.parent) as temporary:
        checkout = Path(temporary) / "core"
        subprocess.run(["git", "clone", "--depth", "1", "--branch", tag, repository, str(checkout)], check=True)
        checkout.rename(local)
    return local


def setup(root: Path) -> None:
    """Prepare documentation dependencies, configure Debug, and install the Release tool."""
    core = select_core(root)
    sys.path.insert(0, str(core / "tool/python"))
    from erbsland_setup import prepare_development

    prepare_development(
        root,
        "erbsland-ldap-tool",
        [str(core / "doc/requirements-doc.txt")],
        ["test/erbsland-unittest"],
        ["-DERBSLAND_LDAP_ENABLE_TOOLS=ON", "-DERBSLAND_LDAP_ENABLE_TESTS=OFF"],
    )
    (root / ".venv/erbsland-sphinx.path").write_text(str(core / "doc/_ext") + "\n", encoding="utf-8")


if __name__ == "__main__":
    try:
        setup(Path(__file__).resolve().parent)
    except (RuntimeError, OSError, ImportError, subprocess.CalledProcessError) as error:
        sys.exit(f"Setup failed: {error}")
