#!/usr/bin/env python3
"""Write the license notices of every crate linked into the `cefiro-terminal` binary.

Walks `cargo metadata` from the root package through normal (not dev or build)
dependencies for the macOS target, and prints, for each crate, its license
expression, repository and the LICENSE/COPYING/NOTICE files it ships. Crates
that ship no license file (all MIT or Apache-2.0) are covered by the standard
texts printed at the end.

Usage: scripts/third-party-licenses.py > THIRD_PARTY_LICENSES.txt
"""

import json
import os
import platform
import subprocess
import sys


def _detect_target() -> str:
    if env := os.environ.get("TARGET_TRIPLE"):
        return env
    try:
        out = subprocess.check_output(["rustc", "-vV"], text=True)
        for line in out.splitlines():
            if line.startswith("host: "):
                return line.removeprefix("host: ").strip()
    except (OSError, subprocess.CalledProcessError):
        pass
    machine = platform.machine()
    return "x86_64-apple-darwin" if machine == "x86_64" else "aarch64-apple-darwin"


TARGET = _detect_target()
LICENSE_PREFIXES = ("license", "licence", "copying", "notice", "copyright", "unlicense")

# Statically linked, but not a crate (downloaded by build.rs), or a crate that
# keeps its copyright notice in its source.
EXTRA = """\
================================================================================
libghostty-vt 1.0.2 — MIT
https://github.com/ghostty-org/ghostty

Copyright (c) 2024 Mitchell Hashimoto, Ghostty contributors
(MIT license text below)

================================================================================
qrcodegen — MIT (its notice is in its source code, not in a file)
https://www.nayuki.io/page/qr-code-generator-library

Copyright (c) Project Nayuki
(MIT license text below)
"""


def main() -> None:
    meta = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", TARGET]
        )
    )
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = meta["resolve"]["root"]

    seen, stack = set(), [root]
    while stack:
        node = nodes[stack.pop()]
        for dep in node["deps"]:
            if any(k["kind"] is None for k in dep["dep_kinds"]) and dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                stack.append(dep["pkg"])

    out = sys.stdout
    printed = {}
    out.write("Cefiro Terminal — third-party software\n\n")
    out.write("The cefiro-terminal binary statically links the following open source components.\n\n")
    for pid in sorted(seen, key=lambda i: (packages[i]["name"], packages[i]["version"])):
        p = packages[pid]
        if p["name"] in ("cefiro-terminal", "cefiro-terminal-vmm", "cefiro-terminal-vm-proto"):
            continue
        out.write("=" * 80 + "\n")
        out.write(f"{p['name']} {p['version']} — {p.get('license') or 'see files below'}\n")
        if p.get("repository"):
            out.write(p["repository"] + "\n")
        out.write("\n")
        crate_dir = os.path.dirname(p["manifest_path"])
        for name in sorted(os.listdir(crate_dir)):
            path = os.path.join(crate_dir, name)
            if name.lower().startswith(LICENSE_PREFIXES) and os.path.isfile(path):
                with open(path, encoding="utf-8", errors="replace") as f:
                    text = f.read().strip()
                # Identical texts (mostly the verbatim Apache-2.0) are printed once.
                key = " ".join(text.split())
                if key in printed:
                    out.write(f"--- {name}: same text as {printed[key]} ---\n\n")
                else:
                    printed[key] = f"{p['name']} {p['version']} ({name})"
                    out.write(f"--- {name} ---\n{text}\n\n")
    out.write(EXTRA + "\n")

    here = os.path.dirname(os.path.abspath(__file__))
    out.write("=" * 80 + "\nStandard license texts\n\n")
    texts = os.path.join(here, "license-texts")
    for name in sorted(os.listdir(texts)):
        with open(os.path.join(texts, name), encoding="utf-8") as f:
            out.write(f"--- {name} ---\n{f.read().rstrip()}\n\n")


if __name__ == "__main__":
    main()
