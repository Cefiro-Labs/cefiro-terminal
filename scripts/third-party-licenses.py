#!/usr/bin/env python3
"""Write the license notices of every crate linked into the `cefiro-terminal` binary.

Walks `cargo metadata` from the root package through normal (not dev or build)
dependencies for the macOS target, and prints, for each crate, its license
expression, repository and the LICENSE/COPYING/NOTICE files it ships. Crates
that ship no license file (all MIT or Apache-2.0) are covered by the standard
texts printed at the end; the MIT-only ones also get the copyright line that
text asks for, from the crate's `authors`.

Usage: scripts/third-party-licenses.py > THIRD_PARTY_LICENSES.txt

With --manifest-path, --package and --target it does the same for a binary of
another workspace: the gateway VM's agent (see vm/image/build-rootfs.sh).
"""

import argparse
import json
import os
import platform
import re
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


LICENSE_PREFIXES = ("license", "licence", "copying", "notice", "copyright", "unlicense")

# Statically linked into the app, but not a crate (downloaded by build.rs).
EXTRA = """\
================================================================================
libghostty-vt 1.0.2 — MIT
https://github.com/ghostty-org/ghostty

Copyright (c) 2024 Mitchell Hashimoto, Ghostty contributors
(MIT license text below)
"""


def copyright_line(package: dict) -> str:
    """The copyright line of a crate that ships no license file: its `authors`
    without their e-mail addresses, or "the <crate> authors" if it names none."""
    holders = [re.sub(r"\s*<[^>]*>", "", a).strip() for a in package.get("authors") or []]
    holders = [h for h in holders if h]
    return "Copyright (c) " + (", ".join(holders) if holders else f"the {package['name']} authors")


def main() -> None:
    parser = argparse.ArgumentParser(description="Write the license notices of the crates linked into a binary.")
    parser.add_argument("--manifest-path", help="Cargo.toml of the workspace (default: the app's)")
    parser.add_argument("--package", help="the package of the binary (default: the workspace's root package)")
    parser.add_argument("--target", help="target triple (default: TARGET_TRIPLE, or this machine's)")
    args = parser.parse_args()

    command = ["cargo", "metadata", "--format-version", "1", "--locked"]
    command += ["--filter-platform", args.target or _detect_target()]
    if args.manifest_path:
        command += ["--manifest-path", args.manifest_path]
    meta = json.loads(subprocess.check_output(command))
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    if args.package:
        root = next((i for i in meta["workspace_members"] if packages[i]["name"] == args.package), None)
    else:
        root = meta["resolve"]["root"]
    if root is None:
        sys.exit(f"third-party-licenses.py: no package {args.package or 'at the root of the workspace'}")
    binary = packages[root]["name"]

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
    out.write(f"The {binary} binary statically links the following open source components.\n\n")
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
        shipped = False
        for name in sorted(os.listdir(crate_dir)):
            path = os.path.join(crate_dir, name)
            if name.lower().startswith(LICENSE_PREFIXES) and os.path.isfile(path):
                shipped = True
                with open(path, encoding="utf-8", errors="replace") as f:
                    text = f.read().strip()
                # Identical texts (mostly the verbatim Apache-2.0) are printed once.
                key = " ".join(text.split())
                if key in printed:
                    out.write(f"--- {name}: same text as {printed[key]} ---\n\n")
                else:
                    printed[key] = f"{p['name']} {p['version']} ({name})"
                    out.write(f"--- {name} ---\n{text}\n\n")
        # The MIT text must go with its copyright notice, and the standard
        # text at the end names no holder.
        if not shipped and (p.get("license") or "").strip() == "MIT":
            out.write(f"{copyright_line(p)}\n(MIT license text below)\n\n")
    if binary == "cefiro-terminal":
        out.write(EXTRA + "\n")

    here = os.path.dirname(os.path.abspath(__file__))
    out.write("=" * 80 + "\nStandard license texts\n\n")
    texts = os.path.join(here, "license-texts")
    for name in sorted(os.listdir(texts)):
        with open(os.path.join(texts, name), encoding="utf-8") as f:
            out.write(f"--- {name} ---\n{f.read().rstrip()}\n\n")


if __name__ == "__main__":
    main()
