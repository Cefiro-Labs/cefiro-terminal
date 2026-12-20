#!/usr/bin/env python3
"""Write the license notices of everything a Go binary links.

Cefiro Terminal bundles gvproxy (gvisor-tap-vsock), a Go program that statically links
other Go modules and the Go standard library and runtime. This reads what the
Go linker embeds in the binary (from every architecture of a universal
Mach-O): the module list (what `go version -m` prints) and the paths of the
source files whose code is linked in. Then it:

- downloads each module from proxy.golang.org and checks it against the Go
  checksum database (sum.golang.org), and the Go source release of the
  binary's Go version from go.dev, checked against its published SHA-256;
- prints every LICENSE/COPYING/NOTICE/PATENTS file of each module and Go's,
  with where to get each module's source;
- prints the license notices found inside the linked source files themselves
  (code that a module took from elsewhere under its own license, such as
  logrus' alt_exit.go or the fdlibm math in the Go standard library).

It needs no Go toolchain. A module without any license file fails the run, so
a new dependency can never go out uncovered. Downloads are cached and checked
again on every run (default ~/Library/Caches/Cefiro Terminal/go-licenses, or
$GO_LICENSES_CACHE), so later runs work offline.

Usage: scripts/go-licenses.py [--allow-unversioned-main] BINARY > THIRD_PARTY_LICENSES.txt

--allow-unversioned-main accepts a binary whose own module has no released
version (a local or distribution build, such as Homebrew's podman gvproxy):
its dependencies and the Go runtime are still covered, but not the main module.
"""

import base64
import hashlib
import http.client
import io
import json
import os
import re
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile

PROXY = "https://proxy.golang.org"
SUMDB = "https://sum.golang.org"
GO_DL = "https://go.dev/dl"
MAGIC = b"\xff Go buildinf:"
LICENSE_NAME = re.compile(
    r"^([a-z0-9]+[-_])?(licen[cs]e|copying|notice|patents|unlicen[cs]e|copyright)[0-9]*([-_.][a-z0-9._-]*)?$", re.I
)
CODE_EXT = (".go", ".s", ".c", ".h", ".py", ".sh", ".json", ".yaml", ".yml", ".html", ".tmpl", ".proto")
# A comment that carries license terms of its own, not a pointer to the module's LICENSE file.
GRANT = re.compile(
    r"permission is hereby granted|permission to use, copy, modify|freely granted|"
    r"redistribution and use in source and binary forms|provided that this notice is preserved|"
    r"the software is provided \"?as is",
    re.I,
)
# Paths of linked source files, as stored (NUL-terminated) in the binary's pclntab.
SOURCE_PATH = re.compile(rb"[\x21-\x7e]+\.(?:go|s)(?=\x00)")


def fail(msg: str) -> None:
    sys.exit(f"go-licenses: {msg}")


def cache_dir() -> str:
    default = os.path.join(os.path.expanduser("~"), "Library", "Caches", "Cefiro Terminal", "go-licenses")
    return os.environ.get("GO_LICENSES_CACHE", default)


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "cefiro-terminal-go-licenses"})
    error: Exception = Exception("no attempt")
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
                length = resp.headers.get("Content-Length")
                if length is not None and int(length) != len(data):
                    raise http.client.IncompleteRead(data, int(length) - len(data))
                return data
        except urllib.error.HTTPError as err:
            if err.code < 500 and err.code != 429:
                fail(f"{url}: HTTP {err.code}")
            error = err
        except (OSError, http.client.HTTPException) as err:
            error = err
        if attempt < 3:
            time.sleep(2**attempt)
    fail(f"{url}: {error}")
    return b""


def _confined_cache_path(rel: str) -> str:
    if not rel or rel.startswith(("/", "\\")) or "\0" in rel or "\\" in rel:
        fail(f"unsafe cache path: {rel!r}")
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        fail(f"unsafe cache path: {rel!r}")
    base = os.path.realpath(cache_dir())
    target = os.path.realpath(os.path.join(base, *parts))
    if os.path.commonpath([base, target]) != base or target == base:
        fail(f"cache path escapes cache directory: {rel!r}")
    return target


def _validate_mod_part(value: str, label: str) -> None:
    if not value or value.startswith("/") or "\\" in value or "\0" in value or any(c.isspace() for c in value):
        fail(f"invalid Go {label}: {value!r}")
    if any(seg in ("", ".", "..") for seg in value.split("/")):
        fail(f"invalid Go {label}: {value!r}")


def cached(rel: str, url: str, check=None) -> bytes:
    """The body of url, kept under rel in the cache. check(data) raises ValueError
    when the data is wrong: a bad cached copy is fetched again, a bad download fails."""
    path = _confined_cache_path(rel)
    if os.path.isfile(path):
        with open(path, "rb") as f:
            data = f.read()
        try:
            if check:
                check(data)
            return data
        except ValueError:
            os.remove(path)
    data = fetch(url)
    if check:
        try:
            check(data)
        except ValueError as err:
            fail(f"{url}: {err}")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".part", "wb") as f:
        f.write(data)
    os.replace(path + ".part", path)
    return data


def uvarint(data: bytes, pos: int) -> tuple:
    value = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return value, pos


def build_infos(binary: bytes) -> list:
    """(Go version, module info) of each Go binary inside (one per Mach-O slice)."""
    infos = []
    start = binary.find(MAGIC)
    while start != -1:
        # Go aligns the build info to 16 bytes, and Mach-O slices start page-aligned.
        if start % 16 == 0:
            flags = binary[start + 15]
            if not flags & 2:
                fail("binary built with Go older than 1.18 (pointer-based build info is not supported)")
            pos = start + 32
            size, pos = uvarint(binary, pos)
            version = binary[pos : pos + size].decode()
            pos += size
            size, pos = uvarint(binary, pos)
            mod = binary[pos : pos + size]
            # The module info is wrapped in two 16-byte sentinels.
            if len(mod) >= 33 and mod[-17] == ord("\n"):
                mod = mod[16:-16]
            infos.append((version, mod.decode()))
        start = binary.find(MAGIC, start + 1)
    if not infos:
        fail("no Go build info found in the binary")
    return infos


def modules(modinfo: str) -> list:
    """[path, version, h1 sum or ""] of the main module and every dependency, after replacements."""
    mods = []
    for line in modinfo.splitlines():
        fields = line.split("\t") + ["", "", ""]
        if fields[0] in ("mod", "dep"):
            mods.append([fields[1], fields[2], fields[3]])
        elif fields[0] == "=>":
            if not fields[2]:
                fail(f"{mods[-1][0]} is replaced by a local directory ({fields[1]}): its source cannot be fetched")
            mods[-1] = [fields[1], fields[2], fields[3]]
    return mods


def escape(text: str) -> str:
    """Module path/version escaping of the Go module proxy: uppercase becomes !lowercase."""
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), text)


def hash1(archive: zipfile.ZipFile) -> str:
    """Go's dirhash.Hash1 of a module zip: the `h1:` checksum go.sum and sum.golang.org record."""
    summary = hashlib.sha256()
    for name in sorted(n for n in archive.namelist() if not n.endswith("/")):
        if "\n" in name:
            raise ValueError(f"file name with a newline in module zip: {name!r}")
        digest = hashlib.sha256(archive.read(name)).hexdigest()
        summary.update(f"{digest}  {name}\n".encode())
    return "h1:" + base64.b64encode(summary.digest()).decode()


def sumdb_hash(path: str, version: str) -> str:
    _validate_mod_part(path, "module path")
    _validate_mod_part(version, "module version")

    def find(data: bytes) -> str:
        for line in data.decode(errors="replace").splitlines():
            fields = line.split()
            if len(fields) == 3 and fields[0] == path and fields[1] == version and fields[2].startswith("h1:"):
                return fields[2]
        raise ValueError(f"no checksum for {path}@{version}")

    key = f"{escape(path)}@{escape(version)}"
    return find(cached(f"sumdb/{key}", f"{SUMDB}/lookup/{key}", find))


def module_zip(path: str, version: str, recorded: str) -> zipfile.ZipFile:
    _validate_mod_part(path, "module path")
    _validate_mod_part(version, "module version")
    expected = sumdb_hash(path, version)
    if recorded and recorded != expected:
        fail(f"checksum mismatch for {path}@{version}: binary {recorded}, sum.golang.org {expected}")

    def check(data: bytes) -> None:
        try:
            got = hash1(zipfile.ZipFile(io.BytesIO(data)))
        except (zipfile.BadZipFile, KeyError, EOFError, OSError, RuntimeError) as err:
            raise ValueError(f"not a valid module zip ({err})") from err
        if got != expected:
            raise ValueError(f"checksum mismatch: zip {got}, sum.golang.org {expected}")

    key = f"{escape(path)}/@v/{escape(version)}.zip"
    return zipfile.ZipFile(io.BytesIO(cached(f"proxy/{key}", f"{PROXY}/{key}", check)))


def go_source(version: str) -> dict:
    """{path under go/: bytes} of the license files and .go/.s sources of a Go release."""
    name = f"{version}.src.tar.gz"

    def sha256_of_release(data: bytes) -> str:
        for release in json.loads(data):
            for f in release.get("files", []):
                if f.get("filename") == name and f.get("kind") == "source":
                    return f["sha256"]
        raise ValueError(f"no {name} listed")

    def listing_check(data: bytes) -> None:
        try:
            sha256_of_release(data)
        except (json.JSONDecodeError, KeyError, TypeError) as err:
            raise ValueError(f"bad release listing ({err})") from err

    listing = cached(f"go/{version}/releases.json", f"{GO_DL}/?mode=json&include=all", listing_check)
    expected = sha256_of_release(listing)

    def check(data: bytes) -> None:
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"SHA-256 mismatch for {name}")

    archive = cached(f"go/{version}/{name}", f"{GO_DL}/{name}", check)
    files = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar:
            if not member.isfile():
                continue
            rel = member.name[len("go/") :] if member.name.startswith("go/") else member.name
            if rel in ("LICENSE", "PATENTS") or (rel.startswith("src/") and rel.endswith((".go", ".s"))):
                files[rel] = tar.extractfile(member).read()
    return files


def license_files(archive: zipfile.ZipFile, prefix: str) -> list:
    files = []
    for name in sorted(archive.namelist()):
        rel = name[len(prefix) :]
        base = rel.rsplit("/", 1)[-1]
        in_licenses_dir = rel.split("/")[0].lower() == "licenses" and rel.count("/") == 1
        if (
            name.endswith("/")
            or "/testdata/" in f"/{rel}"
            or not (LICENSE_NAME.match(base) or in_licenses_dir)
            or base.lower().endswith(CODE_EXT)
        ):
            continue
        files.append((rel, archive.read(name).decode("utf-8", errors="replace").strip()))
    return files


def comment_notices(source: bytes) -> list:
    """The comment blocks of a Go/assembly file that carry license terms of their own."""
    blocks, current, in_block = [], [], False
    for line in source.decode("utf-8", errors="replace").splitlines():
        text = line.strip()
        if in_block:
            end = text.find("*/")
            current.append(text if end == -1 else text[:end])
            if end != -1:
                in_block = False
                blocks.append(current)
                current = []
            continue
        if text.startswith("//"):
            current.append(text[2:].removeprefix(" "))
            continue
        if current:
            blocks.append(current)
            current = []
        if text.startswith("/*"):
            body = text[2:]
            if "*/" in body:
                blocks.append([body[: body.find("*/")]])
            else:
                current, in_block = [body], True
    if current:
        blocks.append(current)
    notices = []
    for block in blocks:
        text = "\n".join(re.sub(r"^\s*\* ?", "", line) for line in block).strip()
        if GRANT.search(text):
            notices.append(text)
    return notices


def main() -> None:
    args = sys.argv[1:]
    allow_unversioned_main = "--allow-unversioned-main" in args
    args = [a for a in args if a != "--allow-unversioned-main"]
    if len(args) != 1:
        fail("usage: go-licenses.py [--allow-unversioned-main] BINARY")
    with open(args[0], "rb") as f:
        binary = f.read()
    infos = build_infos(binary)
    linked = sorted({m.group().decode() for m in SOURCE_PATH.finditer(binary)})

    go_versions = sorted({version.split()[0] for version, _ in infos})
    found: dict = {}
    main_modules = set()
    unversioned_main = []
    for _, modinfo in infos:
        mods = modules(modinfo)
        main_path, main_version, _ = mods[0]
        main_modules.add(main_path)
        for i, (path, version, recorded) in enumerate(mods):
            if version in ("", "(devel)") or "+dirty" in version:
                if i == 0 and allow_unversioned_main:
                    unversioned_main.append(f"{path} {version or '(none)'}")
                    continue
                fail(f"{path} has no released version ({version or 'none'}): its source cannot be fetched")
            found.setdefault((path, version), recorded)
    for go in go_versions:
        if not re.fullmatch(r"go1\.\d+(\.\d+)?((rc|beta)\d+)?", go):
            fail(f"binary built with an unreleased Go ({go}): its source cannot be fetched")

    # Where each linked file can be found: by every path suffix a build can leave
    # (vendor/<module>/<file>, <module>@<version>/<file>, <GOROOT>/src/<file>,
    # <checkout of the main module>/<file>).
    sources: dict = {}

    def index(key: str, owner: str, rel: str, data) -> None:
        sources.setdefault(key, []).append((owner, rel, data))

    archives = {}
    for (path, version), recorded in sorted(found.items()):
        archive = module_zip(path, version, recorded)
        archives[(path, version)] = archive
        prefix = f"{path}@{version}/"
        owner = f"{path} {version}"
        for name in archive.namelist():
            if name.endswith((".go", ".s")):
                rel = name[len(prefix) :]
                reader = (lambda a, n: lambda: a.read(n))(archive, name)
                index(f"{path}/{rel}", owner, rel, reader)
                index(f"{escape(path)}@{escape(version)}/{rel}", owner, rel, reader)
                if path in main_modules:
                    index(rel, owner, rel, reader)
    go_files = {}
    for go in go_versions:
        go_files[go] = go_source(go)
        for rel, data in go_files[go].items():
            if rel.startswith("src/"):
                index(rel, f"Go {go}", rel, (lambda d: lambda: d)(data))
                index(rel[len("src/") :], f"Go {go}", rel, (lambda d: lambda: d)(data))

    embedded: dict = {}
    unknown = []
    for path in linked:
        parts = path.split("/")
        for i in range(len(parts)):
            hits = sources.get("/".join(parts[i:]))
            if hits:
                for owner, rel, reader in hits:
                    for notice in comment_notices(reader()):
                        embedded.setdefault(owner, {}).setdefault(notice, set()).add(rel)
                break
        else:
            # Bare names are other strings that happen to end in .go/.s; a
            # linked file always has a directory.
            if "/" in path:
                unknown.append(path)
    if unknown:
        if not unversioned_main:
            fail("linked source files not found in any module or in Go: " + ", ".join(unknown[:20]))
        # Without the main module's source, its own files cannot be told apart.
        print(f"go-licenses: {len(unknown)} linked files not checked for notices", file=sys.stderr)

    out = io.StringIO()
    printed: dict = {}

    def write_text(owner: str, name: str, text: str) -> None:
        # Identical texts (the Apache-2.0, Go's BSD license…) are printed once.
        key = " ".join(text.split())
        if key in printed:
            out.write(f"--- {name}: same text as {printed[key]} ---\n\n")
        else:
            printed[key] = f"{owner} ({name})"
            out.write(f"--- {name} ---\n{text}\n\n")

    def write_embedded(owner: str) -> None:
        for notice, files in sorted(embedded.get(owner, {}).items(), key=lambda kv: sorted(kv[1])):
            write_text(owner, "notice in " + ", ".join(sorted(files)), notice)

    first = infos[0][1].splitlines()
    main_line = next((line.split("\t") for line in first if line.startswith("mod\t")), ["", "?", ""])
    out.write(f"{os.path.basename(args[0])} ({main_line[1]} {main_line[2]}) — third-party software\n\n")
    out.write("This Go program statically links the following modules and the Go standard library\n")
    out.write("and runtime. Each module's complete source is at the proxy.golang.org URL listed with\n")
    out.write("it. Notices found inside linked source files are listed after each license.\n\n")
    for name in unversioned_main:
        out.write(f"Not covered here: the program's own module, {name}, a build without a released version.\n\n")

    missing = []
    for (path, version), archive in sorted(archives.items()):
        texts = license_files(archive, f"{path}@{version}/")
        if not texts:
            missing.append(f"{path}@{version}")
            continue
        out.write("=" * 80 + "\n")
        out.write(f"{path} {version}\n{PROXY}/{escape(path)}/@v/{escape(version)}.zip\n\n")
        for rel, text in texts:
            write_text(f"{path} {version}", rel, text)
        write_embedded(f"{path} {version}")
    if missing:
        fail("modules without a license file: " + ", ".join(missing))

    for go in go_versions:
        out.write("=" * 80 + "\n")
        out.write(f"Go standard library and runtime {go}\n{GO_DL}/{go}.src.tar.gz\n\n")
        for name in ("LICENSE", "PATENTS"):
            write_text(f"Go {go}", name, go_files[go][name].decode().strip())
        write_embedded(f"Go {go}")

    sys.stdout.write(out.getvalue())


if __name__ == "__main__":
    main()
