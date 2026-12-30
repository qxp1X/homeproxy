#!/usr/bin/env python3
"""Write or verify THIRD-PARTY-LICENSES.txt, the notices shipped with every package.

Usage: scripts/third-party-licenses.py [--check]

The list is built from the locked dependencies of both release targets, so run
`cargo fetch --locked` first. Build-time-only crates are left out; procedural
macros stay in, which lists slightly more than what ends up in the binaries.
Components without a licence file of their own, npm packages and the installer
runtime use the upstream texts stored in packaging/licenses/.
"""
import difflib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "THIRD-PARTY-LICENSES.txt"
TEXTS = ROOT / "packaging/licenses"
TARGETS = ("x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc")
LICENSE_FILE = re.compile(r"(licen[cs]e|copying|notice|unlicense)", re.I)
RULE = "=" * 78

# Crates published without a licence file: upstream text kept in this repository.
VENDORED = {
    "alloc-stdlib": "crate:alloc-no-stdlib",  # same upstream repository
    "dlopen2": "dlopen2.txt",
    "dlopen2_derive": "dlopen2.txt",
    "libappindicator-sys": "LICENSE",  # Apache-2.0 option of the dual licence
    "selectors": "mpl-2.0.txt",
    "webview2-com": "webview2-rs.txt",
    "webview2-com-macros": "webview2-rs.txt",
    "webview2-com-sys": "webview2-rs.txt",
}


def cargo(*args):
    return subprocess.run(["cargo", *args, "--locked", "--offline"], cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True).stdout


def read(path):
    text = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    text = "\n".join(line.rstrip() for line in text.split("\n")).strip("\n")
    # The public export refuses private mailbox addresses; keep every name and
    # year, but write contact addresses in upstream notices with "(at)".
    return re.sub(r"(?<=[\w.+-])@(?=[\w-]+\.[a-z])", " (at) ", text)


def vendored(name):
    return read(ROOT / "LICENSE" if name == "LICENSE" else TEXTS / name)


def crate_texts(package, by_name):
    name, folder = package["name"], Path(package["manifest_path"]).parent
    files = sorted(path for path in folder.iterdir() if path.is_file() and LICENSE_FILE.search(path.name) and path.suffix not in {".rs", ".spdx"})
    if not files:
        source = VENDORED.get(name)
        if source is None:
            raise SystemExit(f"{name}: no licence file; add its upstream text to packaging/licenses/ and VENDORED")
        if source.startswith("crate:"):
            return crate_texts(by_name[source.removeprefix("crate:")], by_name)
        return [vendored(source)]
    expression = package["license"] or ""
    mit = [path for path in files if re.search(r"mit", path.name, re.I)]
    # With a free choice take MIT; "AND" expressions need every text.
    if mit and "AND" not in expression:
        files = mit + [path for path in files if path.name.upper().startswith("NOTICE")]
    return [read(path) for path in files]


def components():
    packages = json.loads(cargo("metadata", "--format-version", "1"))["packages"]
    by_id = {(p["name"], p["version"]): p for p in packages}
    by_name = {p["name"]: p for p in packages}
    used = {}
    for target in TARGETS:
        tree = cargo("tree", "--workspace", "-e", "normal", "--target", target, "--prefix", "none", "-f", "{p}")
        for line in filter(None, tree.splitlines()):
            name, version = line.split()[:2]
            used.setdefault((name, version.removeprefix("v")), set()).add(target)
    for key in sorted(used):
        package = by_id[key]
        if package["source"] is None:
            continue
        if not package["license"]:
            raise SystemExit(f"{key[0]}: no licence expression")
        yield f"{key[0]} {key[1]}", package["license"], package["repository"] or f"https://crates.io/crates/{key[0]}", crate_texts(package, by_name)

    npm = json.loads((ROOT / "package-lock.json").read_text())["packages"]
    known = {"@tauri-apps/api": ("Apache-2.0 OR MIT", "https://github.com/tauri-apps/tauri", "LICENSE"),
             "qrcode-generator": ("MIT", "https://github.com/kazuhikoarase/qrcode-generator", "qrcode-generator.txt")}
    runtime = {path.removeprefix("node_modules/"): entry["version"] for path, entry in npm.items() if path and not entry.get("dev")}
    if set(runtime) != set(known):
        raise SystemExit(f"npm runtime dependencies changed: {sorted(set(runtime) ^ set(known))}")
    for name, version in sorted(runtime.items()):
        expression, url, text = known[name]
        yield f"{name} {version} (npm)", expression, url, [vendored(text)]
    yield "Rust standard library", "MIT OR Apache-2.0", "https://github.com/rust-lang/rust", [vendored("rust.txt")]
    yield "Vite module preload helper", "MIT", "https://github.com/vitejs/vite", [vendored("vite.txt")]
    yield "Microsoft Edge WebView2 SDK loader (Windows)", "BSD-3-Clause", "https://www.nuget.org/packages/Microsoft.Web.WebView2", [vendored("webview2-sdk.txt")]
    yield "NSIS installer runtime and plug-ins (Windows installer)", "Zlib AND bzip2-1.0.6 AND CPL-1.0", "https://nsis.sourceforge.io", [vendored("nsis.txt")]
    yield "nsis-tauri-utils (Windows installer)", "Apache-2.0 OR MIT", "https://github.com/tauri-apps/nsis-tauri-utils", [vendored("nsis-tauri-utils.txt")]


def render():
    items = list(components())
    texts = {}
    for name, _, _, parts in items:
        for part in parts:
            # Group identical texts regardless of line wrapping.
            texts.setdefault(re.sub(r"\s+", " ", part).strip().lower(), (part, []))[1].append(name)
    lines = [
        "HomeProxy: third-party components",
        "",
        "HomeProxy itself is licensed under the Apache License 2.0 (see LICENSE and NOTICE).",
        "The packages also contain the components below under their own licences. Where a",
        "component offers a choice, HomeProxy uses it under the text reproduced here.",
        "Source code of every component, including those under MPL-2.0, is available at",
        "the listed address; HomeProxy uses them unmodified. On Ubuntu, GTK, WebKitGTK and",
        "other system libraries are linked dynamically and are not part of the packages.",
        "",
        "Texts are reproduced as published, except that e-mail addresses use \"(at)\".",
        "Generated by scripts/third-party-licenses.py; do not edit.",
        "",
        RULE,
        "Components",
        RULE,
        "",
    ]
    lines += [f"{name}\n    {expression}\n    {url}" for name, expression, url, _ in items]
    for text, names in sorted(texts.values(), key=lambda entry: entry[1][0].lower()):
        lines += ["", RULE, "Applies to: " + ", ".join(dict.fromkeys(names)), RULE, "", text]
    return "\n".join(lines) + "\n"


def main():
    if sys.argv[1:] not in ([], ["--check"]):
        raise SystemExit(__doc__)
    content = render()
    if sys.argv[1:]:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current != content:
            diff = difflib.unified_diff(current.splitlines(), content.splitlines(), "committed", "expected", n=0, lineterm="")
            print("\n".join(list(diff)[:20]), file=sys.stderr)
            raise SystemExit("THIRD-PARTY-LICENSES.txt is out of date; run scripts/third-party-licenses.py")
        print("PASS third-party licences match the locked dependencies")
    else:
        OUTPUT.write_text(content, encoding="utf-8")
        print(f"{OUTPUT.name}: {content.count(chr(10))} lines")


main()
