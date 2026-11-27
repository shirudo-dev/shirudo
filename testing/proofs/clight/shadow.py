# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

"""Check a source tree against Clight exports and replay current proofs."""

import argparse
import fcntl
from functools import cache
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from time import monotonic


CLIGHT = Path(__file__).resolve().parent
MODELS = CLIGHT.parent / "lean4"
SOURCE_FILE = re.compile(r'(?m)^(  def source_file : String := )"([^"]+)"$')
IMPORT = re.compile(r"(?m)^[ \t]*(?:(?:public|private|meta)[ \t]+)*import[ \t]+([\w.]+)")


def run(*args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True)


def write_if_changed(path, text):
    if not path.exists() or path.read_text() != text:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def normalize_export(text):
    text = SOURCE_FILE.sub(r'\1"<source>"', text)
    return re.sub(r"[ \t]+$", "", text, flags=re.M)


def check_exports(source, exporter, work):
    run(sys.executable, CLIGHT / "extract.py", source, cwd=work)
    hashes = dict((name, digest) for digest, name in
                  (line.split() for line in (CLIGHT / "sources.sha256").read_text().splitlines()))
    exports = {}
    for path in sorted((CLIGHT / "generated").glob("*.lean")):
        text = path.read_text()
        name = Path(SOURCE_FILE.search(text)[2]).name
        if name in exports:
            raise ValueError(f"duplicate Clight export for {name}")
        exports[name] = (path.stem, text)
    if set(hashes) != set(exports) or set(hashes) != {p.name for p in work.glob("*.c")}:
        raise ValueError("source slices, checksums and Clight exports must cover the same files")

    current = []
    stale = set()
    for name, digest in hashes.items():
        if hashlib.sha256((work / name).read_bytes()).hexdigest() == digest:
            current.append(name)
        else:
            print(f"stale slice: {name}", flush=True)
            stale.add(exports[name][0])

    for name in current:
        # Each translation unit needs the exporter's initial identifier state.
        run(exporter, "-normalize", "-lean", name, cwd=work)
        module, checked = exports[name]
        fresh = (work / Path(name).with_suffix(".lean")).read_text()
        # The same exporter records the source path used to invoke it.
        checked = "".join(checked.splitlines(keepends=True)[3:])
        if normalize_export(fresh) != normalize_export(checked):
            print(f"stale export: {module}.lean", flush=True)
            stale.add(module)
    return stale


def replay(root, clean_export, stale):
    modules = {p.stem: p.read_text() for p in sorted(CLIGHT.rglob("*.lean"))}
    modules.update({f"Shirudo.{p.stem}": p.read_text()
                    for p in sorted((MODELS / "Shirudo").glob("*.lean"))})

    @cache
    def stale_dependencies(name):
        if name in stale:
            return {name}
        return {parent for dep in IMPORT.findall(modules.get(name, ""))
                for parent in stale_dependencies(dep)}

    targets = (CLIGHT / "replay.list").read_text().split()
    ready = []
    for name in targets:
        dependencies = stale_dependencies(name)
        if dependencies:
            print(f"skip {name}: {', '.join(sorted(dependencies))}", flush=True)
        else:
            ready.append(name)
    if not ready:
        return

    pin = (MODELS / "lean-toolchain").read_text()
    # A different module set must not resolve imports through old artifacts.
    identity = json.dumps([pin, str(clean_export), sorted(modules)])
    workspace = root / hashlib.sha256(identity.encode()).hexdigest()[:20]
    write_if_changed(workspace / "lean-toolchain", pin)
    write_if_changed(workspace / "lakefile.toml", f"""name = "shirudo-clight-shadow"

[leanOptions]
warningAsError = true

[[require]]
name = "compcert-clight-lean"
path = {json.dumps(str(clean_export))}

[[lean_lib]]
name = "ClightProofs"
roots = {json.dumps(sorted(modules))}
""")
    for name, text in modules.items():
        write_if_changed(workspace / (name.replace(".", "/") + ".lean"), text)
    run("lake", "--rehash", "-v", "build", *[f"+{name}" for name in ready], cwd=workspace)
    run("lake", "env", "leanchecker", "-v", *ready, cwd=workspace)
    print(f"Clight shadow: replayed {len(ready)} of {len(targets)} modules", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="C source checkout")
    parser.add_argument("clean_export", type=Path, help="writable pinned CLean Lake package")
    parser.add_argument("clightgen", type=Path, help="pinned unsigned-char x86-64 exporter")
    parser.add_argument("cache", type=Path, help="persistent private Lake workspace")
    args = parser.parse_args()
    root = args.cache.resolve()
    root.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("LEAN_NUM_THREADS", "2")
    start = monotonic()
    try:
        with (root / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with tempfile.TemporaryDirectory(prefix="slices.", dir=root) as work:
                stale = check_exports(args.source.resolve(), args.clightgen.resolve(), Path(work))
            replay(root, args.clean_export.resolve(), stale)
        return 2 if stale else 0
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Clight shadow: {error}", file=sys.stderr)
        return 1
    finally:
        print(f"Clight shadow: {monotonic() - start:.2f} seconds", flush=True)


if __name__ == "__main__":
    sys.exit(main())
