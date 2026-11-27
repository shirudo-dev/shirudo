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

from slice_source import missing_definition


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


def build_export(source, exporter, work, name, changed):
    path = work / name
    env = {**os.environ, "LC_ALL": "C"}
    while True:
        # Each translation unit needs the exporter's initial identifier state.
        result = subprocess.run(
            [exporter, "-Werror=implicit-function-declaration", "-normalize", "-lean", name],
            cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if result.returncode and changed:
            repair = missing_definition(source, path.stem, path.read_text(), result.stdout)
            if repair:
                contents, dependency, file = repair
                print(f"include {dependency} from {file} in {name}", flush=True)
                path.write_text(contents)
                continue
        if result.stdout:
            print(result.stdout, end="", flush=True)
        return result.returncode == 0


def refresh_exports(source, exporter, work):
    run(sys.executable, CLIGHT / "extract.py", source, cwd=work)
    hashes = dict((name, digest) for digest, name in
                  (line.split() for line in (CLIGHT / "sources.sha256").read_text().splitlines()))
    exports = {}
    for path in sorted((CLIGHT / "generated").glob("*.lean")):
        text = path.read_text()
        location = SOURCE_FILE.search(text)
        if location is None:
            raise ValueError(f"missing source path in {path}")
        name = Path(location[2]).name
        if name in exports:
            raise ValueError(f"duplicate Clight export for {name}")
        exports[name] = (path.stem, text, location[0])
    if set(hashes) != set(exports) or set(hashes) != {p.name for p in work.glob("*.c")}:
        raise ValueError("source slices, checksums and Clight exports must cover the same files")

    refreshed = {}
    unavailable = set()
    for name, digest in hashes.items():
        module, checked, location = exports[name]
        changed = hashlib.sha256((work / name).read_bytes()).hexdigest() != digest
        if changed:
            print(f"changed slice: {name}", flush=True)
        if not build_export(source, exporter, work, name, changed):
            print(f"export failed: {module}.lean", flush=True)
            unavailable.add(module)
            continue

        fresh = (work / Path(name).with_suffix(".lean")).read_text()
        lines = checked.splitlines(keepends=True)
        if normalize_export(fresh) == normalize_export("".join(lines[3:])):
            if changed:
                print(f"identical export: {module}.lean", flush=True)
            continue
        if not changed or SOURCE_FILE.search(fresh) is None:
            print(f"unexpected export mismatch: {module}.lean", flush=True)
            unavailable.add(module)
            continue

        refreshed[module] = "".join(lines[:3]) + SOURCE_FILE.sub(lambda _: location, fresh)
        print(f"refreshed export: {module}.lean", flush=True)
    return refreshed, unavailable


def replay_targets(workspace, targets):
    if not targets:
        return set()
    try:
        run("lake", "--rehash", "-v", "build", *[f"+{name}" for name in targets], cwd=workspace)
        run("lake", "env", "leanchecker", "-v", *targets, cwd=workspace)
    except subprocess.CalledProcessError:
        if len(targets) > 1:
            return {name for target in targets for name in replay_targets(workspace, [target])}
        print(f"proof failed: {targets[0]}", flush=True)
        return set(targets)
    return set()


def replay(root, clean_export, refreshed, unavailable):
    modules = {p.stem: p.read_text() for p in sorted(CLIGHT.rglob("*.lean"))}
    modules.update({f"Shirudo.{p.stem}": p.read_text()
                    for p in sorted((MODELS / "Shirudo").glob("*.lean"))})

    modules.update(refreshed)

    @cache
    def export_dependencies(name):
        if name in refreshed or name in unavailable:
            return {name}
        return {parent for dep in IMPORT.findall(modules.get(name, ""))
                for parent in export_dependencies(dep)}

    targets = (CLIGHT / "replay.list").read_text().split()
    unchanged = []
    affected = []
    for name in targets:
        dependencies = export_dependencies(name)
        blocked = dependencies & unavailable
        if blocked:
            print(f"skip {name}: {', '.join(sorted(blocked))}", flush=True)
        elif dependencies:
            affected.append(name)
        else:
            unchanged.append(name)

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
    unchanged_failed = replay_targets(workspace, unchanged)
    affected_failed = replay_targets(workspace, affected)
    checked = len(unchanged) + len(affected) - len(unchanged_failed) - len(affected_failed)
    print(f"Clight shadow: replayed {checked} of {len(targets)} modules", flush=True)
    if unchanged_failed:
        return 1
    return 2 if unavailable or affected_failed else 0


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
                refreshed, unavailable = refresh_exports(
                    args.source.resolve(), args.clightgen.resolve(), Path(work))
            return replay(root, args.clean_export.resolve(), refreshed, unavailable)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Clight shadow: {error}", file=sys.stderr)
        return 1
    finally:
        print(f"Clight shadow: {monotonic() - start:.2f} seconds", flush=True)


if __name__ == "__main__":
    sys.exit(main())
