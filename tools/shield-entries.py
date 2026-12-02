#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# tools/shield-entries.py -- the catalog entries of a pushed package, for
# tools/put-shields --catalog: one JSON object per line for each
# [upatches.tree] entry of its Beefile, as jobs/shields-put reads them.
# With --records, for tools/put-shields --service: each line is the
# entry's id, a tab and the entry as a shirudo.upatch.record/1, the body
# the upatch service takes for PUT /v1/upatches/<id>.
#
#   shield-entries.py [--records] <beefile> <reference> <manifest_digest>
#                     <version>

import json
import sys
import tomllib


def selector_of(table):
    """The entry's selector as a publication spells it: lists sorted."""
    out = {}
    for key, value in table.items():
        if isinstance(value, dict):
            out[key] = {k: sorted(v) for k, v in value.items()}
        else:
            out[key] = sorted(value)
    return out


def main():
    args = sys.argv[1:]
    records = args[:1] == ["--records"]
    if records:
        args = args[1:]
    if len(args) != 4:
        print("usage: shield-entries.py [--records] <beefile> <reference>"
              " <manifest_digest> <version>", file=sys.stderr)
        return 2
    path, reference, digest, version = args
    try:
        with open(path, "rb") as f:
            beefile = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as error:
        print("put-shields: cannot read %s: %s" % (path, error),
              file=sys.stderr)
        return 1
    package = beefile["package"]
    for upatch in beefile.get("upatches", []):
        tree = upatch.get("tree")
        if not tree:
            continue
        entry = {
            "id": tree["id"],
            "package": package["name"],
            "version": version,
            "reference": reference,
            "manifest_digest": digest,
            "fixes": sorted(tree.get("fixes", [])),
            "selector": selector_of(tree.get("selector", {})),
            "description": package.get("description", ""),
        }
        if records:
            entry["schema"] = "shirudo.upatch.record/1"
            print(tree["id"], end="\t")
        print(json.dumps(entry, ensure_ascii=False, separators=(",", ":"),
                         sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
