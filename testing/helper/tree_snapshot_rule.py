# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""Which operations of a upatch tree a snapshot keeps, from the rule of
the format page, for the tests that hold a snapshot bpm tree append
published, or what a node applied of one, against it."""


def covers(outer, inner):
    """Whether a selector outer matches every node that inner matches."""
    for key, want in outer.items():
        have = inner.get(key)
        if have is None:
            return False
        if isinstance(want, dict):
            if not covers(want, have):
                return False
        elif not set(have) <= set(want):
            return False
    return True


def continues(release, prefix):
    """Whether a kernel release continues prefix: up to its end, a "."
    or a "-"."""
    rest = release[len(prefix):]
    return not prefix or (release.startswith(prefix) and
                          rest[:1] in ("", ".", "-"))


def excludes(a, b):
    """Whether no node matches both selectors: both name architectures,
    kernel build IDs or kernel release prefixes and have none in common,
    or both name one label or kernel option and share no value for it."""
    for key in ("architecture", "kernel_build_id"):
        if a.get(key) and b.get(key) and not set(a[key]) & set(b[key]):
            return True
    ours, theirs = (s.get("kernel_release_prefix", []) for s in (a, b))
    if ours and theirs and not any(continues(x, y) or continues(y, x)
                                   for x in ours for y in theirs):
        return True
    for key in ("kconfig", "labels"):
        ours, theirs = a.get(key, {}), b.get(key, {})
        if any(not set(ours[k]) & set(theirs[k])
               for k in ours.keys() & theirs.keys()):
            return True
    return False


def in_effect(ops):
    """The operations a snapshot after ops keeps: an add until a later
    delete of its upatch reaches every node it reaches, a delete while an
    add of its upatch that its selector does not exclude is kept before
    it."""
    kept = []
    for i, op in enumerate(ops):
        if op["op"] == "add":
            if any(d["op"] == "delete" and d["id"] == op["id"] and
                   covers(d.get("selector", {}), op.get("selector", {}))
                   for d in ops[i + 1:]):
                continue
        elif not any(k["op"] == "add" and k["id"] == op["id"] and
                     not excludes(k.get("selector", {}), op.get("selector", {}))
                     for k in kept):
            continue
        kept.append(op)
    return kept
