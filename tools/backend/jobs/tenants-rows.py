#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# jobs/tenants-rows.py -- the part of jobs/tenants-put that shell does
# not reach: reading the tenants of the enrollment service's policy and
# checking them against the digests shirudo.tenant_tokens holds.
#
#   tenants-rows.py <policy.json> <loaded.jsonl> <rows.jsonl> <put_at>
#
# Reads the policy's "tenants", {<tenant>: {"tokens": [<digest>, ...],
# ...}, ...}, and leaves its other keys to the enrollment service, and
# the digests already loaded, one JSONEachRow object of token_sha256,
# tenant, removed and source per digest. Writes the rows that make the
# table's policy rows follow the file, put at <put_at>, milliseconds
# since the epoch, and prints a line per digest of either. A row whose
# source is operator is a token made for an operator: the job reads it
# and never writes it.
#
# Exit status: 0; 1 when the file is refused, named on standard error,
# with nothing written; 2 for wrong usage.

import json
import re
import sys

from common import TENANT, TENANT_FORM, Refused, parse_json, printable

PROG = "tenants-put"
DIGEST = re.compile(r"[0-9a-f]{64}")
TENANTS_MAX = 1024
# What a tenant of the policy holds; the job reads tokens alone.
TENANT_KEYS = {"tokens", "aws_accounts", "eks"}
# The source of a row the job wrote, and of every row it writes.
POLICY = "policy"


def digests_of(name, tenant):
    if type(tenant) is not dict:
        raise Refused("tenants.%s is not an object" % name)
    extra = set(tenant) - TENANT_KEYS
    if extra:
        raise Refused('tenants.%s has the key "%s", which is not tokens,'
                      ' aws_accounts or eks'
                      % (name, printable(sorted(extra)[0])))
    # A tenant may name no token: its tokens are then all operators'.
    tokens = tenant.get("tokens", [])
    if type(tokens) is not list:
        raise Refused("tenants.%s.tokens is not an array of digests" % name)
    for digest in tokens:
        if type(digest) is not str or not DIGEST.fullmatch(digest):
            raise Refused("tenants.%s.tokens: a digest is not 64 lowercase"
                          " hex digits" % name)
    return tokens


def tenants_of(doc):
    """The tenant of each digest the policy names."""
    if type(doc) is not dict or type(doc.get("tenants")) is not dict:
        raise Refused('the file is not an object with the object "tenants"')
    tenants = doc["tenants"]
    if not 1 <= len(tenants) <= TENANTS_MAX:
        raise Refused("tenants does not name 1 to %d tenants" % TENANTS_MAX)
    owner = {}
    for name, tenant in tenants.items():
        if not TENANT.fullmatch(name):
            raise Refused('tenants: "%s" is not %s'
                          % (printable(name), TENANT_FORM))
        for digest in digests_of(name, tenant):
            if digest in owner:
                raise Refused("%s is named twice, by %s and %s"
                              % (digest, owner[digest], name))
            owner[digest] = name
    return owner


def loaded_of(path):
    loaded = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            loaded[row["token_sha256"]] = (row["tenant"], bool(row["removed"]),
                                           row["source"])
    return loaded


def changes(owner, loaded):
    """(digest, tenant, removed, what) for each digest of either."""
    out = []
    for digest, tenant in sorted(owner.items(), key=lambda d: (d[1], d[0])):
        before, removed, source = loaded.get(digest, (tenant, True, POLICY))
        if before != tenant:
            raise Refused("%s is %s's, not %s's"
                          % (digest, printable(before), tenant))
        if source != POLICY and removed:
            raise Refused("%s is a token an operator of %s retired"
                          % (digest, tenant))
        if not removed:
            out.append((digest, tenant, None, "already loaded"))
        else:
            out.append((digest, tenant, 0, "loaded"))
    for digest, (tenant, removed, source) in sorted(
            loaded.items(), key=lambda d: (d[1][0], d[0])):
        if digest not in owner and not removed and source == POLICY:
            out.append((digest, tenant, 1, "removed"))
    return out


def main():
    if len(sys.argv) != 5:
        print("usage: tenants-rows.py <policy.json> <loaded.jsonl>"
              " <rows.jsonl> <put_at>", file=sys.stderr)
        return 2
    path, loaded_path, rows, put_at = sys.argv[1:]
    try:
        with open(path, "rb") as f:
            owner = tenants_of(parse_json(f.read(), "the file"))
        out = changes(owner, loaded_of(loaded_path))
    except Refused as reason:
        print("%s: %s, nothing loaded" % (PROG, reason), file=sys.stderr)
        return 1
    except OSError as error:
        print("%s: cannot read %s, nothing loaded"
              % (PROG, printable(error.filename or path)), file=sys.stderr)
        return 1
    with open(rows, "w", encoding="ascii") as f:
        for digest, tenant, removed, _ in out:
            if removed is None:
                continue
            f.write(json.dumps({"token_sha256": digest, "tenant": tenant,
                                "removed": removed, "source": POLICY,
                                "put_at": int(put_at) / 1000},
                               separators=(",", ":")))
            f.write("\n")
    for digest, tenant, _, what in out:
        print("%s: %s %s: %s" % (PROG, tenant, digest, what))
    return 0


if __name__ == "__main__":
    sys.exit(main())
