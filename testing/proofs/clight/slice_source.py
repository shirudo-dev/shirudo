# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

"""Copy declarations needed by the pinned Clight exporter."""

import re


ATTEST_SLICES = {"attest_record", "attest_checks", "attest_derived", "attest_replay"}
EVENTLOG_SLICES = {"eventlog_member", "eventlog_line"}
EVENTLOG_EXTERNALS = {
    "hex_decode": "util/hex.h",
    "hex_encode": "util/hex.h",
    "upatch_name_valid": "util/upatch.h",
}
DIAGNOSTIC = r"(?m)^([^:\n]+):(\d+)(?::\d+)?: error: "
MISSING_STRUCT = re.compile(
    DIAGNOSTIC + r"member '[^'\n]+' has incomplete type 'struct (\w+)'")
MISSING_FUNCTION = re.compile(
    DIAGNOSTIC + r"implicit declaration of function '(\w+)'")


def function_pattern(name):
    return rf"^[^\s/#][^\n]*\b{name}\([^;]*?\n\{{\n.*?^\}}"


def block_pattern(head):
    return rf"^{head}\s*\{{.*?^\}};"


def unconditional(source, offset, header):
    guard = re.search(r"(?m)^[ \t]*#ifndef[ \t]+(\w+)[ \t]*\n"
                      r"[ \t]*#define[ \t]+\1[ \t]*$", source) if header else None
    first_directive = re.search(r"(?m)^[ \t]*#", source)
    guard_start = (
        guard.start() if guard and guard.start() == first_directive.start() else -1
    )
    conditional = []
    for match in re.finditer(r"(?m)^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b",
                             source[:offset]):
        directive = match[1]
        if directive in {"if", "ifdef", "ifndef"}:
            conditional.append(match.start() != guard_start)
        elif not conditional:
            return False
        elif directive in {"elif", "else"}:
            conditional[-1] = True
        else:
            conditional.pop()
    return not any(conditional)


def declaration(repo, files, pattern):
    matches = []
    for file in files:
        path = repo / file
        if not path.is_file():
            continue
        text = path.read_text()
        matches.extend((file, match[0], unconditional(text, match.start(), path.suffix == ".h"))
                       for match in re.finditer(pattern, text, re.M | re.S))
    if len(matches) == 1 and matches[0][2]:
        return matches[0][:2]
    return None


def missing_definition(repo, stem, text, diagnostics):
    """Find the source for one diagnostic and insert it before its use."""
    if stem in ATTEST_SLICES:
        missing = MISSING_STRUCT
        owner = block_pattern(r"struct \w+")
    elif stem in EVENTLOG_SLICES:
        missing = MISSING_FUNCTION
        owner = function_pattern(r"\w+")
    else:
        return None

    lines = text.splitlines(keepends=True)
    for issue in missing.finditer(diagnostics):
        origin, line, name = issue[1], int(issue[2]), issue[3]
        if origin.rsplit("/", 1)[-1] != f"{stem}.c" or not 1 <= line <= len(lines):
            continue
        label = name
        if stem in ATTEST_SLICES:
            label = f"struct {name}"
            files = ["util/attest.c"]
            attest = (repo / files[0]).read_text()
            include = re.search(r'(?m)^#include[ \t]+"tpm\.h"', attest)
            if include and unconditional(attest, include.start(), False):
                files.append("util/tpm.h")
            found = declaration(repo, files, block_pattern(re.escape(label)))
        elif name in EVENTLOG_EXTERNALS:
            pattern = rf"^[^\s/#][^\n;]*\b{re.escape(name)}\([^;{{}}]*\);"
            found = declaration(repo, [EVENTLOG_EXTERNALS[name]], pattern)
        else:
            found = declaration(repo, ["util/eventlog.c"],
                                function_pattern(re.escape(name)))
            if found and not found[1].startswith("static "):
                found = None
        if not found:
            continue
        file, body = found
        if body in text:
            continue
        offset = sum(map(len, lines[:line - 1]))
        for match in re.finditer(owner, text, re.M | re.S):
            if match.start() <= offset < match.end():
                start = match.start()
                updated = text[:start] + body + "\n\n" + text[start:]
                return updated, label, file
    return None
