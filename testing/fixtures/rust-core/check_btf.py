# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

"""Check the fixture's map layout and kfunc prototype in BTF JSON."""

import json
import sys

with open(sys.argv[1]) as f:
    types = {ty["id"]: ty for ty in json.load(f)["types"]}


def one(kind, name):
    matches = [ty for ty in types.values()
               if ty["kind"] == kind and ty["name"] == name]
    assert len(matches) == 1, (kind, name, matches)
    return matches[0]


def pointed_to(type_id):
    pointer = types[type_id]
    assert pointer["kind"] == "PTR", pointer
    return types[pointer["type_id"]]


section = one("DATASEC", ".maps")
variables = {types[var["type_id"]]["name"]: types[var["type_id"]]
             for var in section["vars"]}
# seen, and the count shield! declares, which shirudo upatch list reads
# by this name and shape: an array of one u64 with a u32 key.
assert set(variables) == {"seen", "shirudo_shield"}, variables
for name, entries in (("seen", 4), ("shirudo_shield", 1)):
    variable = variables[name]
    assert variable["kind"] == "VAR", variable
    mapping = types[variable["type_id"]]
    assert mapping["kind"] == "STRUCT" and "<" not in mapping["name"], mapping
    members = {member["name"]: member for member in mapping["members"]}
    assert set(members) == {"type", "max_entries", "key", "value"}, members
    for member, expected in (("type", 2), ("max_entries", entries)):
        array = pointed_to(members[member]["type_id"])
        assert array["kind"] == "ARRAY" and array["nr_elems"] == expected, array
    for member, size in (("key", 4), ("value", 8)):
        scalar = pointed_to(members[member]["type_id"])
        assert scalar["kind"] == "INT" and scalar["size"] == size, scalar

section = one("DATASEC", ".ksyms")
functions = [types[var["type_id"]] for var in section["vars"]]
function, = [ty for ty in functions if ty["name"] == "bpf_strlen"]
assert function["kind"] == "FUNC" and function["linkage"] == "extern", function
proto = types[function["type_id"]]
result = types[proto["ret_type_id"]]
assert result["kind"] == "INT" and result["size"] == 4, result
arg, = proto["params"]
const = pointed_to(arg["type_id"])
assert const["kind"] == "CONST", const
char = types[const["type_id"]]
assert char["name"] == "char" and char["size"] == 1, char
