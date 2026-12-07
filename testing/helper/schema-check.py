#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# helper/schema-check.py -- hold JSON documents to a JSON Schema of
# tools/backend/schema/otlp, for the test that keeps those schemas in
# step with what the code sends.
#
#   schema-check.py <schema directory>
#   schema-check.py <schema directory> <schema file> <document>...
#
# With a directory alone it checks that every *.json there is a schema
# of the 2020-12 draft. With a schema file, a name in that directory,
# it checks each document against it; a schema refers to another by its
# file name, which is read from the same directory. A document that
# holds to keepalive.json has its body string, which no schema reads
# into, parsed and held to keepalive-body.json as well.
#
# Exit status: 0 when every document holds; 1 when one does not, each
# failure on standard error with its place in the document; 2 for wrong
# usage or a file that cannot be read; 3 when python3 has no jsonschema
# module.

import json
import pathlib
import sys

try:
    import jsonschema
except ImportError:
    sys.exit(3)

BODY_OF = "keepalive.json"
BODY = "keepalive-body.json"


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def validator(directory, schemas, name):
    """A validator of the schema name that finds the others by file name."""
    base = directory.as_uri() + "/"
    schema = dict(schemas[name], **{"$id": base + name})
    cls = jsonschema.Draft202012Validator
    try:
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012
    except ImportError:
        # jsonschema before 4.18 resolves a reference from a store.
        store = {base + other: content for other, content in schemas.items()}
        resolver = jsonschema.RefResolver(base + name, schema, store=store)
        return cls(schema, resolver=resolver)
    registry = Registry().with_resources(
        (base + other, Resource(contents=content, specification=DRAFT202012))
        for other, content in schemas.items())
    return cls(schema, registry=registry)


def failures(check, document):
    return ["%s: %s" % ("/".join(map(str, error.absolute_path)) or ".",
                        error.message[:200])
            for error in check.iter_errors(document)]


def main():
    args = sys.argv[1:]
    if not args or len(args) == 2:
        print("usage: schema-check.py <schema directory>"
              " [<schema file> <document>...]", file=sys.stderr)
        return 2
    directory = pathlib.Path(args[0]).resolve()
    try:
        schemas = {path.name: load(path)
                   for path in sorted(directory.glob("*.json"))}
        documents = [(path, load(path)) for path in args[2:]]
    except (OSError, ValueError) as error:
        print("schema-check: %s" % error, file=sys.stderr)
        return 2
    if len(args) == 1:
        if not schemas:
            print("schema-check: no schema in %s" % directory, file=sys.stderr)
            return 2
        for name, schema in schemas.items():
            try:
                jsonschema.Draft202012Validator.check_schema(schema)
            except jsonschema.SchemaError as error:
                print("%s: %s" % (name, error.message), file=sys.stderr)
                return 1
        return 0
    name = args[1]
    if name not in schemas:
        print("schema-check: no schema %s in %s" % (name, directory),
              file=sys.stderr)
        return 2
    check = validator(directory, schemas, name)
    status = 0
    for path, document in documents:
        found = failures(check, document)
        if not found and name == BODY_OF:
            record = document["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
            try:
                body = json.loads(record["body"]["stringValue"])
            except ValueError as error:
                found = ["body: %s" % error]
            else:
                found = ["body/" + line for line in
                         failures(validator(directory, schemas, BODY), body)]
        for line in found:
            print("%s: %s" % (path, line), file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
