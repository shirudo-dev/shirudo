#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""What t9109 to t9111 recompute from a node's records, the publications
and the backend's rows, each from the format's own definition, so that
neither side is taken on trust."""

import base64
import hashlib
import json
import pathlib
import re
import ssl
import sys
import urllib.request

# The module is beside the other helpers of the tests, and importing it
# leaves no cache in the tree.
sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "helper"))
from tree_snapshot_rule import in_effect  # noqa: E402

ZERO = bytes(32)
HISTORY_TAG = b"shirudo-tree-history\0"


def hexdigest(value):
    return value.removeprefix("sha256:")


def lines(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def roots(digests):
    """projection_root with every operation applied, and history_root."""
    projection = history = ZERO
    for digest in digests:
        raw = bytes.fromhex(hexdigest(digest))
        projection = hashlib.sha256(projection + raw).digest()
        history = hashlib.sha256(HISTORY_TAG + history + raw).digest()
    return projection.hex(), history.hex()


# KEEPALIVE_MASK_OPS of util/keepalive.h.
WINDOW = 512


def window(snapshot, later, join, width):
    """The window of a keepalive: the last width of the operations a node
    has to process, those of the snapshot it joined through at seq join
    first, (seq, code) each in snapshot, then every seq past join, whose
    codes later holds up to the head. Returns the seq of the operation
    before the window, 0 when it holds them all, whether that operation
    is one of the snapshot, and the window's codes."""
    entries = list(snapshot) + list(enumerate(later, join + 1))
    first = max(0, len(entries) - width)
    base = entries[first - 1][0] if first else 0
    return base, 0 < first <= len(snapshot), [code for _, code in entries[first:]]


def mask(codes):
    """The keepalive mask of the codes of a window."""
    raw = bytearray((len(codes) + 3) // 4)
    for i, code in enumerate(codes):
        raw[i // 4] |= code << (6 - 2 * (i % 4))
    return base64.b64encode(bytes(raw)).decode()


def loaded_set(upatch_list):
    """set_sha256 over the loaded upatches of `upatch list --json`."""
    with open(upatch_list, encoding="utf-8") as f:
        upatches = json.load(f)["upatches"]
    loaded = sorted((u["name"], u["payload_sha256"]) for u in upatches
                    if u["loaded"] and u.get("type") == "load")
    text = "".join(f"{payload} {name}\n" for name, payload in loaded)
    return hashlib.sha256(text.encode()).hexdigest()


def quote_extra(quote):
    """The qualifying data of the TPMS_ATTEST in a shirudo.quote value."""
    fields = dict(part.split("=", 1) for part in quote.split(";"))
    attest = base64.b64decode(fields["attest"])
    offset = 6
    signer = int.from_bytes(attest[offset:offset + 2], "big")
    offset += 2 + signer
    size = int.from_bytes(attest[offset:offset + 2], "big")
    return attest[offset + 2:offset + 2 + size].hex()


def snapshot_lines(outcomes_path):
    """The lines of the operations of the snapshot a node joined through,
    which have no history root and come first, in rising seq."""
    outcomes = lines(outcomes_path)
    snapshot = [line for line in outcomes if "history_root" not in line]
    seqs = [line["seq"] for line in snapshot]
    assert outcomes[:len(snapshot)] == snapshot, outcomes_path
    assert seqs == sorted(set(seqs)), seqs
    return snapshot


def history_lines(outcomes_path):
    """The lines of a node's history: every line of its outcomes but those
    of the operations of a snapshot it joined through."""
    return lines(outcomes_path)[len(snapshot_lines(outcomes_path)):]


def node(state_path, outcomes_path, eventlog_path, width=WINDOW):
    """A node's view: its roots, the window of its keepalive, of width
    operations, and the digests it chained. The outcomes of a node that
    joined through a snapshot start with a line for each operation of
    the snapshot and one line at the join: the view leaves both out of
    its outcomes, and its window holds the operations of the snapshot
    before the ones past the join."""
    with open(state_path, encoding="utf-8") as f:
        state = json.load(f)
    snapshot = snapshot_lines(outcomes_path)
    outcomes = history_lines(outcomes_path)
    by_seq = {line["seq"]: line for line in outcomes}
    join = state.get("join_seq", 0)
    if join:
        assert (outcomes[0]["seq"], outcomes[0]["outcome"]) == (join, 4), outcomes[0]
        newest, outcomes = outcomes[-1], outcomes[1:]
    else:
        assert not snapshot, outcomes_path
        newest = outcomes[-1]
    seqs = [line["seq"] for line in outcomes]
    assert seqs == list(range(join + 1, state["last_seq"] + 1)), seqs
    later = [line["outcome"] for line in outcomes]
    later += [0] * (state["head_seq"] - state["last_seq"])
    base, in_snapshot, codes = window(
        [(line["seq"], line["outcome"]) for line in snapshot],
        later, join, int(width))
    base_root = ZERO.hex()
    if in_snapshot:
        base_root = [hexdigest(line["projection_root"]) for line in snapshot
                     if line["seq"] == base][0]
    elif base:
        base_root = hexdigest(by_seq[base]["projection_root"])
    return {
        "join_seq": join,
        "last_seq": state["last_seq"],
        "head_seq": state["head_seq"],
        "segment_base_seq": state["segment_base_seq"],
        "generation": state["generation"],
        "projection_root": hexdigest(state["projection_root"]),
        "outcomes": [line["outcome"] for line in outcomes],
        "history_root": hexdigest(newest["history_root"]),
        "history_roots": [hexdigest(line["history_root"]) for line in outcomes],
        "outcome_root": hexdigest(newest["projection_root"]),
        "window": int(width),
        "base_seq": base,
        "base_root": base_root,
        "mask": mask(codes),
        "chained": [hexdigest(line["digest"]) for line in lines(eventlog_path)],
    }


def history(outcomes_path, gap):
    """The rows of node_ops for a node's outcomes: every operation the
    node processed with gap 0, those of a snapshot it joined through
    before the ones past its join, else from a gap row at seq gap that
    holds the root there. The line at a join is no operation."""
    snapshot = snapshot_lines(outcomes_path)
    outcomes = snapshot + [line for line in history_lines(outcomes_path)
                           if line["outcome"] != 4]
    by_seq = {line["seq"]: line for line in outcomes}
    rows = []
    if gap:
        rows.append((gap, 0, by_seq[gap]["projection_root"]))
    rows += [(line["seq"], line["outcome"], line["projection_root"])
             for line in outcomes if line["seq"] > gap]
    return [f"{seq}\t{code}\t{hexdigest(root)}" for seq, code, root in rows]


def walk(path):
    """The objects `bpm tree show --walk` printed, each a JSON value that
    may span lines."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    decoder, at, objects = json.JSONDecoder(), 0, []
    while True:
        while at < len(text) and text[at].isspace():
            at += 1
        if at == len(text):
            return objects
        value, at = decoder.raw_decode(text, at)
        objects.append(value)


def segments(path):
    """One line per publication of a walk, its segments oldest first and
    then the head: base, head, generation, manifest digest, the segment it
    names (- for none) and its history_root. Each continues the one
    before it, its history_root is the fold of every earlier operation,
    and the head holds no operation and starts where the segment it names
    ends."""
    history_root = ZERO
    previous, head, out = None, 0, []
    for segment in walk(path):
        document = segment["document"]
        base = document["base"]
        assert base["seq"] == head, (base, head)
        if previous is None:
            assert set(base) == {"seq"}, base
        else:
            assert hexdigest(base["segment_manifest_digest"]) == previous, base
            assert base["history_root"] == history_root.hex(), base
        for op in document["operations"]:
            raw = bytes.fromhex(hexdigest(op["operation_digest"]))
            history_root = hashlib.sha256(HISTORY_TAG + history_root + raw).digest()
        head = document["head"]["seq"]
        if document["operations"]:
            assert document["operations"][-1]["seq"] == head, document
        else:
            assert previous is not None and head == base["seq"], document
        manifest = hexdigest(segment["manifest_digest"])
        sealed = hexdigest(base.get("segment_manifest_digest", "-"))
        root = base.get("history_root", ZERO.hex())
        out.append(f"{base['seq']}\t{head}\t{document['generation']}\t"
                   f"{manifest}\t{sealed}\t{root}")
        previous = manifest
    return out


def operations(path):
    """Every operation of a walk: seq, op, id and digest."""
    return [f"{op['seq']}\t{op['op']}\t{op['id']}\t"
            f"{hexdigest(op['operation_digest'])}"
            for segment in walk(path)
            for op in segment["document"]["operations"]]


def artifacts(path, *seqs):
    """The artifact manifest digests of the operations seqs of a walk, as
    a node fetches them to apply each."""
    wanted = {int(seq) for seq in seqs}
    return [hexdigest(op["artifact"]["manifest_digest"])
            for segment in walk(path)
            for op in segment["document"]["operations"]
            if op["seq"] in wanted]


def selected(selector, labels):
    """Whether a node with the labels selects an operation: every label
    the selector names has one of its values."""
    return all(labels.get(key) in values
               for key, values in selector.get("labels", {}).items())


def expect(view_path, walk_path, *labels):
    """Hold a node's view against the operations of a walk and the node's
    labels, key=value each: a node whose upatches all load applies every
    operation it selects (01) and passes over the others (10), chains the
    digests it applies into its projection_root and every digest into
    the history_root of each line of its outcomes. A node that joined
    through a snapshot first applied and chained the operations in
    effect there that it selects, and its window holds those operations
    before the ones past the join. Prints its mask."""
    with open(view_path, encoding="utf-8") as f:
        view = json.load(f)
    labels = dict(label.split("=", 1) for label in labels)
    ops = [op for segment in walk(walk_path)
           for op in segment["document"]["operations"]]
    ops = ops[:view["last_seq"]]
    join = view["join_seq"]
    digests = [hexdigest(op["operation_digest"]) for op in ops]
    applied = [hexdigest(op["operation_digest"]) for op in in_effect(ops[:join])
               if selected(op.get("selector", {}), labels)]
    codes = [1 if selected(op.get("selector", {}), labels) else 2
             for op in ops[join:]]
    assert view["outcomes"] == codes, (view["outcomes"], codes)
    applied += [d for d, code in zip(digests[join:], codes) if code == 1]
    assert view["chained"] == applied, (view["chained"], applied)
    assert view["projection_root"] == roots(applied)[0], view
    assert view["outcome_root"] == view["projection_root"], view
    assert view["history_roots"] == [roots(digests[:seq])[1]
                                     for seq in range(join + 1, len(digests) + 1)], view
    snapshot = [(op["seq"], 1 if selected(op.get("selector", {}), labels) else 2)
                for op in in_effect(ops[:join])]
    later = codes + [0] * (view["head_seq"] - view["last_seq"])
    base, _, codes = window(snapshot, later, join, view["window"])
    assert view["base_seq"] == base, (view["base_seq"], base)
    return mask(codes)


def joins_at(publications):
    """The publication of a walk a node without a state joins at: the
    newest that names a snapshot, at its base. A head without operations
    names none, and the segment it names holds the one at its base."""
    for publication in reversed(publications):
        if "snapshot" in publication["document"]["base"]:
            return publication
    raise SystemExit("pipeline_checks.py: no publication of the walk names a snapshot")


def snapshot(path):
    """The manifest digest of the snapshot a node without a state joins
    through, the one the newest publication of a walk that names one
    names."""
    base = joins_at(walk(path))["document"]["base"]
    return hexdigest(base["snapshot"]["manifest_digest"])


def loaded(upatch_list):
    """The loaded upatches of `upatch list --json`, one "<name> <payload>"
    per line, by name."""
    with open(upatch_list, encoding="utf-8") as f:
        upatches = json.load(f)["upatches"]
    return sorted(f"{u['name']} {u['payload_sha256']}" for u in upatches
                  if u["loaded"] and u.get("type") == "load")


def tree_events(evidence_path):
    """The seq of every tree_op record of the eventlog in evidence."""
    with open(evidence_path, encoding="utf-8") as f:
        records = json.load(f)["eventlog"]
    return [r["tree"]["seq"] for r in records if r["type"] == "tree_op"]


def tree_records(evidence_path):
    """What the eventlog in evidence holds of the node's trees, in order:
    "op <seq>" for a tree_op record, "unload <name> <payload>" for an
    unload a leave caused and "leave <tree> <last_seq> <projection_root>"
    for a tree_leave record."""
    with open(evidence_path, encoding="utf-8") as f:
        records = json.load(f)["eventlog"]
    out = []
    for r in records:
        if r["type"] == "tree_op":
            out.append(f"op {r['tree']['seq']}")
        elif r["type"] == "tree_leave":
            leave = r["leave"]
            out.append(f"leave {leave['tree_id']} {leave['last_seq']} "
                       f"{leave['projection_root']}")
        elif r.get("reason") == "tree_leave":
            upatch = r["upatch"]
            out.append(f"unload {upatch['name']} {upatch['payload_sha256']}")
    return out


ACCESS = re.compile(r'"([A-Z]+) /v2/(\S+) HTTP/[0-9.]+" ')


def requests(log, start, end, repository):
    """The requests for repository in the registry access log between the
    GETs of the marks start and end, as "<method> <path>"."""
    marks = {f"end2end-mark/manifests/{name}": name for name in (start, end)}
    seen = None
    for line in log:
        found = ACCESS.search(line)
        if not found:
            continue
        method, path = found.groups()
        if marks.get(path) == start and seen is None:
            seen = []
        elif marks.get(path) == end and seen is not None:
            return seen
        elif seen is not None and path.startswith(repository + "/"):
            seen.append(f"{method} {path[len(repository) + 1:]}")
    raise SystemExit(f"pipeline_checks.py: no marks {start} and {end} in order")


TREE_DOCUMENT = "application/vnd.shirudo.upatch.tree.v1+json"
TREE_SIGNATURE = "application/vnd.shirudo.upatch.tree.signature.v1"


def fetch(registry, ca, repository, kind, reference):
    """What the registry serves at /v2/<repository>/<kind>/<reference>."""
    ctx = ssl.create_default_context(cafile=ca)
    request = urllib.request.Request(
        f"https://{registry}/v2/{repository}/{kind}/{reference}",
        headers={"Accept": "application/vnd.oci.image.manifest.v1+json"})
    with urllib.request.urlopen(request, context=ctx) as response:
        return response.read()


def by_digest(registry, ca, repository, kind, digest):
    """What the registry serves at a digest, held to it."""
    raw = fetch(registry, ca, repository, kind, digest)
    assert hashlib.sha256(raw).hexdigest() == hexdigest(digest), digest
    return raw


def tags(registry, ca, repository, count):
    """The manifest digests of the tags segment-1 to segment-<count>."""
    return [hashlib.sha256(fetch(registry, ca, repository, "manifests",
                                 f"segment-{k}")).hexdigest()
            for k in range(1, count + 1)]


def signed(registry, ca, repository, walk_path):
    """For each publication of a walk, fetched by its manifest digest,
    "signed" when its manifest holds the document and its signature and
    "unsigned" when it holds the document alone."""
    forms = {(TREE_DOCUMENT, TREE_SIGNATURE): "signed",
             (TREE_DOCUMENT,): "unsigned"}
    out = []
    for segment in walk(walk_path):
        raw = by_digest(registry, ca, repository, "manifests",
                        segment["manifest_digest"])
        layers = tuple(layer["mediaType"] for layer in json.loads(raw)["layers"])
        out.append(forms[layers])
    return out


def held(registry, ca, repository, walk_path):
    """The seq of each operation in the snapshot a node without a state
    joins through, fetched by its digest. The snapshot is the one of the
    base of the publication that names it, with its history_root and as
    many operations as it says, and holds what is in effect there."""
    publications = walk(walk_path)
    at = joins_at(publications)
    base = at["document"]["base"]
    named = base["snapshot"]
    manifest = json.loads(by_digest(registry, ca, repository, "manifests",
                                    named["manifest_digest"]))
    layer, = manifest["layers"]
    snapshot = json.loads(by_digest(registry, ca, repository, "blobs",
                                    layer["digest"]))
    assert snapshot["seq"] == base["seq"], snapshot["seq"]
    assert snapshot["history_root"] == base["history_root"], snapshot
    assert len(snapshot["operations"]) == named["operations"], named
    ops = [op for publication in publications
           for op in publication["document"]["operations"]]
    ops = ops[:base["seq"]]
    assert snapshot["operations"] == in_effect(ops), snapshot["operations"]
    return [op["seq"] for op in snapshot["operations"]]


def main():
    command, args = sys.argv[1], sys.argv[2:]
    if command == "roots":
        print(*roots(args))
    elif command == "node":
        print(json.dumps(node(*args), sort_keys=True))
    elif command == "history":
        print(*history(args[0], int(args[1])), sep="\n")
    elif command == "segments":
        print(*segments(args[0]), sep="\n")
    elif command == "operations":
        print(*operations(args[0]), sep="\n")
    elif command == "artifacts":
        print(*artifacts(args[0], *args[1:]), sep="\n")
    elif command == "tags":
        print(*tags(args[0], args[1], args[2], int(args[3])), sep="\n")
    elif command == "signed":
        print(*signed(*args), sep="\n")
    elif command == "held":
        print(*held(*args))
    elif command == "snapshot":
        print(snapshot(args[0]))
    elif command == "expect":
        print(expect(*args))
    elif command == "loaded":
        sys.stdout.writelines(f"{line}\n" for line in loaded(args[0]))
    elif command == "tree-events":
        print(*tree_events(args[0]))
    elif command == "tree-records":
        sys.stdout.writelines(f"{line}\n" for line in tree_records(args[0]))
    elif command == "requests":
        sys.stdout.writelines(f"{line}\n" for line in requests(sys.stdin, *args))
    elif command == "set":
        print(loaded_set(args[0]))
    elif command == "quotes":
        # Every stored record: its body's SHA-256 is what the TPM quoted.
        for record in lines(args[0]):
            body = hashlib.sha256(record["body"].encode()).hexdigest()
            assert quote_extra(record["quote"]) == body, record["clock"]
            print(record["ak_name"], record["clock"])
    elif command == "replay":
        # The newest stored record of a node with one byte of its body
        # changed: its quote in $2, the body in $3.
        record = max(lines(args[0]), key=lambda r: r["clock"])
        body = bytearray(record["body"].encode())
        at = body.index(b'"boot_id":"') + len(b'"boot_id":"')
        body[at] = ord("0") if body[at] != ord("0") else ord("1")
        with open(args[1], "w", encoding="ascii") as f:
            f.write(record["quote"])
        with open(args[2], "wb") as f:
            f.write(body)
    else:
        raise SystemExit(f"pipeline_checks.py: no command {command}")


if __name__ == "__main__":
    main()
