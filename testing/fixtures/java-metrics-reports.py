#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Reports to the metrics-bridge upatch as a JVM does, and checks what it
# counts. The process becomes a JVM to the bridge by mapping a file named
# libjvm.so executable; its first report binds the nonce it carries.
#
#   java-metrics-reports.py <shirudo> <fixtures> <work>

import errno
import json
import mmap
import os
import subprocess
import sys
from pathlib import Path


PREFIX = "/.shirudo-m/v2"
HIT = "pqctls.pin_rewrites"
MODE = "pqctls.mode_strict"


def report(kind, nonce, metric, number):
    try:
        os.stat(f"{PREFIX}/{kind}/{nonce}/{metric}/{number}")
    except OSError as err:
        if err.errno != errno.ENOENT:
            raise


def peek(runtime, table):
    return json.loads(subprocess.check_output(
        [runtime, "upatch", "map", "metrics-bridge", table, "--json", "--peek"]))


def outcomes(runtime):
    points = peek(runtime, "metric_stats")[0]["sum"]["dataPoints"]
    return {p["attributes"][0]["value"]["stringValue"]: int(p["asInt"])
            for p in points}


def main(runtime, fixtures, work):
    nonce = os.urandom(16).hex()
    other = os.urandom(16).hex()
    library = work / "libjvm.so"
    library.write_bytes(b"\0" * 4096)

    # Not a JVM yet: no slot, so no nonce binds.
    report("c", nonce, HIT, 1)

    with library.open("rb") as src, mmap.mmap(
        src.fileno(), 4096, mmap.MAP_PRIVATE, mmap.PROT_READ | mmap.PROT_EXEC
    ):
        report("c", nonce, "agent.enroll", 1)
        report("c", nonce, HIT, 1)
        report("c", nonce, HIT, 1)
        report("g", nonce, MODE, 0)
        report("g", nonce, MODE, 1)
        report("c", nonce, "other.hits", 1)
        report("c", nonce, HIT, 2)
        report("g", nonce, HIT, 1)
        report("x", nonce, HIT, 1)
        report("c", other, "agent.enroll", 1)
        report("c", other, HIT, 1)

        # A child shares the mapping but never mapped libjvm.so itself.
        child = os.fork()
        if child == 0:
            report("c", nonce, HIT, 1)
            os._exit(0)
        assert os.waitpid(child, 0)[1] == 0

        metrics = {m["name"]: m for m in peek(runtime, "metrics")}
        assert set(metrics) == {"shirudo.app." + HIT, "shirudo.app." + MODE}, metrics
        points = metrics["shirudo.app." + HIT]["sum"]["dataPoints"]
        assert len(points) == 1 and int(points[0]["asInt"]) == 2, points
        seen = outcomes(runtime)
        assert seen == {"accepted": 4, "dropped": 0, "rejected": 1,
                        "unauthorized": 7}, seen

        # A load of the bridge finds the JVM running and gives it an empty
        # slot: the next report binds a nonce again.
        subprocess.run([runtime, "upatch", "unload",
                        fixtures / "metrics-bridge.unload.upatch"], check=True)
        subprocess.run([runtime, "upatch", "load",
                        fixtures / "metrics-bridge.upatch"], check=True)
        report("c", nonce, "agent.enroll", 1)
        report("c", other, HIT, 1)
        for _ in range(3):
            report("c", nonce, HIT, 1)
        report("g", nonce, MODE, 0)
        report("g", nonce, MODE, 1)
        seen = outcomes(runtime)
        assert seen == {"accepted": 5, "dropped": 0, "rejected": 0,
                        "unauthorized": 1}, seen


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
