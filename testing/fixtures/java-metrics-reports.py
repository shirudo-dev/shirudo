#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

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


def ioctl(runtime, pidfd, operation, nonce=None):
    return subprocess.run(
        [runtime, "upatch", "java-metrics", operation, "--pidfd", str(pidfd)],
        input=nonce, stdout=subprocess.PIPE, pass_fds=(pidfd,), check=True,
    ).stdout


def main(runtime, fixtures, work):
    library = work / "libjvm.so"
    library.write_bytes(b"\0" * 4096)

    with library.open("rb") as src, mmap.mmap(
        src.fileno(), 4096, mmap.MAP_PRIVATE, mmap.PROT_READ | mmap.PROT_EXEC
    ):
        pidfd = os.pidfd_open(os.getpid())
        try:
            first = ioctl(runtime, pidfd, "register")
            assert first[:1] == b"1" and len(first) == 34
            secret = first[1:-1]
            nonce = secret.decode("ascii")
            assert ioctl(runtime, pidfd, "register") == b"0" + secret + b"\n"
            report("c", nonce, "pqctls.enroll", 1)
            ioctl(runtime, pidfd, "confirm", secret)
            assert ioctl(runtime, pidfd, "register") == b"2" + secret + b"\n"

            report("c", nonce, HIT, 1)
            report("c", nonce, HIT, 1)
            report("g", nonce, MODE, 0)
            report("g", nonce, MODE, 1)
            report("c", nonce, "other.hits", 1)
            report("c", nonce, HIT, 2)
            report("g", nonce, HIT, 1)
            report("x", nonce, HIT, 1)
            report("c", "0" * 32, HIT, 1)

            child = os.fork()
            if child == 0:
                report("c", nonce, HIT, 1)
                os._exit(0)
            assert os.waitpid(child, 0)[1] == 0

            snapshot = subprocess.check_output(
                [runtime, "upatch", "map", "metrics-bridge", "metrics", "--json", "--peek"]
            )
            metrics = {metric["name"]: metric for metric in json.loads(snapshot)}
            assert set(metrics) == {"shirudo.app." + HIT, "shirudo.app." + MODE}, metrics
            points = metrics["shirudo.app." + HIT]["sum"]["dataPoints"]
            assert len(points) == 1 and int(points[0]["asInt"]) == 2, points

            snapshot = subprocess.check_output(
                [runtime, "upatch", "map", "metrics-bridge", "metric_stats", "--json", "--peek"]
            )
            points = json.loads(snapshot)[0]["sum"]["dataPoints"]
            outcomes = {p["attributes"][0]["value"]["stringValue"]: int(p["asInt"])
                        for p in points}
            assert outcomes == {"accepted": 4, "dropped": 0, "rejected": 1,
                                "unauthorized": 5}, outcomes

            # Keep the reporter alive across an operator reload of the bridge.
            subprocess.run([runtime, "upatch", "unload",
                            fixtures / "metrics-bridge.unload.upatch"], check=True)
            subprocess.run([runtime, "upatch", "load",
                            fixtures / "metrics-bridge.upatch"], check=True)
            report("c", nonce, HIT, 1)
            assert ioctl(runtime, pidfd, "register") == b"2" + secret + b"\n"
            for _ in range(3):
                report("c", nonce, HIT, 1)
            report("g", nonce, MODE, 0)
            report("g", nonce, MODE, 1)
            ioctl(runtime, pidfd, "revoke", secret)
            report("c", nonce, HIT, 1)
        finally:
            os.close(pidfd)


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
