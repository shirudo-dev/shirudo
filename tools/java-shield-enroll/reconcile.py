#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

import argparse
import fcntl
import json
import os
import select
import subprocess
import sys
from pathlib import Path


SHIELD = Path("/run/shirudo-java/java-pqc-tls.jar")
ATTACH = Path(__file__).resolve().with_name("Attach.java")
RUNTIME = "/run/shirudo/runtime/usr/bin/shirudo"
LOCK = "/run/shirudo-java-enroll.lock"
TOKEN_BYTES = frozenset(b"0123456789abcdef")


def run(command, **kwargs):
    return subprocess.run(command, check=True, timeout=30, **kwargs)


def java_environment():
    env = os.environ.copy()
    for variable in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"):
        env.pop(variable, None)
    return env


def live(pidfd):
    poll = select.poll()
    poll.register(pidfd, select.POLLIN)
    return not poll.poll(0)


def same_process(pid, start, pidfd):
    # The command in the stat record can contain a closing parenthesis.
    fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b")", 1)[1].split()
    ticks = int(start) * os.sysconf("SC_CLK_TCK") // 1_000_000_000
    return live(pidfd) and int(fields[19]) == ticks


def target_jar(pid):
    path = Path(f"/proc/{pid}/root") / SHIELD.relative_to("/")
    host = SHIELD.stat()
    target = path.stat()
    return (host.st_dev, host.st_ino) == (target.st_dev, target.st_ino)


def registration(runtime, operation, pidfd, nonce=None):
    return run(
        [runtime, "upatch", "java-metrics", operation, "--pidfd", str(pidfd)],
        input=nonce, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        pass_fds=(pidfd,),
    ).stdout


def enroll(args, jvm):
    pid = jvm["pid"]
    pidfd = os.pidfd_open(pid)
    try:
        if not same_process(pid, jvm["start_boottime_ns"], pidfd) or not target_jar(pid):
            raise RuntimeError("JVM changed or its installed shield is unavailable")
        response = registration(args.shirudo, "register", pidfd)
        state, nonce = response[:1], response[1:-1]
        if (state not in (b"0", b"1", b"2") or len(nonce) != 32 or
                response[-1:] != b"\n" or not all(c in TOKEN_BYTES for c in nonce)):
            raise RuntimeError("invalid registration response")
        if state == b"2":
            return
        try:
            if not live(pidfd):
                raise ProcessLookupError("JVM exited before attach")
            run([args.java, "--add-modules", "jdk.attach", str(ATTACH), str(pid), str(SHIELD)],
                input=nonce + b"\n", env=java_environment(), stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL)
            if not live(pidfd):
                raise ProcessLookupError("JVM exited during attach")
            registration(args.shirudo, "confirm", pidfd, nonce)
        except (OSError, subprocess.SubprocessError):
            if live(pidfd):
                registration(args.shirudo, "revoke", pidfd, nonce)
            raise
    finally:
        os.close(pidfd)


def reconcile(args):
    doc = json.loads(run([args.shirudo, "upatch", "map", "java-watch", "jvms", "--json", "--peek"],
                         stdout=subprocess.PIPE).stdout)
    failed = False
    for jvm in doc["jvms"]:
        if args.pid is not None and args.pid != jvm["pid"]:
            continue
        try:
            enroll(args, jvm)
        except (OSError, RuntimeError, subprocess.SubprocessError) as err:
            print(f"java-shield-enroll: JVM {jvm['pid']}: {err}", file=sys.stderr)
            failed = True
    if args.pid is not None and not any(jvm["pid"] == args.pid for jvm in doc["jvms"]):
        raise RuntimeError(f"JVM {args.pid} is absent from java-watch")
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description="Enroll JVMs for java-pqc-tls metrics.")
    parser.add_argument("--pid", type=int, help="enroll one JVM from java-watch")
    parser.add_argument("--shirudo", default=RUNTIME, help="path to the authorized target runtime")
    parser.add_argument("--java", default="/usr/bin/java", help="path to a JDK with the Attach API")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("requires root on the target")
    fd = os.open(LOCK, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        return reconcile(args)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError) as err:
        sys.exit(f"java-shield-enroll: {err}")
