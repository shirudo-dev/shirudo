#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

"""List BPF program IDs, or wait for IDs in a file to disappear."""

import ctypes
import errno
import platform
import sys
import time

SYS_BPF = {"x86_64": 321, "aarch64": 280, "riscv64": 280}[platform.machine()]
BPF_PROG_GET_NEXT_ID = 11
libc = ctypes.CDLL(None, use_errno=True)


class NextId(ctypes.Structure):
    _fields_ = [("start", ctypes.c_uint32), ("next", ctypes.c_uint32),
                ("flags", ctypes.c_uint32)]


def program_ids():
    result = set()
    attr = NextId()
    while True:
        ret = libc.syscall(SYS_BPF, BPF_PROG_GET_NEXT_ID, ctypes.byref(attr),
                           ctypes.sizeof(attr))
        if ret != 0:
            error = ctypes.get_errno()
            if error == errno.ENOENT:
                return result
            raise OSError(error, "BPF_PROG_GET_NEXT_ID")
        result.add(attr.next)
        attr.start = attr.next


def read_ids(path):
    with open(path, encoding="ascii") as stream:
        return {int(line) for line in stream}


if sys.argv[1:] == ["list"]:
    for program_id in sorted(program_ids()):
        print(program_id)
elif len(sys.argv) == 4 and sys.argv[1] == "difference":
    for program_id in sorted(read_ids(sys.argv[2]) - read_ids(sys.argv[3])):
        print(program_id)
elif len(sys.argv) == 3 and sys.argv[1] == "wait":
    remaining = read_ids(sys.argv[2])
    deadline = time.monotonic() + 10
    while remaining & program_ids():
        if time.monotonic() >= deadline:
            raise SystemExit("BPF programs remain after unload: " + str(sorted(remaining & program_ids())))
        time.sleep(0.05)
else:
    raise SystemExit("usage: wait-bpf-programs.py list | difference AFTER BEFORE | wait FILE")
