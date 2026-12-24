# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

"""Check the Rust CO-RE fixture's maps after triggering its hooks."""

import errno
import json
import os
import socket
import subprocess
import sys
import tempfile

shirudo = sys.argv[1]
with tempfile.TemporaryFile() as f:
    os.posix_fallocate(f.fileno(), 0, 1_234_567)
    inode = os.fstat(f.fileno()).st_ino

state = json.loads(subprocess.check_output(
    [shirudo, "upatch", "get", "rust-core-e2e", "--json"]))["upatch"]
seen = next(m for m in state["maps"] if m["name"] == "seen")
values = {int(str(e["key"]), 0): int(str(e["value"]), 0)
          for e in seen["entries"]}
assert values[0] == inode, (values, inode)
assert values[1] & os.O_ACCMODE == os.O_RDWR, values
assert values[2] == 4, values
assert values[3] > 0, values
print(f"inode {inode}, flags {values[1]}, kfunc {values[2]}, time {values[3]}")


def blocked():
    upatches = json.loads(subprocess.check_output(
        [shirudo, "upatch", "list", "--json"]))["upatches"]
    return next(u for u in upatches if u["name"] == "rust-core-e2e")["blocked"]


assert blocked() == 0, blocked()
try:
    socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM, 0x5eed)
except OSError as error:
    assert error.errno == errno.EPERM, error
else:
    raise SystemExit("the shield let the probe socket through")
socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM).close()
assert blocked() == 1, blocked()
print("shield blocked 1")
