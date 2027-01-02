# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

"""Check the Rust CO-RE fixture's map after triggering its fentry hook."""

import json
import os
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
