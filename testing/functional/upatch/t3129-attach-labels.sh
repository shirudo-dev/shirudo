#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3129 -- the plan of an attach script names policy labels, and a load
# ORs each bit into the label of the file at its path or of the regular
# files its pattern matches. The upatch declares the policy maps and has
# no table in a Beefile, and its program reads the bits of an execution
# from them. `upatch plan` prints the labels. status lists a file that
# lacks a bit of the plan under BinariesCovered, a reconcile pass sets
# it, writes no label that already holds its bits and records nothing,
# and an unload leaves the labels. The script is
# testing/fixtures/attach-labels.lua.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-attach-labels
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
PROBE=/run/shirudo/runtime/usr/bin/shirudo-policy-probe
EVENTLOG=/var/lib/shirudo/eventlog
PIN=/run/shirudo/bpffs/upatches/$NAME
DIR=/tmp/shirudo-attach-labels
WORK=

restore()
{
	if [ -e "$PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" \
			>/dev/null 2>&1 || true
	fi
	rm -rf "$DIR" || true
	[ -z "$WORK" ] || rm -rf "$WORK" || true
}
trap restore EXIT
trap 'exit 1' HUP INT TERM

[ -s "$LOAD" ] || test_skip_all "missing attach-labels fixture"
[ -s "$UNLOAD" ] || test_skip_all "missing attach-labels unload fixture"
[ -x "$PROBE" ] || test_skip_all "runtime policy probe is missing"
command -v python3 >/dev/null 2>&1 || test_skip_all "python3 unavailable"

WORK=$(mktemp -d)
rm -rf "$DIR"
mkdir -p "$DIR"
for name in server denied worker-a worker-b other; do
	printf '#!/bin/sh\nexit 0\n' >"$DIR/$name"
	chmod 0755 "$DIR/$name"
done
mkdir "$DIR/worker-dir"
ln -s other "$DIR/worker-link"
"$PROBE" set-policy "$DIR/worker-b" 0x40 ||
	test_skip_all "scratch filesystem cannot store policy xattrs"

# labels <name>=<bits>...: the policy label of each file is the bits, in
# hex, or the file has none where the bits are "none".
labels() {
	python3 - "$DIR" "$@" <<'PY'
import errno
import os
import sys

def policy(path):
    try:
        value = os.getxattr(path, "security.bpf.shirudo.policy",
                            follow_symlinks=False)
    except OSError as error:
        assert error.errno == errno.ENODATA, (path, error)
        return None
    assert len(value) == 8, (path, len(value))
    return int.from_bytes(value, byteorder=sys.byteorder)

for want in sys.argv[2:]:
    name, bits = want.split("=")
    found = policy(os.path.join(sys.argv[1], name))
    expected = None if bits == "none" else int(bits, 16)
    assert found == expected, (name, found, expected)
PY
}

status() {
	"$SHIRUDO_BIN" status
}

test_expect_success 'a load labels the files the plan of the script names' '
	"$SHIRUDO_BIN" upatch load "$LOAD" &&
	labels server=5 denied=8 worker-a=2 worker-b=42 other=none \
		worker-dir=none worker-link=none
'

test_expect_success 'the program reads the bit of an execution from the shared map' '
	"$DIR/server" &&
	{ ! "$DIR/denied" >/dev/null 2>&1 || {
		echo "the labeled file was executed" >&2; false;
	}; }
'

test_expect_success 'plan prints the labels by path and then by bit' '
	"$SHIRUDO_BIN" upatch plan "$NAME" >"$WORK/plan.out" &&
	{
		printf "\nPolicy labels (5):\n" &&
		printf "  %-35s  %s\n" PATH BIT \
			"$DIR/absent" 0x10 "$DIR/denied" 0x8 "$DIR/server" 0x1 \
			"$DIR/server" 0x4 "$DIR/worker-*" 0x2
	} >"$WORK/plan.want" &&
	{ echo && sed -n "/^Policy labels/,\$p" "$WORK/plan.out"; } |
		cmp - "$WORK/plan.want" >&2 &&
	"$SHIRUDO_BIN" upatch plan "$NAME" --json | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d[\"policy_labels\"][2:4] == [
    {\"path\": sys.argv[1] + \"/server\", \"bit\": 1},
    {\"path\": sys.argv[1] + \"/server\", \"bit\": 4},
], d
" "$DIR"
'

test_expect_success 'status finds the bits of the plan on every file' '
	! status | grep -q "BinariesCovered *WARN .*$NAME on "
'

# A package upgrade leaves a new inode at the path, which has no label.
test_expect_success 'a file that replaces a labeled one is listed until a pass labels it' '
	cp "$DIR/server" "$DIR/server.new" &&
	mv "$DIR/server.new" "$DIR/server" &&
	labels server=none &&
	status | grep -q "BinariesCovered *WARN .*$NAME on $DIR/server (no policy label)" &&
	"$SHIRUDO_BIN" status --json | grep -q "\"status\": *\"degraded\"" &&
	records=$(wc -l <"$EVENTLOG") &&
	"$SHIRUDO_BIN" upatch reconcile &&
	labels server=5 &&
	[ "$(wc -l <"$EVENTLOG")" -eq "$records" ] &&
	! status | grep -q "BinariesCovered *WARN .*$NAME on "
'

test_expect_success 'a file that comes to match the pattern is labeled by the next pass' '
	printf "#!/bin/sh\nexit 0\n" >"$DIR/worker-c" &&
	status | grep -q "BinariesCovered *WARN .*$NAME on $DIR/worker-c (no policy label)" &&
	"$SHIRUDO_BIN" upatch reconcile &&
	labels worker-c=2 worker-a=2 worker-b=42 other=none &&
	! status | grep -q "BinariesCovered *WARN .*$NAME on "
'

test_expect_success 'a pass writes no label that holds its bits' '
	before=$(stat -c %z "$DIR/server" "$DIR/worker-a" "$DIR/denied") &&
	"$SHIRUDO_BIN" upatch reconcile &&
	[ "$(stat -c %z "$DIR/server" "$DIR/worker-a" "$DIR/denied")" = "$before" ]
'

test_expect_success 'an unload leaves the labels and the program no longer reads them' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" &&
	labels server=5 denied=8 worker-a=2 worker-b=42 worker-c=2 &&
	"$DIR/denied"
'

test_done
