#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7014 -- bpm tree append publishes the add of a package's config upatch
# after its base and the delete before it, whatever the order of their
# Beefile entries, as a target applies the operations in seq order.
# Needs clang, shirudo-build, python3 and an OpenSSL >= 3.5 (ML-DSA).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build

command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"
openssl list -public-key-algorithms 2>/dev/null | grep -qi 'ML-DSA' ||
	test_skip_all "openssl without ML-DSA (needs OpenSSL >= 3.5)"

REPO=$(cd .. && pwd)
case "$SHB" in
/*) B="$SHB" ;;
*)  B="$REPO/${SHB#../}" ;;
esac
S="$REPO/shirudo"

WORK=$(mktemp -d)
SERVER_PID=
cleanup() {
	[ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null || :
	rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

"$S" genkey --keys-dir "$WORK/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed"

export SHIRUDO_BUILD="$B" BPM_OCI_SCHEME=http
export REGISTRY_AUTH_FILE="$WORK/absent-auth.json" NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
unset BPM_OCI_CA_FILE BPM_OCI_USERNAME BPM_OCI_PASSWORD

# The config comes first in the Beefile, and first in name order too.
PKG=$WORK/t7014
mkdir -p "$PKG" &&
ln -s "$REPO/vendor" "$PKG/vendor" &&
ln -s "$REPO/bpf" "$PKG/bpf" &&
cp fixtures/config.bpf.c fixtures/config-base.bpf.c fixtures/config.h \
	"$PKG/" &&
cat >"$PKG/Beefile" <<\EOT || test_skip_all "cannot write the package sources"
[package]
name = "t7014"

[[upatches]]
source = "config.bpf.c"

[upatches.config]
base = "config-base"
map = "config_slots"
key = 0

[upatches.tree]
id = "config"

[[upatches]]
source = "config-base.bpf.c"

[upatches.tree]
id = "config-base"
EOT

test_expect_success 'bpm build packages a base and its config' '
	( cd "$WORK" && "$S" bpm build t7014 --version 1.0.0 \
		--keys-dir "$WORK/keys" ) >&2 &&
	test -s "$WORK/t7014-1.0.0.bee"
'
[ -s "$WORK/t7014-1.0.0.bee" ] || test_done

PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
REG="$WORK/registry"
python3 ./helper/test-oci-registry.py --root "$REG" --port "$PORT" --writable \
	--log "$WORK/requests.log" --ready-file "$WORK/ready" &
SERVER_PID=$!
i=0
while [ ! -e "$WORK/ready" ]; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || test_skip_all "registry fixture did not start"
	sleep .05
done
TREE="oci://127.0.0.1:$PORT/ns/tree"

# Append the package with the rest of the arguments, and print the seq,
# op and id of every operation of the tree it leaves, a line each. The
# operations are in its segments, which show --walk prints before the
# head.
append() {
	"$S" bpm tree append "$WORK/t7014-1.0.0.bee" "$TREE" --tree-id t7014 \
		--keys-dir "$WORK/keys" "$@" >/dev/null &&
	"$S" bpm tree show "$TREE" --cert "$WORK/keys/cert.der" --walk \
		>"$WORK/walk" &&
	python3 - "$WORK/walk" <<'PY'
import json, sys
ops = {}
for line in open(sys.argv[1]):
    for op in json.loads(line)["document"].get("operations", []):
        ops[op["seq"]] = op
for seq in sorted(ops):
    print(seq, ops[seq]["op"], ops[seq]["id"])
PY
}

test_expect_success 'an add publishes the base before its config' '
	append >"$WORK/got" &&
	printf "%s\n" "1 add config-base" "2 add config" >"$WORK/want" &&
	diff -u "$WORK/want" "$WORK/got" >&2
'

test_expect_success 'a delete publishes the config before its base' '
	append --op delete >"$WORK/got" &&
	printf "%s\n" "1 add config-base" "2 add config" \
		"3 delete config" "4 delete config-base" >"$WORK/want" &&
	diff -u "$WORK/want" "$WORK/got" >&2
'

test_done
