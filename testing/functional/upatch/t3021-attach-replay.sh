#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3021 -- `shirudo upatch replay` runs the attach script of a .upatch
# file over a recording of the dumps a run made in another network
# namespace, and prints the plan the script returns for the devices of
# that namespace, as text and as JSON. A changed script gives its own
# plan over the same recording, a script that asks for a dump or a build
# ID the recording does not hold gives none, and neither does a file that
# is no recording or a upatch without a script. A build ID a script reads
# comes from the recording, whatever file the path names. A plan's policy
# labels are
# printed by path, and refused for a upatch that does not declare the
# policy maps. The links a plan puts into files are printed in a section
# of their own. The recording is one the test helper writes as `upatch
# plan --record` does on a target.
# Needs clang, OpenSSL with ML-DSA-87, a private network namespace and
# veth and dummy devices (skips otherwise).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build
H="$(pwd)/helper/test-attach-script"
LIB="$(pwd)/../bpf/lib/netdev.lua"
FIXTURE="$(pwd)/fixtures/attach-maps"
LABELS="$(pwd)/fixtures/attach-labels"
# The build ID of the fixture's label for one build.
LABEL_BUILD=9512711d8b820c749301e4109ee03871a32a8404

command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -x "$H" ] || test_skip_all "test-attach-script not built (make -C testing test-helpers)"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"
command -v ip >/dev/null 2>&1 || test_skip_all "no ip"
command -v unshare >/dev/null 2>&1 || test_skip_all "no unshare"
if unshare --net true 2>/dev/null; then
	NS="unshare --net"
elif unshare --user --map-root-user --net true 2>/dev/null; then
	NS="unshare --user --map-root-user --net"
else
	test_skip_all "no private network namespace"
fi
# shellcheck disable=SC2086 # a command with its options, to be split
$NS sh -c 'ip link add d0 type dummy && ip link add v0 type veth peer name v1' \
	2>/dev/null || test_skip_all "no dummy or veth devices"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

openssl req -x509 -newkey ML-DSA-87 -nodes -keyout "$WORK/k.pem" \
	-outform DER -out "$WORK/c.der" -days 1 -subj "/CN=t3021" \
	>/dev/null 2>&1 || test_skip_all "openssl ML-DSA keygen failed (needs OpenSSL >= 3.5)"

case "$SHB" in
/*) SHIRUDO_BUILD="$SHB" ;;
*)  SHIRUDO_BUILD="$(pwd)/$SHB" ;;
esac
export SHIRUDO_BUILD H LIB FIXTURE LABELS WORK

# build <dir>: the fixture's program with the script that is in <dir>.
build() {
	cp "$FIXTURE.bpf.c" "$WORK/$1/attach-maps.bpf.c" &&
	( cd .. && "$SHIRUDO_BUILD" "$WORK/$1/attach-maps.bpf.c" \
		-o "$WORK/$1/u.upatch" --vmlinux vendor/linux/vmlinux.h \
		--name t3021 --key "$WORK/k.pem" --cert "$WORK/c.der" ) \
		>"$WORK/$1/build.log" 2>&1
}

replay() {
	"$S" upatch replay "$@"
}

mkdir "$WORK/node" "$WORK/dummies" "$WORK/addresses" "$WORK/plain" "$WORK/labeling" \
	"$WORK/builds"
cp "$FIXTURE.lua" "$WORK/node/attach-maps.lua"
build node || test_skip_all "build failed (clang/headers?)"

# The script selects the veth ends called mapt and a digit, and writes
# the MTU of each under its index.
# shellcheck disable=SC2086 # a command with its options, to be split
$NS sh -c '
	ip link add mapt0 type veth peer name mapt1 &&
	ip link add d0 type dummy &&
	ip link set dev mapt1 mtu 9000 &&
	for dev in mapt0 mapt1 d0; do
		ip -o link show dev $dev | cut -d: -f1 >"$WORK/$dev.ifindex" || exit 1
	done &&
	"$H" "--upatch=$WORK/node/u.upatch" "--record=$WORK/node.rec" event attach \
		mtu_in=tcx/ingress - "$LIB" "$FIXTURE.lua" >"$WORK/node.plan"
' || test_skip_all "no recording of a private network namespace"
read -r MAPT0 <"$WORK/mapt0.ifindex"
read -r MAPT1 <"$WORK/mapt1.ifindex"
read -r D0 <"$WORK/d0.ifindex"
# A plan has its links by device index and its entries by key.
if [ "$MAPT0" -lt "$MAPT1" ]; then
	LOW=$MAPT0 LOW_MTU=dc050000 HIGH=$MAPT1 HIGH_MTU=28230000
else
	LOW=$MAPT1 LOW_MTU=28230000 HIGH=$MAPT0 HIGH_MTU=dc050000
fi
LOW_KEY=$(printf '%02x000000' "$LOW")
HIGH_KEY=$(printf '%02x000000' "$HIGH")

test_expect_success 'replay prints the plan a script returns over a recording' '
	replay "$WORK/node/u.upatch" "$WORK/node.rec" >"$WORK/text.out" &&
	payload=$(sed -n "s/^Payload sha256: *//p" "$WORK/text.out") &&
	[ ${#payload} -eq 64 ] &&
	{
		printf "%-22s %s\n" "Path:" "$WORK/node/u.upatch" "Name:" t3021 \
			"Payload sha256:" "$payload" "Recording:" "$WORK/node.rec" &&
		printf "\nDevice links (2):\n" &&
		printf "  %-24s  %-11s  %-10s  %s\n" PROGRAM SECTION IFINDEX "ON REFUSAL" \
			mtu_in tcx/ingress "$LOW" fail mtu_in tcx/ingress "$HIGH" fail &&
		printf "\nMap entries (4):\n" &&
		printf "  %-24s  %-8s  %s\n" MAP KEY VALUE \
			dev_mtu "$LOW_KEY" "$LOW_MTU" dev_mtu "$HIGH_KEY" "$HIGH_MTU" \
			dev_seen "$LOW_KEY" "$LOW_MTU" dev_seen "$HIGH_KEY" "$HIGH_MTU" &&
		printf "\nOwned maps (1):\n  dev_seen\n" &&
		printf "\nPolicy labels (0):\n  none\n"
	} >"$WORK/text.want" &&
	cmp "$WORK/text.out" "$WORK/text.want"
'

test_expect_success 'replay gives the links and entries the run on the node gave' '
	{
		sed -n "s/^  \(mtu_in\) *tcx\/ingress *\([0-9]*\) *\(fail\)$/link \1 \2 \3/p" "$WORK/text.out" &&
		sed -n "s/^  \(dev_[a-z]*\) *\([0-9a-f]\{8\}\)  \([0-9a-f]\{8\}\)$/map \1 \2 \3/p" "$WORK/text.out" &&
		echo "owned dev_seen"
	} >"$WORK/text.plan" &&
	cmp "$WORK/text.plan" "$WORK/node.plan"
'

test_expect_success 'replay --json gives the same plan with each key and value whole' '
	replay "$WORK/node/u.upatch" "$WORK/node.rec" --json >"$WORK/json.out" &&
	python3 -c "
import json, sys
text = open(sys.argv[1]).read()
assert text.startswith(\"{\\\"schema\\\":1,\"), text[:40]
d = json.loads(text)
work, low, high = sys.argv[2], int(sys.argv[3]), int(sys.argv[5])
mtu = {low: sys.argv[4], high: sys.argv[6]}
assert d[\"path\"] == work + \"/node/u.upatch\", d
assert d[\"name\"] == \"t3021\" and len(d[\"payload_sha256\"]) == 64, d
assert d[\"recording\"] == work + \"/node.rec\", d
link = lambda i: {\"program\": \"mtu_in\", \"section\": \"tcx/ingress\",
                  \"ifindex\": i, \"on_refusal\": \"fail\"}
assert d[\"links\"] == [link(low), link(high)], d[\"links\"]
entry = lambda m, i: {\"map\": m, \"key\": \"%02x000000\" % i, \"value\": mtu[i]}
assert d[\"map_entries\"] == [
    entry(\"dev_mtu\", low), entry(\"dev_mtu\", high),
    entry(\"dev_seen\", low), entry(\"dev_seen\", high),
], d[\"map_entries\"]
assert d[\"owned_maps\"] == [\"dev_seen\"], d
assert d[\"policy_labels\"] == [], d
" "$WORK/json.out" "$WORK" "$LOW" "$LOW_MTU" "$HIGH" "$HIGH_MTU"
'

cat >"$WORK/dummies/attach-maps.lua" <<'LUA'
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
function attach(input)
	local plan = { links = {} }

	for _, dev in ipairs(netdev.list()) do
		if dev.kind == "dummy" then
			plan.links[#plan.links + 1] = {
				program = "mtu_in", ifindex = dev.ifindex, on_refusal = "skip",
			}
		end
	end
	return plan
end
LUA

test_expect_success 'a changed script gives its plan over the same recording' '
	build dummies &&
	replay "$WORK/dummies/u.upatch" "$WORK/node.rec" >"$WORK/dummies.out" &&
	grep -q "^Device links (1):\$" "$WORK/dummies.out" &&
	grep -q "^  mtu_in  *tcx/ingress  $D0  *skip\$" "$WORK/dummies.out" &&
	grep -A1 "^Map entries (0):\$" "$WORK/dummies.out" | grep -q "^  none\$" &&
	grep -A1 "^Owned maps (0):\$" "$WORK/dummies.out" | grep -q "^  none\$"
'

cat >"$WORK/labeling/attach-maps.lua" <<'LUA'
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
function attach(input)
	return { links = {}, labels = { { path = "/usr/sbin/nginx", bit = 0x4 } } }
end
LUA

test_expect_success 'a plan labels no file for a upatch that does not declare the policy maps' '
	build labeling &&
	! replay "$WORK/labeling/u.upatch" "$WORK/node.rec" \
		>"$WORK/labeling.out" 2>"$WORK/labeling.err" &&
	! test -s "$WORK/labeling.out" &&
	grep -q "the plan labels a file, and the upatch does not declare shirudo.s policy maps" \
		"$WORK/labeling.err"
'

test_expect_success 'replay prints the files a plan labels, by path, build ID and bit' '
	( cd .. && "$SHIRUDO_BUILD" "$LABELS.bpf.c" -o "$WORK/labels.upatch" \
		--vmlinux vendor/linux/vmlinux.h --name t3021-labels \
		--key "$WORK/k.pem" --cert "$WORK/c.der" ) >"$WORK/labels.log" 2>&1 &&
	replay "$WORK/labels.upatch" "$WORK/node.rec" >"$WORK/labels.out" &&
	{
		printf "\nPolicy labels (6):\n" &&
		printf "  %-35s  %-40s  %s\n" PATH "BUILD ID" BIT \
			/tmp/shirudo-attach-labels/absent none 0x10 \
			"/tmp/shirudo-attach-labels/built-*" "$LABEL_BUILD" 0x20 \
			/tmp/shirudo-attach-labels/denied none 0x8 \
			/tmp/shirudo-attach-labels/server none 0x1 \
			/tmp/shirudo-attach-labels/server none 0x4 \
			"/tmp/shirudo-attach-labels/worker-*" none 0x2
	} >"$WORK/labels.want" &&
	{ echo && sed -n "/^Policy labels/,\$p" "$WORK/labels.out"; } >"$WORK/labels.got" &&
	cmp "$WORK/labels.got" "$WORK/labels.want" >&2 &&
	replay "$WORK/labels.upatch" "$WORK/node.rec" --json >"$WORK/labels.json" &&
	python3 -c "
import json, sys
d = json.load(open(sys.argv[1]))
at = \"/tmp/shirudo-attach-labels/\"
label = lambda name, bit, build=None: {\"path\": at + name, \"build_id\": build, \"bit\": bit}
assert d[\"links\"] == [] and d[\"policy_labels\"] == [
    label(\"absent\", 16), label(\"built-*\", 32, sys.argv[2]), label(\"denied\", 8),
    label(\"server\", 1), label(\"server\", 4), label(\"worker-*\", 2),
], d
" "$WORK/labels.json" "$LABEL_BUILD"
'

cat >"$WORK/addresses/attach-maps.lua" <<'LUA'
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
local RTM_GETADDR = 22

function attach(input)
	netdev.list()
	shirudo.nl_dump(0, RTM_GETADDR, string.rep("\0", 8))
	return { links = {} }
end
LUA

test_expect_success 'a script that asks for a dump the recording lacks gives no plan' '
	build addresses &&
	! replay "$WORK/addresses/u.upatch" "$WORK/node.rec" \
		>"$WORK/addresses.out" 2>"$WORK/addresses.err" &&
	! test -s "$WORK/addresses.out" &&
	grep -q "nl_dump: the recording holds no answer to this request" "$WORK/addresses.err" &&
	grep -q "^upatch replay: the attach script of .*/addresses/u.upatch gave no plan: it failed\$" \
		"$WORK/addresses.err"
'

OLD_BUILD=efc4812f935ee066c5c41b71cf048241635f9e5b
NEW_BUILD=554fc285c9bb1168d5a7d640cdecfd44de3647b9

# library <file> <build-id>: an ELF file of one note segment with the build ID.
library() {
	python3 -c "
import struct, sys
note = struct.pack(\"<III\", 4, 20, 3) + b\"GNU\\0\" + bytes.fromhex(sys.argv[2])
ehdr = b\"\\x7fELF\\x02\\x01\\x01\" + bytes(9) + struct.pack(
    \"<HHIQQQIHHHHHH\", 3, 62, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
phdr = struct.pack(\"<IIQQQQQQ\", 4, 0, 120, 0, 0, len(note), len(note), 4)
open(sys.argv[1], \"wb\").write(ehdr + phdr + note)
" "$1" "$2"
}

cat >"$WORK/builds/attach-maps.lua" <<LUA
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
function attach(input)
	local found = shirudo.build_id("$WORK/libtest.so")
	local none = shirudo.build_id("$WORK/absent.so")

	if found ~= "$OLD_BUILD" or none ~= nil then
		error("found " .. tostring(found) .. " and " .. tostring(none))
	end
	return { links = {} }
end
LUA

test_expect_success 'a build ID comes from the recording, whatever file the path names' '
	build builds &&
	library "$WORK/libtest.so" "$OLD_BUILD" &&
	"$H" "--upatch=$WORK/builds/u.upatch" "--record=$WORK/builds.rec" event attach \
		mtu_in=tcx/ingress - "$LIB" "$WORK/builds/attach-maps.lua" &&
	library "$WORK/libtest.so" "$NEW_BUILD" &&
	library "$WORK/absent.so" "$NEW_BUILD" &&
	! "$H" "--upatch=$WORK/builds/u.upatch" event attach mtu_in=tcx/ingress - "$LIB" \
		"$WORK/builds/attach-maps.lua" 2>"$WORK/builds.now" &&
	grep -q "found $NEW_BUILD and $NEW_BUILD" "$WORK/builds.now" &&
	replay "$WORK/builds/u.upatch" "$WORK/builds.rec" >"$WORK/builds.out" &&
	grep -A1 "^Device links (0):\$" "$WORK/builds.out" | grep -q "^  none\$"
'

test_expect_success 'a script that asks for a build ID the recording lacks gives no plan' '
	! replay "$WORK/builds/u.upatch" "$WORK/node.rec" \
		>"$WORK/lacking.out" 2>"$WORK/lacking.err" &&
	! test -s "$WORK/lacking.out" &&
	grep -q "build_id: the recording holds no build ID of $WORK/libtest.so" \
		"$WORK/lacking.err" &&
	grep -q "^upatch replay: the attach script of .*/builds/u.upatch gave no plan: it failed\$" \
		"$WORK/lacking.err"
'

test_expect_success 'replay prints the links a plan puts into files' '
	mkdir "$WORK/probes" &&
	cat >"$WORK/probes/t.bpf.c" <<EOF &&
// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "attach.h"

char _license[] SEC("license") = "Dual BSD/GPL";

const struct attach_manifest manifest SEC(".rodata") = {
	.magic = ATTACH_MANIFEST_MAGIC,
	.version = UPATCH_ATTACH_SCRIPT_VERSION,
	.language = UPATCH_ATTACH_LANG_LUA,
	.api_version = 1,
	.sources = { "attach.lua" },
	.entrypoint = "attach",
};

SEC("uprobe")
int on_call(struct pt_regs *ctx)
{
	return 0;
}
EOF
	cat >"$WORK/probes/attach.lua" <<EOF &&
function attach(input)
	return { links = { {
		program = "on_call", file = "/usr/lib/libssl.so.3", build_id = "9512711d",
		offset = 0x35920, cookie = 0x78008b, expect = "\\243\\15", on_refusal = "skip",
	} } }
end
EOF
	( cd .. && "$SHIRUDO_BUILD" "$WORK/probes/t.bpf.c" \
		-o "$WORK/probes/u.upatch" --vmlinux vendor/linux/vmlinux.h \
		--name t3021-probes --key "$WORK/k.pem" --cert "$WORK/c.der" ) \
		>"$WORK/probes/build.log" 2>&1 &&
	"$H" "--upatch=$WORK/probes/u.upatch" "--record=$WORK/probes.rec" load attach \
		on_call=uprobe - "$WORK/probes/attach.lua" >/dev/null &&
	replay "$WORK/probes/u.upatch" "$WORK/probes.rec" >"$WORK/probes.out" &&
	grep -A1 "^Device links (0):\$" "$WORK/probes.out" | grep -q "^  none\$" &&
	grep -A1 "^Uprobe links (1):\$" "$WORK/probes.out" |
		grep -q "^  PROGRAM  *SECTION  *OFFSET  *COOKIE  *ON REFUSAL  *BUILD ID  *FILE\$" &&
	grep -q "^  on_call  *uprobe  *0x35920  *0x78008b  *skip  *9512711d  /usr/lib/libssl.so.3\$" \
		"$WORK/probes.out" &&
	replay "$WORK/probes/u.upatch" "$WORK/probes.rec" --json | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d[\"links\"] == [], d
assert d[\"uprobe_links\"] == [{
    \"program\": \"on_call\", \"section\": \"uprobe\",
    \"file\": \"/usr/lib/libssl.so.3\", \"build_id\": \"9512711d\",
    \"offset\": 219424, \"cookie\": 7864459, \"expect\": \"f30f\",
    \"on_refusal\": \"skip\"}], d
"
'

test_expect_success 'a file that is no recording gives no plan' '
	head -c 100 "$WORK/node.rec" >"$WORK/cut.rec" &&
	! replay "$WORK/node/u.upatch" "$WORK/cut.rec" >"$WORK/cut.out" 2>"$WORK/cut.err" &&
	! test -s "$WORK/cut.out" &&
	grep -q "^upatch replay: .*/cut.rec is no attach recording\$" "$WORK/cut.err" &&
	! replay "$WORK/node/u.upatch" "$WORK/node/u.upatch" >"$WORK/swap.out" 2>"$WORK/swap.err" &&
	grep -q "/node/u.upatch is no attach recording\$" "$WORK/swap.err" &&
	! replay "$WORK/node/u.upatch" "$WORK/absent.rec" 2>"$WORK/absent.err" &&
	grep -q "^upatch replay: .*/absent.rec: No such file or directory\$" "$WORK/absent.err"
'

cat >"$WORK/plain/t.bpf.c" <<'SRC'
// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("fentry/do_nanosleep")
int BPF_PROG(t3021_plain_fn)
{
	return 0;
}
SRC

test_expect_success 'a upatch without an attach script has no plan to replay' '
	( cd .. && "$SHIRUDO_BUILD" "$WORK/plain/t.bpf.c" -o "$WORK/plain/u.upatch" \
		--vmlinux vendor/linux/vmlinux.h --name t3021-plain \
		--key "$WORK/k.pem" --cert "$WORK/c.der" ) >"$WORK/plain/build.log" 2>&1 &&
	! replay "$WORK/plain/u.upatch" "$WORK/node.rec" >"$WORK/plain.out" 2>"$WORK/plain.err" &&
	! test -s "$WORK/plain.out" &&
	grep -q "^upatch replay: .*/plain/u.upatch has no attach script\$" "$WORK/plain.err"
'

# status <want> <command>...: the command exits with that status.
status() {
	want=$1
	shift
	"$@" >/dev/null 2>"$WORK/status.err"
	[ $? -eq "$want" ]
}

test_expect_success 'replay takes a upatch and a recording and nothing else' '
	status 2 replay &&
	grep -q "^upatch replay: takes <file> and <recording>\$" "$WORK/status.err" &&
	status 2 replay "$WORK/node/u.upatch" &&
	status 2 replay "$WORK/node/u.upatch" "$WORK/node.rec" extra &&
	replay --help 2>&1 |
		grep -q "^usage: shirudo upatch replay <file> <recording> \[--json\]\$"
'

test_done
