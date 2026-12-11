#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3023 -- signed attach scripts: `shirudo build` embeds the Lua sources an
# attach manifest names, in its order, from beside the program or else
# from shirudo's library, with the names of the programs a script can
# name, `shirudo upatch info` reports them offline, and the build refuses
# a manifest it cannot embed whole. A script reads the variables of its
# upatch's .rodata as input.rodata, and shirudo encodes a key or a value
# its plan gives as a table by the type the upatch declares for the map.
# A uprobe or uretprobe section that names no binary builds with a
# manifest, its plan puts the program into a file by build ID, offset and
# cookie, and its export function reads the links shirudo found there.
# Needs clang + shirudo-build (skips otherwise).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build

command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"
[ -e ../vendor/libbpf/bpf/bpf_helpers.h ] || test_skip_all "no vendored bpf headers"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# shirudo signs with ML-DSA-87 only (needs OpenSSL >= 3.5 to mint it).
openssl req -x509 -newkey ML-DSA-87 -nodes -keyout "$WORK/k.pem" \
	-outform DER -out "$WORK/c.der" -days 1 -subj "/CN=t3023" \
	>/dev/null 2>&1 || test_skip_all "openssl ML-DSA keygen failed (needs OpenSSL >= 3.5)"

case "$SHB" in
/*) B="$SHB" ;;
*)  B="$(pwd)/$SHB" ;;
esac

# program <dir> <manifests> [<function>]: an fentry and an fexit program
# that declare them, the second under <function> when given.
program() {
	mkdir -p "$1" &&
	cat >"$1/t.bpf.c" <<EOF
// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "attach.h"

char _license[] SEC("license") = "Dual BSD/GPL";

$2

SEC("fentry/do_nanosleep")
int BPF_PROG(t3023_marker_fn)
{
	return 0;
}

SEC("fexit/do_nanosleep")
int BPF_PROG(${3:-t3023_after_fn})
{
	return 0;
}
EOF
}

# manifest <name> <sources> <function> [<export function>]
manifest() {
	cat <<EOF
const struct attach_manifest $1 SEC(".rodata") = {
	.magic = ATTACH_MANIFEST_MAGIC,
	.version = UPATCH_ATTACH_SCRIPT_VERSION,
	.language = UPATCH_ATTACH_LANG_LUA,
	.api_version = 1,
	.sources = { $2 },
	.entrypoint = "$3",
	.export = "${4:-}",
};
EOF
}

build() {
	( cd .. && "$B" "$1/t.bpf.c" -o "$1/u.upatch" \
		--vmlinux vendor/linux/vmlinux.h --name t3023 \
		--key "$WORK/k.pem" --cert "$WORK/c.der" ) >"$1/build.log" 2>&1
}

# refused <dir> <message>: the build fails with it and writes nothing.
refused() {
	! build "$1" && grep -q "$2" "$1/build.log" && [ ! -e "$1/u.upatch" ]
}

lua() {
	mkdir -p "$1/lib" &&
	printf 'function helper() return {} end\n' >"$1/lib/helper.lua" &&
	printf 'function attach(input) return helper() end\n' >"$1/attach.lua"
}

program "$WORK/ok" "$(manifest t3023_attach '"lib/helper.lua", "attach.lua"' attach)"
lua "$WORK/ok"
build "$WORK/ok" || test_skip_all "build failed (clang/headers?)"

test_expect_success 'upatch info --json reports the signed attach script' '
	"$S" upatch info "$WORK/ok/u.upatch" --json 2>/dev/null |
	python3 -c "
import json, os, sys
d = json.load(sys.stdin)
script = d[\"attach_script\"]
assert script[\"language\"] == \"lua\", script
assert script[\"api_version\"] == 1, script
assert script[\"entrypoint\"] == \"attach\", script
assert script[\"export\"] is None, script
names = [s[\"source_file\"] for s in script[\"sources\"]]
assert names == [\"lib/helper.lua\", \"attach.lua\"], names
for s in script[\"sources\"]:
    size = os.path.getsize(os.path.join(sys.argv[1], s[\"source_file\"]))
    assert s[\"source_len\"] == size, s
assert script[\"programs\"] == [
    {\"name\": \"t3023_marker_fn\", \"section\": \"fentry/do_nanosleep\",
     \"runs_before\": [], \"runs_after\": []},
    {\"name\": \"t3023_after_fn\", \"section\": \"fexit/do_nanosleep\",
     \"runs_before\": [], \"runs_after\": []},
], script
" "$WORK/ok"
'

test_expect_success 'upatch info lists the sources in the order they load' '
	"$S" upatch info "$WORK/ok/u.upatch" >"$WORK/ok/info" 2>/dev/null &&
	sed -n "/^Attach script:/,\$p" "$WORK/ok/info" >"$WORK/ok/section" &&
	grep -q "^  Language: *lua\$" "$WORK/ok/section" &&
	grep -q "^  API version: *1\$" "$WORK/ok/section" &&
	grep -q "^  Entrypoint: *attach\$" "$WORK/ok/section" &&
	grep -q "^  Export: *none\$" "$WORK/ok/section" &&
	grep -q "^Attach sources (2):\$" "$WORK/ok/section" &&
	grep "Source file:" "$WORK/ok/section" >"$WORK/ok/files" &&
	grep "Source length:" "$WORK/ok/section" >"$WORK/ok/lengths" &&
	sed -n 1p "$WORK/ok/files" | grep -q "^  Source file: *lib/helper.lua\$" &&
	sed -n 1p "$WORK/ok/lengths" | grep -q "^  Source length: *32 bytes\$" &&
	sed -n 2p "$WORK/ok/files" | grep -q "^  Source file: *attach.lua\$" &&
	sed -n 2p "$WORK/ok/lengths" | grep -q "^  Source length: *43 bytes\$"
'

test_expect_success 'upatch info lists the programs a script can name with their sections' '
	sed -n "/^Attach programs (2):\$/,\$p" "$WORK/ok/section" >"$WORK/ok/programs" &&
	grep "^  Name:" "$WORK/ok/programs" >"$WORK/ok/names" &&
	grep "^  Section:" "$WORK/ok/programs" >"$WORK/ok/sections" &&
	[ "$(wc -l <"$WORK/ok/names")" = 2 ] &&
	sed -n 1p "$WORK/ok/names" | grep -q "^  Name: *t3023_marker_fn\$" &&
	sed -n 1p "$WORK/ok/sections" | grep -q "^  Section: *fentry/do_nanosleep\$" &&
	sed -n 2p "$WORK/ok/names" | grep -q "^  Name: *t3023_after_fn\$" &&
	sed -n 2p "$WORK/ok/sections" | grep -q "^  Section: *fexit/do_nanosleep\$"
'

test_expect_success 'the signed sources are the bytes of the files' '
	python3 - "$WORK/ok" <<EOF
import sys
blob = open(sys.argv[1] + "/u.upatch", "rb").read()
for name in ("lib/helper.lua", "attach.lua"):
    assert open(sys.argv[1] + "/" + name, "rb").read() in blob, name
EOF
'

test_expect_success 'a upatch without a manifest carries no attach script' '
	program "$WORK/none" "" &&
	build "$WORK/none" &&
	"$S" upatch info "$WORK/none/u.upatch" --json 2>/dev/null |
	python3 -c "
import json, sys
assert json.load(sys.stdin)[\"attach_script\"] is None
" &&
	"$S" upatch info "$WORK/none/u.upatch" 2>/dev/null |
	sed -n "/^Attach script:/,\$p" | grep -q "^  none\$"
'

test_expect_success 'a source that is missing fails the build' '
	program "$WORK/missing" "$(manifest m "\"attach.lua\", \"gone.lua\"" attach)" &&
	lua "$WORK/missing" &&
	refused "$WORK/missing" "attach source gone.lua is neither at .*/missing/gone.lua nor at .*/bpf/lib/gone.lua"
'

H=helper/test-attach-script
settings='const volatile struct {
	__u32 mtu;
	char dev[16];
} t3023_settings = { 1400, "uplink0" };'

test_expect_success 'a script reads the .rodata variables its upatch was built with' '
	[ -x "$H" ] &&
	program "$WORK/rodata" "$(manifest m "\"attach.lua\"" attach)
$settings" &&
	cat >"$WORK/rodata/attach.lua" <<EOF &&
function attach(input)
	local settings = input.rodata.t3023_settings

	assert(input.rodata.m:len() > 0 and input.rodata.absent == nil)
	return { links = {}, maps = { {
		map = "dev_mtu",
		key = settings:cstring(4, 16),
		value = shirudo.u32le(settings:u32(0)),
	} } }
end
EOF
	build "$WORK/rodata" &&
	"$H" --upatch="$WORK/rodata/u.upatch" load attach - - \
		"$WORK/rodata/attach.lua" >"$WORK/rodata/plan" &&
	[ "$(cat "$WORK/rodata/plan")" = "map dev_mtu 75706c696e6b30 78050000" ]
'

test_expect_success 'a plan gives a key or a value as a table, encoded by the type of its map' '
	[ -x "$H" ] &&
	mkdir -p "$WORK/typed" &&
	cp fixtures/map-types.bpf.c "$WORK/typed/t.bpf.c" &&
	build "$WORK/typed" &&
	cat >"$WORK/typed/attach.lua" <<EOF &&
function attach(input)
	return { links = {}, maps = {
		{ map = "by_index", key = 7, value = -2 },
		{ map = "routes", value = "\\7\\0\\0\\0",
		  key = { prefixlen = 24, addr = { 10, 0, 1 } } },
		{ map = "tags", key = "eth0\\0\\0\\0\\0", value = { { 1, 2 }, { 3 } } },
		{ map = "rules", key = { addr = "\\10\\0\\0\\1", port = 443 },
		  value = { u8 = 255, s8 = -128, u64 = "18446744073709551615",
			    verdict = "VERDICT_DROP", label = "uplink" } },
	} }
end
EOF
	"$H" --upatch="$WORK/typed/u.upatch" load attach - - \
		"$WORK/typed/attach.lua" >"$WORK/typed/plan" &&
	sed -n 1p "$WORK/typed/plan" | grep -qx "map by_index 07000000 feffffffffffffff" &&
	sed -n 2p "$WORK/typed/plan" | grep -qx "map routes 180000000a000100 07000000" &&
	sed -n 3p "$WORK/typed/plan" |
		grep -q "^map rules 0a000001bb01 ff80000000000000ffffffffffffffff0\{24\}07000000" &&
	sed -n 4p "$WORK/typed/plan" | grep -qx "map tags 6574683000000000 0100020003000000"
'

test_expect_success 'a table with a field its type has no member for is no plan' '
	[ -x "$H" ] &&
	cat >"$WORK/typed/wrong.lua" <<EOF &&
function attach(input)
	return { links = {}, maps = {
		{ map = "rules", key = { adr = "\\10\\0\\0\\1" }, value = {} },
	} }
end
EOF
	! "$H" --upatch="$WORK/typed/u.upatch" load attach - - \
		"$WORK/typed/wrong.lua" >"$WORK/typed/wrong.out" 2>"$WORK/typed/wrong.err" &&
	! test -s "$WORK/typed/wrong.out" &&
	grep -q "map entry 1 has a key with the field adr, which its type has no member for" \
		"$WORK/typed/wrong.err"
'

# from_library <upatch>: netdev.lua as shirudo's library has it, signed
# in front of the package's own attach.lua.
from_library() {
	"$S" upatch info "$1" --json 2>/dev/null |
	python3 -c "
import json, sys
sources = json.load(sys.stdin)[\"attach_script\"][\"sources\"]
names = [s[\"source_file\"] for s in sources]
assert names == [\"netdev.lua\", \"attach.lua\"], names
library = open(sys.argv[2], \"rb\").read()
assert sources[0][\"source_len\"] == len(library), sources
assert library in open(sys.argv[1], \"rb\").read()
" "$1" ../bpf/lib/netdev.lua
}

test_expect_success 'a source the package lacks comes from the library' '
	program "$WORK/lib" "$(manifest m "\"netdev.lua\", \"attach.lua\"" attach)" &&
	lua "$WORK/lib" &&
	build "$WORK/lib" &&
	from_library "$WORK/lib/u.upatch"
'

test_expect_success 'a source of the package comes before the library one of its name' '
	program "$WORK/own" "$(manifest m "\"netdev.lua\", \"attach.lua\"" attach)" &&
	lua "$WORK/own" &&
	printf "netdev = {}\n" >"$WORK/own/netdev.lua" &&
	build "$WORK/own" &&
	"$S" upatch info "$WORK/own/u.upatch" 2>/dev/null |
	grep -A1 "^  Source file: *netdev.lua\$" |
	grep -q "^  Source length: *12 bytes\$"
'

test_expect_success 'bpm build takes a source from the library as well' '
	program "$WORK/pkg" "$(manifest m "\"netdev.lua\", \"attach.lua\"" attach)" &&
	lua "$WORK/pkg" &&
	ln -s "$(cd .. && pwd)/vendor" "$WORK/pkg/vendor" &&
	ln -s "$(cd .. && pwd)/bpf" "$WORK/pkg/bpf" &&
	cat >"$WORK/pkg/Beefile" <<-TOML &&
	[package]
	name = "attach-library"
	description = "t3023"
	license = "BSD-2-Clause"

	[[upatches]]
	source = "t.bpf.c"
	TOML
	mkdir -p "$WORK/keys" &&
	cp "$WORK/k.pem" "$WORK/keys/signing_key.pem" &&
	chmod 0600 "$WORK/keys/signing_key.pem" &&
	cp "$WORK/c.der" "$WORK/keys/cert.der" &&
	( cd "$WORK" && "$B" bpm build pkg --version 1.0.0 \
		--keys-dir "$WORK/keys" ) >"$WORK/bpm.log" 2>&1 &&
	tar -xOf "$WORK/attach-library-1.0.0.bee" \
		attach-library-1.0.0/upatches/t.upatch >"$WORK/bpm.upatch" &&
	from_library "$WORK/bpm.upatch"
'

test_expect_success 'an empty source fails the build' '
	program "$WORK/empty" "$(manifest m "\"attach.lua\"" attach)" &&
	true >"$WORK/empty/attach.lua" &&
	refused "$WORK/empty" "read attach source .*attach.lua"
'

test_expect_success 'a source outside the directory of the program fails the build' '
	program "$WORK/up/in" "$(manifest m "\"../attach.lua\"" attach)" &&
	lua "$WORK/up" &&
	refused "$WORK/up/in" "attach source path .* is invalid" &&
	program "$WORK/abs" "$(manifest m "\"/etc/hostname\"" attach)" &&
	refused "$WORK/abs" "attach source path .* is invalid"
'

test_expect_success 'a source named twice fails the build' '
	program "$WORK/twice" "$(manifest m "\"attach.lua\", \"attach.lua\"" attach)" &&
	lua "$WORK/twice" &&
	refused "$WORK/twice" "names .attach.lua. twice"
'

test_expect_success 'a gap in the sources fails the build' '
	program "$WORK/gap" "$(manifest m "\"\", \"attach.lua\"" attach)" &&
	lua "$WORK/gap" &&
	refused "$WORK/gap" "leaves a source empty before .attach.lua." &&
	program "$WORK/nosrc" "$(manifest m "" attach)" &&
	refused "$WORK/nosrc" "names no source"
'

test_expect_success 'a function name that is no Lua identifier fails the build' '
	program "$WORK/ident" "$(manifest m "\"attach.lua\"" "os.exit")" &&
	lua "$WORK/ident" &&
	refused "$WORK/ident" "names no Lua function to call" &&
	program "$WORK/noname" "$(manifest m "\"attach.lua\"" "")" &&
	lua "$WORK/noname" &&
	refused "$WORK/noname" "names no Lua function to call"
'

test_expect_success 'a manifest can name the function that returns a log record' '
	program "$WORK/export" "$(manifest m "\"attach.lua\"" attach report)" &&
	lua "$WORK/export" &&
	build "$WORK/export" &&
	"$S" upatch info "$WORK/export/u.upatch" --json 2>/dev/null |
	python3 -c "
import json, sys
script = json.load(sys.stdin)[\"attach_script\"]
assert script[\"entrypoint\"] == \"attach\", script
assert script[\"export\"] == \"report\", script
" &&
	"$S" upatch info "$WORK/export/u.upatch" 2>/dev/null |
	grep -q "^  Export: *report\$"
'

test_expect_success 'an export function name that is no Lua identifier fails the build' '
	program "$WORK/export-ident" "$(manifest m "\"attach.lua\"" attach "os.exit")" &&
	lua "$WORK/export-ident" &&
	refused "$WORK/export-ident" "names an export function whose name is no Lua identifier"
'

# A function name of 64 characters, one more than the section holds.
long_name=t3023_$(printf '%058d' 0)

test_expect_success 'a program name the script section cannot hold fails the build' '
	program "$WORK/long" "$(manifest m "\"attach.lua\"" attach)" "$long_name" &&
	lua "$WORK/long" &&
	refused "$WORK/long" "program $long_name has a name of more than 63 characters, which an attach script cannot name"
'

test_expect_success 'a upatch without a script takes a program name of any length' '
	program "$WORK/long-none" "" "$long_name" &&
	build "$WORK/long-none"
'

test_expect_success 'a second manifest fails the build' '
	program "$WORK/two" "$(manifest one "\"attach.lua\"" attach)
$(manifest two "\"lib/helper.lua\"" attach)" &&
	lua "$WORK/two" &&
	refused "$WORK/two" "more than one attach manifest"
'

test_expect_success 'another language or API fails the build' '
	program "$WORK/abi" "$(manifest m "\"attach.lua\"" attach | sed "s/api_version = 1/api_version = 2/")" &&
	lua "$WORK/abi" &&
	refused "$WORK/abi" "unsupported attach script ABI"
'

# probes <dir>: a uprobe and a uretprobe program that name no binary, with
# the manifest of a script that puts both into a library of one build.
probes() {
	mkdir -p "$1" &&
	cat >"$1/t.bpf.c" <<EOF &&
// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "attach.h"

char _license[] SEC("license") = "Dual BSD/GPL";

$(manifest m '"attach.lua"' attach export)

SEC("uprobe")
int on_call(struct pt_regs *ctx)
{
	return bpf_get_attach_cookie(ctx) != 0;
}

SEC("uretprobe.s")
int on_ret(struct pt_regs *ctx)
{
	return 0;
}
EOF
	cat >"$1/attach.lua" <<EOF
local library = { file = "/usr/lib/libssl.so.3", build_id = "9512711d" }

function attach(input)
	return { links = {
		{ program = "on_ret", file = library.file, build_id = library.build_id,
		  offset = 0xbaa40, expect = "\\243\\15" },
		{ program = "on_call", file = library.file, build_id = library.build_id,
		  offset = 0x35920, cookie = 0x78008b, on_refusal = "skip" },
	} }
end

function export(input)
	local held = {}

	for _, link in ipairs(input.attached) do
		if link.file == library.file and link.state == "attached" then
			held[#held + 1] = link.program .. "+" .. link.offset .. "/" .. link.cookie
		end
	end
	return { held = table.concat(held, " ") }
end
EOF
}

test_expect_success 'a uprobe section that names no binary builds with an attach script' '
	probes "$WORK/probes" &&
	build "$WORK/probes" &&
	"$S" upatch info "$WORK/probes/u.upatch" >"$WORK/probes/info" 2>/dev/null &&
	sed -n "/^Attach programs (2):\$/,\$p" "$WORK/probes/info" >"$WORK/probes/programs" &&
	grep -A1 "^  Name: *on_call\$" "$WORK/probes/programs" |
		grep -q "^  Section: *uprobe\$" &&
	grep -A1 "^  Name: *on_ret\$" "$WORK/probes/programs" |
		grep -q "^  Section: *uretprobe.s\$"
'

PLACED=on_call=uprobe,on_ret=uretprobe.s

test_expect_success 'a plan puts such a program into a file by build ID, offset and cookie' '
	[ -x "$H" ] &&
	"$H" --upatch="$WORK/probes/u.upatch" load attach "$PLACED" - \
		"$WORK/probes/attach.lua" >"$WORK/probes/plan" &&
	sed -n 1p "$WORK/probes/plan" |
		grep -qx "probe on_call /usr/lib/libssl.so.3 9512711d 0x35920 0x78008b - skip" &&
	sed -n 2p "$WORK/probes/plan" |
		grep -qx "probe on_ret /usr/lib/libssl.so.3 9512711d 0xbaa40 0x0 f30f fail" &&
	[ "$(wc -l <"$WORK/probes/plan")" = 2 ]
'

# wrong_site <name> <link>: a plan with that link is none, for <message>.
wrong_site() {
	printf 'function attach(input)\n\treturn { links = { %s } }\nend\n' "$2" \
		>"$WORK/probes/$1.lua" &&
	! "$H" load attach xdp_main=xdp.frags,on_call=uprobe on_exec=kprobe/vfs_open \
		"$WORK/probes/$1.lua" >"$WORK/probes/$1.out" 2>"$WORK/probes/$1.err" &&
	! test -s "$WORK/probes/$1.out" &&
	grep -q "$3" "$WORK/probes/$1.err"
}

test_expect_success 'a link names a device or a file, as the section of its program says' '
	[ -x "$H" ] &&
	wrong_site device "{ program = \"on_call\", ifindex = 1 }" \
		"a link into a file has the field ifindex, which shirudo does not know" &&
	wrong_site file "{ program = \"xdp_main\", ifindex = 1, offset = 1 }" \
		"a link on a device has the field offset, which shirudo does not know" &&
	wrong_site neither "{ program = \"on_exec\", file = \"/lib/x\", build_id = \"ab\", offset = 1 }" \
		"link 1 names on_exec, and a plan places no kprobe/vfs_open program"
'

test_expect_success 'an export function reads the links into files that shirudo found' '
	[ -x "$H" ] &&
	library=/usr/lib/libssl.so.3@9512711d &&
	"$H" "export=on_call:$library@219424@7864459:attached,on_ret:$library@764480@0:pending:not attached" \
		export "$PLACED" - "$WORK/probes/attach.lua" >"$WORK/probes/export" &&
	grep -q "\"stringValue\":\"on_call+219424/7864459\"" "$WORK/probes/export"
'

test_done
