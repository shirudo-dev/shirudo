#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3015 -- klp upatches: shirudo build signs livepatch modules for the
# kernel's module loader and packs one build per kernel into a klp load,
# and signs its unload directive, offline (no kernel, no root). The
# modules are minimal relocatable objects and the kernels copies of
# /sys/kernel/notes that python3 writes; no kernel tree is needed.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build

command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"

SHB=$(pwd)/$SHB
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

for k in op klp; do
	openssl req -x509 -newkey ML-DSA-87 -nodes -keyout "$WORK/$k.pem" \
		-outform DER -out "$WORK/$k.der" -days 1 -subj "/CN=t3015 $k" \
		>/dev/null 2>&1 ||
		test_skip_all "openssl ML-DSA keygen failed (needs OpenSSL >= 3.5)"
	chmod 600 "$WORK/$k.pem"
done
openssl x509 -inform DER -in "$WORK/klp.der" -out "$WORK/klp-cert.pem"

# module <file> <module-name> <modinfo entries...>: an ET_REL object
# holding .modinfo and struct module, whose name is at offset 24.
module() {
	python3 -I - "$@" <<-'PY'
	import struct, sys
	info = b"".join(e.encode() + b"\0" for e in sys.argv[3:])
	names = b"\0.shstrtab\0.modinfo\0.gnu.linkonce.this_module\0"
	strtab, inf = 64, 64 + len(names)
	this = (inf + len(info) + 7) & ~7
	shoff = this + 128
	eh = bytearray(64)
	eh[0:7] = b"\x7fELF\x02\x01\x01"
	struct.pack_into("<HHI", eh, 16, 1, 183, 1)
	struct.pack_into("<Q", eh, 40, shoff)
	struct.pack_into("<6H", eh, 52, 64, 0, 0, 64, 4, 1)
	b = eh + names + info
	b += b"\0" * (this - len(b))
	mod = bytearray(128)
	mod[24:24 + len(sys.argv[2])] = sys.argv[2].encode()
	b += mod
	sh = bytearray(256)
	struct.pack_into("<IIQQQQ", sh, 64, 1, 3, 0, 0, strtab, len(names))
	struct.pack_into("<IIQQQQ", sh, 128, 11, 1, 0, 0, inf, len(info))
	struct.pack_into("<IIQQQQ", sh, 192, 20, 1, 0, 0, this, 128)
	open(sys.argv[1], "wb").write(b + sh)
	PY
}

# notes <file> <build-id-hex>: a kernel's /sys/kernel/notes.
notes() {
	python3 -I - "$1" "$2" <<-'PY'
	import struct, sys
	desc = bytes.fromhex(sys.argv[2])
	pad = b"\0" * (-len(desc) % 4)
	open(sys.argv[1], "wb").write(
	    struct.pack("<3I", 4, len(desc), 3) + b"GNU\0" + desc + pad)
	PY
}

lp() {
	module "$WORK/$1.ko" "$2" license=GPL livepatch=Y "name=$2" \
		"vermagic=$3 SMP preempt mod_unload aarch64"
}

lp fix-a livepatch_fix 7.3.0
lp fix-b livepatch_fix 7.4.0-rc1
notes "$WORK/a.notes" 1111111111111111111111111111111111111111
notes "$WORK/b.notes" 2222222222222222222222222222222222222222

KEYS="--key $WORK/op.pem --cert $WORK/op.der"
KLP_KEYS="--klp-key $WORK/klp.pem --klp-cert $WORK/klp.der"

info() {
	"$S" upatch info "$1" --json 2>/dev/null
}

test_expect_success 'two livepatch modules become one klp load' '
	(cd "$WORK" && "$SHB" fix-a.ko=a.notes fix-b.ko=b.notes --name fix \
		$KEYS $KLP_KEYS >out 2>&1) &&
	test -f "$WORK/fix.upatch" &&
	info "$WORK/fix.upatch" >"$WORK/load.json" &&
	python3 -I - "$WORK/load.json" <<-PY
	import json, sys
	d = json.load(open(sys.argv[1]))
	assert d["type"] == "load" and d["payload_type"] == "klp", d
	assert d["name"] == "fix" and d["signed_name"] == "fix", d
	assert d["loader_insns_len"] == 0, d
	k = d["klp"]
	assert k["replace"] is True, d
	assert [b["release"] for b in k["builds"]] == ["7.3.0", "7.4.0-rc1"], d
	assert [b["build_id"] for b in k["builds"]] == ["11" * 20, "22" * 20], d
	PY
'

# extract <upatch> <dir>: each build's module, object and signature.
extract() {
	python3 -I - "$1" "$2" <<-'PY'
	import struct, sys
	b = open(sys.argv[1], "rb").read()
	off, length = struct.unpack_from("<II", b, 328)
	data = b[off:off + length]
	_, _, dir_off, nr = struct.unpack("<4I", data[-16:])
	for i in range(nr):
	    tag, _, s_off, s_len = struct.unpack_from("<4I", data, dir_off + 16 * i)
	    if tag == 0x4d504c4b:
	        klp = data[s_off:s_off + s_len]
	n = struct.unpack_from("<I", klp, 12)[0]
	for i in range(n):
	    m_off, m_len = struct.unpack_from("<II", klp, 16 + 152 * i + 68)
	    mod = klp[m_off:m_off + m_len]
	    assert mod.endswith(b"~Module signature appended~\n")
	    info = mod[-40:-28]
	    assert info[:8] == b"\0\0\2\0\0\0\0\0", info
	    sig_len = struct.unpack(">I", info[8:])[0]
	    obj = mod[:-40 - sig_len]
	    open("%s/obj%d" % (sys.argv[2], i), "wb").write(obj)
	    open("%s/sig%d" % (sys.argv[2], i), "wb").write(mod[-40 - sig_len:-40])
	PY
}

test_expect_success 'each module carries a module signature by the klp key' '
	extract "$WORK/fix.upatch" "$WORK" &&
	cmp "$WORK/obj0" "$WORK/fix-a.ko" &&
	cmp "$WORK/obj1" "$WORK/fix-b.ko" &&
	for i in 0 1; do
		openssl cms -verify -binary -inform DER -in "$WORK/sig$i" \
			-content "$WORK/obj$i" -certfile "$WORK/klp-cert.pem" \
			-nointern -noverify -out /dev/null 2>/dev/null || return 1
	done
'

test_expect_success 'the module signature is not the operator key' '
	test -s "$WORK/sig0" &&
	openssl x509 -inform DER -in "$WORK/op.der" -out "$WORK/op-cert.pem" &&
	! openssl cms -verify -binary -inform DER -in "$WORK/sig0" \
		-content "$WORK/obj0" -certfile "$WORK/op-cert.pem" -nointern \
		-noverify -out /dev/null 2>/dev/null
'

test_expect_success 'the name defaults to the first module file' '
	(cd "$WORK" && "$SHB" fix-a.ko=a.notes $KEYS $KLP_KEYS \
		>/dev/null 2>&1) &&
	info "$WORK/fix-a.upatch" | grep -q "\"name\":\"fix-a\""
'

test_expect_success 'the unload directive of a klp upatch' '
	payload=$(python3 -I -c "import json, sys; print(json.load(sys.stdin)[\"payload_sha256\"])" <"$WORK/load.json") &&
	"$SHB" --unload fix --klp --payload-sha256 "$payload" $KEYS \
		-o "$WORK/fix.unload.upatch" >/dev/null 2>&1 &&
	info "$WORK/fix.unload.upatch" >"$WORK/unload.json" &&
	python3 -I - "$WORK/unload.json" "$payload" <<-PY
	import json, sys
	d = json.load(open(sys.argv[1]))
	assert d["type"] == "unload" and d["payload_type"] == "klp", d
	assert d["unload_payload_sha256"] == sys.argv[2], d
	assert d["klp"] is None, d
	PY
'

test_expect_success 'livepatch modules need the klp key' '
	(cd "$WORK" && "$SHB" fix-a.ko=a.notes $KEYS -o nokey.upatch \
		>/dev/null 2>&1; test $? -eq 2) &&
	test ! -e "$WORK/nokey.upatch"
'

# refused <message> <args...>: the build fails, saying why, and writes nothing.
refused() {
	why=$1
	shift
	(cd "$WORK" && ! "$SHB" "$@" $KEYS $KLP_KEYS -o refused.upatch \
		>"$WORK/refused.out" 2>&1) &&
	grep -q "$why" "$WORK/refused.out" &&
	test ! -e "$WORK/refused.upatch"
}

test_expect_success 'a module that is no livepatch is refused' '
	module "$WORK/plain.ko" plain license=GPL name=plain "vermagic=7.3.0 SMP" &&
	refused "no livepatch module" plain.ko=a.notes
'

test_expect_success 'a signed module is refused' '
	python3 -I - "$WORK/fix-a.ko" "$WORK/sig0" "$WORK/signed.ko" <<-PY &&
	import struct, sys
	obj = open(sys.argv[1], "rb").read()
	sig = open(sys.argv[2], "rb").read()
	info = b"\0\0\2\0\0\0\0\0" + struct.pack(">I", len(sig))
	open(sys.argv[3], "wb").write(obj + sig + info +
	                              b"~Module signature appended~\n")
	PY
	refused "signed already" signed.ko=a.notes
'

test_expect_success 'modules of two names are refused' '
	lp other livepatch_other 7.4.0-rc1 &&
	refused "takes one name" fix-a.ko=a.notes other.ko=b.notes
'

test_expect_success 'two modules for one kernel are refused' '
	refused "a second module for the kernel" fix-a.ko=a.notes fix-b.ko=a.notes
'

test_expect_success 'a kernel without a build ID is refused' '
	printf "no notes" >"$WORK/bad.notes" &&
	refused "no GNU build ID" fix-a.ko=bad.notes
'

test_expect_success 'a module name the kernel would not take is refused' '
	lp dotted livepatch.fix 7.3.0 &&
	refused "module name must be" dotted.ko=a.notes
'

test_expect_success 'a module that struct module names otherwise is refused' '
	module "$WORK/twonames.ko" livepatch_other license=GPL livepatch=Y \
		name=livepatch_fix "vermagic=7.3.0 SMP" &&
	refused "not the one in .gnu.linkonce.this_module" twonames.ko=a.notes
'

test_expect_success 'livepatch modules take no other input' '
	(cd "$WORK" && "$SHB" fix-a.ko=a.notes x.bpf.o $KEYS $KLP_KEYS \
		>/dev/null 2>&1; test $? -eq 2) &&
	{ "$SHB" --unload fix --klp $KEYS 2>/dev/null; test $? -eq 2; } &&
	{ "$SHB" --unload fix --klp --java --payload-sha256 \
		"$(printf "%064d" 0)" $KEYS 2>/dev/null; test $? -eq 2; }
'

test_expect_success 'livepatch modules take no --sysroot or --uprobe-file' '
	(cd "$WORK" && "$SHB" fix-a.ko=a.notes --sysroot "$WORK" $KEYS \
		$KLP_KEYS >/dev/null 2>&1; test $? -eq 2) &&
	(cd "$WORK" && "$SHB" fix-a.ko=a.notes --uprobe-file /x=a.notes \
		$KEYS $KLP_KEYS >/dev/null 2>&1; test $? -eq 2)
'

command -v tar >/dev/null 2>&1 || test_done
REPO=$(cd .. && pwd)
mkdir -p "$WORK/pkg" "$WORK/keys"
cp "$WORK/fix-a.ko" "$WORK/fix-b.ko" "$WORK/a.notes" "$WORK/b.notes" \
	"$WORK/pkg/"
cp "$WORK/op.pem" "$WORK/keys/signing_key.pem"
cp "$WORK/op.der" "$WORK/keys/cert.der"
cat >"$WORK/pkg/Beefile" <<-TOML
	[package]
	name = "livepatch-fix"

	[[upatches]]
	type = "klp"
	source = "fix-a.ko"
	kernel = "a.notes"

	[[upatches.build]]
	module = "fix-b.ko"
	kernel = "b.notes"
TOML

bpm_build() {
	( cd "$WORK" && SHIRUDO_BUILD="$SHB" "$REPO/shirudo" bpm build pkg \
		--keys-dir "$WORK/keys" "$@" ) >"$WORK/bpm.out" 2>&1
}

test_expect_success 'bpm build packages a klp upatch of two builds and its unload' '
	bpm_build --version 1.0.0 $KLP_KEYS &&
	tar -xOf "$WORK/livepatch-fix-1.0.0.bee" \
		livepatch-fix-1.0.0/upatches/fix-a.upatch >"$WORK/pkg.upatch" &&
	tar -xOf "$WORK/livepatch-fix-1.0.0.bee" \
		livepatch-fix-1.0.0/upatches/fix-a.unload.upatch \
		>"$WORK/pkg.unload.upatch" &&
	info "$WORK/pkg.upatch" >"$WORK/pkg.json" &&
	python3 -I - "$WORK/pkg.json" <<-PY &&
	import json, sys
	d = json.load(open(sys.argv[1]))
	assert d["payload_type"] == "klp" and d["name"] == "fix-a", d
	assert [b["build_id"] for b in d["klp"]["builds"]] == \
	    ["11" * 20, "22" * 20], d
	PY
	info "$WORK/pkg.unload.upatch" | grep -q "\"payload_type\":\"klp\""
'

test_expect_success 'a klp member needs the klp key' '
	! bpm_build --version 1.0.1 &&
	grep -q "takes --klp-key and --klp-cert" "$WORK/bpm.out" &&
	test ! -e "$WORK/livepatch-fix-1.0.1.bee"
'

test_expect_success 'a klp member without its kernel is refused' '
	sed -i "/^kernel = \"a.notes\"/d" "$WORK/pkg/Beefile" &&
	! bpm_build --version 1.0.2 $KLP_KEYS &&
	test ! -e "$WORK/livepatch-fix-1.0.2.bee"
'

test_done
