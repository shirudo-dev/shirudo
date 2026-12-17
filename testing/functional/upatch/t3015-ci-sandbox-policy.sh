#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3015 -- the rules of the ci-sandbox package. gen_policy.py of
# upatches/ci-sandbox writes each rule of a sandbox.toml into
# sandbox_policy as the programs read it, with the loader variables
# beside the variables a sandbox lists, and refuses rules it cannot write
# and a sandbox, a secret or a program the Beefile declares no policy for.
# The package builds with the rules it ships.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
S=$REPO/shirudo
SHB=$REPO/tools/shirudo-build/shirudo-build
PACKAGE=$REPO/upatches/ci-sandbox
GEN=$PACKAGE/gen_policy.py

command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
python3 -c 'import tomllib' 2>/dev/null ||
	test_skip_all "python3 without tomllib"
command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h"
openssl list -public-key-algorithms 2>/dev/null | grep -qi 'ML-DSA' ||
	test_skip_all "openssl without ML-DSA (needs OpenSSL >= 3.5)"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
"$S" genkey --keys-dir "$WORK/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed"
export SHIRUDO_BUILD="$SHB"

# Run the generator on the rules of standard input, with the policies of
# fixtures/ci-sandbox/probe.Beefile.
generate() {
	cat >"$WORK/sandbox.toml" &&
	python3 "$GEN" --input "$WORK/sandbox.toml" --symbol sandbox_policy \
		--output "$WORK/policy" \
		--beefile fixtures/ci-sandbox/probe.Beefile
}

# The generator refuses the rules of standard input with the message $1.
refused() {
	! generate 2>"$WORK/err" &&
	grep -qF "$1" "$WORK/err" || {
		echo "expected: $1" >&2
		cat "$WORK/err" >&2
		return 1
	}
}

test_expect_success 'the generator writes each rule as the programs read it' '
	generate <fixtures/ci-sandbox/sandbox.toml &&
	python3 - "$WORK/policy" <<-\PY
	import ipaddress
	import struct
	import sys

	policy = open(sys.argv[1], "rb").read()
	assert len(policy) == (64 + 32 * 16 + 128 * 48 + 32 * 128 +
	                       32 * 144), len(policy)
	header = struct.unpack_from("<QQQQQQIIII", policy)
	assert header == (0xd00, 0xd00, 0xd00, 0xd00, 0x100, 0x3e,
	                  3, 3, 1, 6), header
	secrets = struct.unpack_from("<QQQQQQ", policy, 64)
	assert secrets == (0x100, 0x200, 0x400, 0x200, 0x800, 0x200), secrets
	nets = [struct.unpack_from("<Q16s16sHH", policy, 576 + 48 * i)
	        for i in range(3)]
	mapped = ipaddress.ip_address("::ffff:127.0.0.1").packed
	loopback = ipaddress.ip_address("::1").packed
	ones = b"\xff" * 16
	assert nets == [
	    (0xd00, loopback, ones, 20080, 20081),
	    (0xd00, mapped, ones, 18080, 18080),
	    (0xd00, mapped, ones, 20080, 20081),
	], nets
	path = b"/tmp/shirudo-ci-sandbox/run/agent.sock\0"
	peer = struct.unpack_from("<QI4x112s", policy, 576 + 128 * 48)
	assert peer == (0xd00, len(path), path.ljust(112, b"\0")), peer
	envs = [struct.unpack_from("<QQ64s64s", policy, 10816 + 144 * i)
	        for i in range(6)]
	names = [b"T3121_SIGNING_TOKEN=", b"LD_PRELOAD=", b"LD_AUDIT=",
	         b"LD_LIBRARY_PATH=", b"BASH_ENV=", b"BASH_FUNC_"]
	programs = [0x1000, 0, 0, 0, 0, 0]
	assert envs == [
	    (0x100, bits, name.ljust(64, b"\0"),
	     (b"\xff" * len(name)).ljust(64, b"\0"))
	    for name, bits in zip(names, programs)
	], envs
	PY
'

test_expect_success 'an entry without ports covers every port, and an abstract address starts with a NUL' '
	generate <<-\EOT &&
	[sandbox.ci-job]
	network = [{ to = ["10.1.0.0/16"] }]
	unix = ["@agent"]
	EOT
	python3 - "$WORK/policy" <<-\PY
	import struct
	import sys

	policy = open(sys.argv[1], "rb").read()
	header = struct.unpack_from("<QQQQQQIIII", policy)
	assert header == (0x100, 0x100, 0x100, 0, 0, 0, 0, 1, 1, 0), header
	_bit, address, mask, first, last = struct.unpack_from(
	    "<Q16s16sHH", policy, 576)
	assert address == bytes(10) + b"\xff\xff\x0a\x01\0\0", address
	assert mask == b"\xff" * 14 + b"\0\0", mask
	assert (first, last) == (0, 65535), (first, last)
	_bit, length, path = struct.unpack_from("<QI4x112s", policy, 6720)
	assert (length, path.rstrip(b"\0")) == (6, b"\0agent"), (length, path)
	PY
'

test_expect_success 'a variable two sandboxes bind to one program is one rule, and an empty table lists none' '
	generate <<-\EOT &&
	[sandbox.ci-job]
	environment = { RELEASE_TOKEN = ["ci-signer"], NO_PROGRAM = [] }

	[sandbox.gitea-job]
	environment = { RELEASE_TOKEN = ["ci-signer"] }

	[sandbox.gitlab-job]
	environment = {}
	EOT
	python3 - "$WORK/policy" <<-\PY
	import struct
	import sys

	policy = open(sys.argv[1], "rb").read()
	header = struct.unpack_from("<QQQQQQIIII", policy)
	assert header == (0xd00, 0, 0, 0, 0x900, 0x7c, 0, 0, 0, 7), header
	envs = [struct.unpack_from("<QQ64s", policy, 10816 + 144 * i)
	        for i in range(3)]
	assert [(sandboxes, programs, name.rstrip(b"\0"))
	        for sandboxes, programs, name in envs] == [
	    (0x100, 0, b"NO_PROGRAM="),
	    (0x900, 0x1000, b"RELEASE_TOKEN="),
	    (0x900, 0, b"LD_PRELOAD="),
	], envs
	PY
'

test_expect_success 'the generator refuses a sandbox, a secret and a program without a policy of the Beefile' '
	refused "the Beefile has no policy nobody" <<-\EOT &&
	[sandbox.nobody]
	unix = []
	EOT
	refused "the Beefile has no policy keys" <<-\EOT &&
	[sandbox.ci-job]
	secrets = ["keys"]
	EOT
	refused "cannot name its own files as secrets" <<-\EOT &&
	[sandbox.ci-job]
	secrets = ["ci-job"]
	EOT
	refused "environment.TOKEN: the Beefile has no policy signer" <<-\EOT
	[sandbox.ci-job]
	environment = { TOKEN = ["signer"] }
	EOT
'

test_expect_success 'the generator refuses a variable name it cannot write and a loader variable' '
	refused "expected a table of variable names" <<-\EOT &&
	[sandbox.ci-job]
	environment = ["TOKEN"]
	EOT
	refused "environment.TOKEN: expected an array of strings" <<-\EOT &&
	[sandbox.ci-job]
	environment = { TOKEN = "ci-signer" }
	EOT
	refused "a variable name is a letter or an underscore" <<-\EOT &&
	[sandbox.ci-job]
	environment = { 1TOKEN = ["ci-signer"] }
	EOT
	refused "a variable name is a letter or an underscore" <<-\EOT &&
	[sandbox.ci-job]
	environment = { "TOKEN=" = ["ci-signer"] }
	EOT
	refused "at most 63 bytes" <<-\EOT &&
	[sandbox.ci-job]
	environment = { T0123456789012345678901234567890123456789012345678901234567890123 = [] }
	EOT
	refused "no program gets LD_PRELOAD beside a listed variable" <<-\EOT &&
	[sandbox.ci-job]
	environment = { LD_PRELOAD = ["ci-signer"] }
	EOT
	refused "no program gets BASH_FUNC_x beside a listed variable" <<-\EOT
	[sandbox.ci-job]
	environment = { BASH_FUNC_x = ["ci-signer"] }
	EOT
'

test_expect_success 'the generator refuses a key, a network, a port and an address it cannot read' '
	refused "unknown key exec" <<-\EOT &&
	[sandbox.ci-job]
	exec = []
	EOT
	refused "unknown table network" <<-\EOT &&
	[network]
	loopback = ["127.0.0.1/32"]
	EOT
	refused "expected a table with to and ports" <<-\EOT &&
	[sandbox.ci-job]
	network = ["127.0.0.1/32"]
	EOT
	refused "has no to" <<-\EOT &&
	[sandbox.ci-job]
	network = [{ ports = [443] }]
	EOT
	refused "unknown key port" <<-\EOT &&
	[sandbox.ci-job]
	network = [{ to = ["127.0.0.1/32"], port = 443 }]
	EOT
	refused "no [networks] entry proxies" <<-\EOT &&
	[sandbox.ci-job]
	network = [{ to = ["@proxies"] }]
	EOT
	refused "does not appear to be an IPv4 or IPv6 network" <<-\EOT &&
	[sandbox.ci-job]
	network = [{ to = ["proxy.example"] }]
	EOT
	refused "names no network" <<-\EOT &&
	[sandbox.ci-job]
	network = [{ to = [] }]
	EOT
	refused "is no port or range within 0 to 65535" <<-\EOT &&
	[sandbox.ci-job]
	network = [{ to = ["127.0.0.1/32"], ports = [65536] }]
	EOT
	refused "is no port or range within 0 to 65535" <<-\EOT &&
	[sandbox.ci-job]
	network = [{ to = ["127.0.0.1/32"], ports = ["443-80"] }]
	EOT
	refused "is neither a port nor a" <<-\EOT &&
	[sandbox.ci-job]
	network = [{ to = ["127.0.0.1/32"], ports = ["https"] }]
	EOT
	refused "neither an absolute path nor an abstract address" <<-\EOT &&
	[sandbox.ci-job]
	unix = ["agent.sock"]
	EOT
	refused "is not a socket address of 2 to 107 bytes" <<-\EOT
	[sandbox.ci-job]
	unix = ["/run/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/0123456789/agent.sock"]
	EOT
'

test_expect_success 'the generator refuses more rules than the upatch holds' '
	{
		printf "[sandbox.ci-job]\nnetwork = [\n" &&
		i=0 &&
		while [ "$i" -lt 129 ]; do
			printf "\t{ to = [\"10.0.0.%d/32\"] },\n" "$i"
			i=$((i + 1))
		done &&
		printf "]\n"
	} >"$WORK/many.toml" &&
	refused "129 network and port rules; the object holds 128" \
		<"$WORK/many.toml" &&
	{
		printf "[sandbox.ci-job.environment]\n" &&
		i=0 &&
		while [ "$i" -lt 28 ]; do
			printf "TOKEN_%d = []\n" "$i"
			i=$((i + 1))
		done
	} >"$WORK/many.toml" &&
	refused "33 environment variables and prefixes; the object holds 32" \
		<"$WORK/many.toml"
'

test_expect_success 'the package of upatches/ci-sandbox builds with the rules it ships' '
	mkdir "$WORK/shipped" &&
	cp "$PACKAGE/Beefile" "$PACKAGE/sandbox.toml" "$GEN" \
		"$PACKAGE/ci-sandbox.bpf.c" "$PACKAGE/gitlab-run-exec.sh" \
		"$PACKAGE/gitlab-cleanup-exec.sh" "$PACKAGE/github-job-gate.sh" \
		"$WORK/shipped/" &&
	ln -s "$REPO/vendor" "$REPO/bpf" "$WORK/shipped/" &&
	( cd "$WORK" && "$S" bpm build shipped --version 1.0.0 \
		--keys-dir "$WORK/keys" \
		--vmlinux "$REPO/vendor/linux/vmlinux.h" ) >&2 &&
	"$S" bpm info data "$WORK/ci-sandbox-1.0.0.bee" \
		upatches/ci-sandbox.upatch >"$WORK/shipped.data" &&
	grep -qF ".sandboxes = (__u64)3328," "$WORK/shipped.data" &&
	grep -qF ".net_enforced = (__u64)3328," "$WORK/shipped.data" &&
	grep -qF ".unix_enforced = (__u64)3328," "$WORK/shipped.data" &&
	grep -qF ".secret_enforced = (__u64)3328," "$WORK/shipped.data" &&
	grep -qF ".env_enforced = (__u64)0," "$WORK/shipped.data" &&
	grep -qF ".nr_net = (__u32)3," "$WORK/shipped.data" &&
	grep -qF ".nr_env = (__u32)0," "$WORK/shipped.data"
'

test_done
