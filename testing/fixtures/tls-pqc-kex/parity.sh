#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# parity.sh -- compare signed C and Rust upatches in an initialized test VM.
# The directory argument holds c.upatch, c.unload.upatch, rust.upatch and
# rust.unload.upatch, built with probe.Beefile and the guest's libssl.

set -eu

artifacts=${1:?pass the directory of signed test artifacts}
server_dir=/tmp/shirudo-tls-pqc-kex
probe=/workspace/shirudo/testing/end2end/tls_probe.sh
runtime=/usr/local/bin/shirudo-runtime
pid=
cleanup() {
	if [ -n "$pid" ]; then
		kill "$pid" 2>/dev/null || :
		wait "$pid" 2>/dev/null || :
	fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# The fixture Beefile labels this exact path. Refuse an existing directory.
mkdir "$server_dir"
cp -L /usr/bin/openssl "$server_dir/server"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
	-keyout "$server_dir/key.pem" -out "$server_dir/cert.pem" 2>/dev/null
cat >"$server_dir/unrestricted" <<-EOF_EXPECTED
	default TLSv1.3 X25519MLKEM768
	x25519 TLSv1.3 x25519
	p384 TLSv1.3 x25519
	tls12 TLSv1.2 x25519
EOF_EXPECTED
cat >"$server_dir/restricted" <<-EOF_EXPECTED
	default TLSv1.3 X25519MLKEM768
	x25519 alert handshake failure
	p384 alert handshake failure
	tls12 alert protocol version
EOF_EXPECTED
cat >"$server_dir/counts" <<-EOF_EXPECTED
	nginx|TLS 1.2 or older|blocked 1
	nginx|X25519MLKEM768|passed 1
	nginx|secp384r1|blocked 1
	nginx|x25519|blocked 1
EOF_EXPECTED

start_server() {
	"$server_dir/server" s_server -accept 4433 -cert "$server_dir/cert.pem" \
		-key "$server_dir/key.pem" -www >"$server_dir/server.log" 2>&1 &
	pid=$!
	attempt=0
	until python3 -c 'import socket; socket.create_connection(("127.0.0.1", 4433), 1).close()' 2>/dev/null; do
		attempt=$((attempt + 1))
		[ "$attempt" -lt 50 ] || return 1
		sleep 0.1
	done
}
stop_server() {
	kill "$pid"
	wait "$pid" || :
	pid=
}
check_probe() {
	sh "$probe" 4433 >"$server_dir/result"
	diff -u "$server_dir/$1" "$server_dir/result"
}
wait_programs_gone() {
	iwait=0
	while :; do
		bpftool -j prog show >"$server_dir/programs.json"
		if python3 - "$server_dir/ids" "$server_dir/programs.json" <<-'EOF_PY'
		import json, sys
		ids = {int(line) for line in open(sys.argv[1])}
		programs = json.load(open(sys.argv[2]))
		raise SystemExit(bool(ids & {p["id"] for p in programs}))
		EOF_PY
		then
			[ "$iwait" -eq 0 ] || printf "program release took %s checks\n" "$iwait"
			return 0
		fi
		iwait=$((iwait + 1))
		[ "$iwait" -lt 100 ] || return 1
		sleep 0.1
	done
}
check_counts() {
	"$runtime" upatch map tls-pqc-kex kex --json >"$server_dir/kex.json"
	python3 - "$server_dir/kex.json" >"$server_dir/actual" <<-'EOF_PY'
	import json, sys
	for dp in json.load(open(sys.argv[1]))[0]["sum"]["dataPoints"]:
	    print("|".join(a["value"]["stringValue"] for a in dp["attributes"]),
	          dp["asInt"])
	EOF_PY
	LC_ALL=C sort -o "$server_dir/actual" "$server_dir/actual"
	diff -u "$server_dir/counts" "$server_dir/actual"
}

start_server
check_probe unrestricted
stop_server
for implementation in c rust; do
	i=1
	while [ "$i" -le 20 ]; do
		"$runtime" upatch load "$artifacts/$implementation.upatch"
		if [ -z "$pid" ]; then
			start_server
		fi
		check_probe restricted
		check_counts
		"$runtime" upatch get tls-pqc-kex --json >"$server_dir/upatch.json"
		python3 - "$server_dir/upatch.json" >"$server_dir/ids" <<-'EOF_PY'
		import json, sys
		programs = json.load(open(sys.argv[1]))["upatch"]["programs"]
		assert len(programs) == 2
		for program in programs:
		    assert isinstance(program["program_id"], int)
		    print(program["program_id"])
		EOF_PY
		"$runtime" upatch unload "$artifacts/$implementation.unload.upatch"
		wait_programs_gone
		check_probe unrestricted
		printf '%s cycle %s passed\n' "$implementation" "$i"
		i=$((i + 1))
	done
done
