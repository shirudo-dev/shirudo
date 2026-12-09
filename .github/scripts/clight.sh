#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu

builder=appliedfm/coq-compcert@sha256:37fff3eb87d4a941dbcabb8579f54ddd52e5eb06a1ea94c337e9c5b9d4b3e0fe

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
work=$root/build/clight
clean=$work/clean
exporter=$work/exporter

prepare_builder() {
	docker pull --platform linux/amd64 "$builder"
}

build_exporter() {
	# Match the unsigned plain char ABI used by the checked-in exports.
	machine=$clean/cparser/Machine.ml
	sed -i '/name = "x86_64";/s/char_signed = true/char_signed = false/' "$machine"
	grep -qF 'name = "x86_64"; char_signed = false;' "$machine"

	docker run --rm --platform linux/amd64 --network none \
		--user "$(id -u):$(id -g)" --entrypoint /bin/sh \
		-v "$clean:/clean:rw" -w /clean "$builder" -ec '
		export PATH=/home/coq/.opam/4.12.0+flambda/bin:$PATH
		./configure -clightgen x86_64-linux
		make depend
		make -j2 clightgen
	'
	mkdir -p "$exporter"
	install -m 0755 "$clean/clightgen" "$exporter/clightgen"
	cp "$clean/LICENSE" "$exporter/LICENSE"
	sed 's|^stdlib_path=.*|stdlib_path=/clean/runtime|' "$clean/compcert.ini" >"$exporter/compcert.ini"
}

check() {
	source=$work/source
	results=$work/results
	mkdir -p "$results"

	{
		printf 'Source %s\n' "$(git -C "$source" rev-parse HEAD)"
		printf 'Proof baseline %s\n' "$(git -C "$root" rev-parse HEAD)"
		printf 'CLean %s\n' "$(git -C "$clean" rev-parse HEAD)"
		printf 'CompCert builder %s\n' "$builder"
		printf 'Lean %s\n' "$(cat "$root/testing/proofs/lean4/lean-toolchain")"
	} >"$results/inputs.txt"
	cat "$results/inputs.txt"

	ret=0
	python3 "$root/testing/proofs/clight/shadow.py" \
		"$source" "$clean/export" "$0" "$work/cache" \
		--report "$results/replay.json" >"$results/replay.log" 2>&1 || ret=$?
	cat "$results/replay.log"
	return "$ret"
}

case "$1" in
prepare-builder) prepare_builder ;;
build-exporter) build_exporter ;;
check) check ;;
*)
	# shadow.py invokes this script from its temporary slice directory.
	exec docker run --rm --pull=never --platform linux/amd64 --network none \
		--user "$(id -u):$(id -g)" --entrypoint /exporter/clightgen \
		-v "$clean:/clean:ro" -v "$exporter:/exporter:ro" \
		-v "$PWD:/case:rw" -w /case "$builder" \
		-conf /exporter/compcert.ini "$@"
	;;
esac
