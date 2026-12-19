#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# testing/end2end/operator.sh publish|verify -- the operator's side of the
# end-to-end test, run over SSH in the operator VM with the operator package
# and the signing key: publish what the target loads and the nonce it attests
# with, then verify the evidence it returned against what was published.

set -eu

cd "$(dirname "$0")/../.."
REPO=$PWD
KEYS=/mnt/shirudo-operator-keys
W=/mnt/shirudo-out/end2end
REGISTRY=registry.test:15443
POLICY_FIXTURE=/mnt/shirudo-bundle/fixtures/shirudo-test-policy-exec-graph.upatch
export BPM_OCI_CA_FILE="$REPO/build/test-vm/end2end/ca.pem"

say() { printf 'end2end operator: %s\n' "$*"; }
die() { printf 'end2end operator: %s\n' "$*" >&2; exit 1; }

payload() {
	shirudo upatch info --json "$1" |
		python3 -c 'import json, sys; print(json.load(sys.stdin)["payload_sha256"])'
}

# The Java agent of upatches/java-agent and the Java shield e2e-java,
# compiled here as an operator would, packaged, pushed and appended to the
# tree after kernel-obs, for the same nodes.
publish_java() {
	java=$W/java
	cp -R "$REPO/upatches/java-agent" "$W/pkg/java-agent"
	sed -i '/^id = "java-agent"$/a\
\
[upatches.tree.selector.labels]\
role = ["edge"]' "$W/pkg/java-agent/Beefile"
	say "build the Java agent java-agent and sign it into a package"
	"$W/pkg/java-agent/build.sh" --jar-only
	rm -rf "$W/pkg/java-agent/target"
	(cd "$W/pkg" && shirudo bpm build java-agent --version 1.0.0 --keys-dir "$KEYS")
	say "push it to oci://$REGISTRY and append it to the upatch tree"
	shirudo bpm push "$W/pkg/java-agent-1.0.0.bee" "oci://$REGISTRY/shirudo/java-agent" \
		--keys-dir "$KEYS"
	shirudo bpm tree append "$W/pkg/java-agent-1.0.0.bee" \
		"oci://$REGISTRY/shirudo/end2end-tree" --keys-dir "$KEYS" --tree-id kernel-obs
	tar --no-same-owner -xzf "$W/pkg/java-agent-1.0.0.bee" -C "$W/pkg"
	payload "$W/pkg/java-agent-1.0.0/upatches/java-agent.upatch" >"$W/java-agent-payload"

	mkdir -p "$java/api" "$java/classes" "$W/pkg/e2e-java"
	say "compile the Java shield e2e-java and sign it into a package"
	javac --release 11 -d "$java/api" \
		"$REPO"/upatches/java-agent/src/com/shirudo/agent/api/v1/*.java
	javac --release 11 -cp "$java/api" -d "$java/classes" \
		"$REPO/testing/end2end/java-agent/E2eShield.java"
	printf 'Shirudo-Shield-Class: shirudo.e2e.E2eShield\nShirudo-Agent-Version: 2\n' \
		>"$java/manifest"
	jar --create --file "$W/pkg/e2e-java/e2e-java.jar" \
		--manifest "$java/manifest" -C "$java/classes" .
	cat >"$W/pkg/e2e-java/Beefile" <<-'EOF'
	[package]
	name = "e2e-java"
	description = "The Java shield of the end-to-end test"

	[[upatches]]
	source = "e2e-java.jar"
	type = "java"

	[upatches.tree]
	id = "e2e-java"

	[upatches.tree.selector.labels]
	role = ["edge"]
	EOF
	(cd "$W/pkg" && shirudo bpm build e2e-java --version 1.0.0 --keys-dir "$KEYS")
	bee=$W/pkg/e2e-java-1.0.0.bee
	say "push it to oci://$REGISTRY and append it to the upatch tree"
	shirudo bpm push "$bee" "oci://$REGISTRY/shirudo/e2e-java" \
		--keys-dir "$KEYS"
	shirudo bpm tree append "$bee" "oci://$REGISTRY/shirudo/end2end-tree" \
		--keys-dir "$KEYS" --tree-id kernel-obs
	tar --no-same-owner -xzf "$bee" -C "$W/pkg"
	payload "$W/pkg/e2e-java-1.0.0/upatches/e2e-java.upatch" >"$W/java-payload"
}

# The precise CVE-2026-31431 mitigation, a BPF kernel-bugfix upatch built
# and signed here as an operator would, pushed and appended to the tree
# after kernel-obs, for the same nodes: the delivery path carries a kernel
# fix as well as the observability package and the Java shield.
publish_cve() {
	cve=$W/pkg/cve-2026-31431-alg-splice-block
	src=$REPO/upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/mitigation
	mkdir -p "$cve"
	say "build the precise CVE-2026-31431 mitigation and sign it into a package"
	cp "$src/cve-2026-31431-alg-splice-block.bpf.c" "$cve/"
	# The node is selected by its role, as kernel-obs and e2e-java are, so
	# the delivery is deterministic; the shipped Beefile selects the
	# kernel config the fix needs instead.
	cat >"$cve/Beefile" <<-'EOF'
	[package]
	name = "cve-2026-31431-alg-splice-block"
	description = "Refuses zero-copy splice into AF_ALG sockets, CVE-2026-31431"
	license = "GPL-2.0 OR BSD-2-Clause"
	authors = ["Authors of shirudo"]

	[[upatches]]
	source = "cve-2026-31431-alg-splice-block.bpf.c"

	[upatches.tree]
	id = "cve-2026-31431-alg-splice-block"
	fixes = ["CVE-2026-31431"]

	[upatches.tree.selector.labels]
	role = ["edge"]
	EOF
	(cd "$W/pkg" && shirudo bpm build cve-2026-31431-alg-splice-block \
		--version 1.0.0 --keys-dir "$KEYS")
	bee=$W/pkg/cve-2026-31431-alg-splice-block-1.0.0.bee
	say "push it to oci://$REGISTRY and append it to the upatch tree"
	shirudo bpm push "$bee" \
		"oci://$REGISTRY/shirudo/cve-2026-31431-alg-splice-block" \
		--keys-dir "$KEYS"
	shirudo bpm tree append "$bee" "oci://$REGISTRY/shirudo/end2end-tree" \
		--keys-dir "$KEYS" --tree-id kernel-obs
	tar --no-same-owner -xzf "$bee" -C "$W/pkg"
	payload "$W/pkg/cve-2026-31431-alg-splice-block-1.0.0/upatches/cve-2026-31431-alg-splice-block.upatch" \
		>"$W/cve-payload"
}

# The jars of t9113 and t9127, built here because javac is here:
# java-agent and a next release of it, the java-base64, java-pqc-tls and
# java-sql-inj shields, which the host signs into their packages, and the
# programs that show whether a JVM runs them. The java-pqc-tls and
# java-sql-inj builds take their libraries from Maven Central, at the
# digests their libs.sha256 pin, unless the checkout holds them in their
# target/libs, as it does in the CI suite.
build_shield_jars() {
	say "build the java-base64, java-pqc-tls and java-sql-inj shields and the test programs"
	"$REPO/upatches/java-base64/build.sh" --jar-only
	"$REPO/upatches/java-pqc-tls/fetch-libs.sh"
	"$REPO/upatches/java-pqc-tls/build.sh" --jar-only
	"$REPO/upatches/java-sql-inj/fetch-libs.sh"
	"$REPO/upatches/java-sql-inj/build.sh" --jar-only
	"$REPO/upatches/test/build.sh"
	mkdir -p "$W/shield" "$W/agent-next"
	cp "$W/pkg/java-agent/java-agent.jar" \
		"$REPO/upatches/java-base64/java-base64.jar" \
		"$REPO/upatches/java-pqc-tls/java-pqc-tls.jar" \
		"$REPO/upatches/java-sql-inj/java-sql-inj.jar" \
		"$REPO/upatches/test/badDecoder.jar" \
		"$REPO/upatches/test/pqcTlsProbe.jar" \
		"$REPO/upatches/test/pqcTlsServer.jar" \
		"$REPO/upatches/test/javaShields.jar" "$W/shield/"
	# The same agent with one more entry: another payload, as a fix of
	# java-agent would have.
	cp "$W/shield/java-agent.jar" "$W/shield/java-agent-next.jar"
	echo next >"$W/agent-next/release"
	jar uf "$W/shield/java-agent-next.jar" -C "$W/agent-next" release
}

publish() {
	[ -s "$BPM_OCI_CA_FILE" ] || die "no CA of the registry: $BPM_OCI_CA_FILE"
	[ -s "$POLICY_FIXTURE" ] || die "no policy exec graph fixture: $POLICY_FIXTURE"
	rm -rf "$W"
	mkdir -p "$W/pkg"
	cp -R "$REPO/upatches/kernel-obs" "$W/pkg/kernel-obs"
	sed -i '/^id = "kernel-obs"$/a\
\
[upatches.tree.selector.labels]\
role = ["edge"]' "$W/pkg/kernel-obs/Beefile"
	say "build kernel-obs with the installed headers and vmlinux.h"
	(cd "$W/pkg" && shirudo bpm build kernel-obs --version 1.0.0 --keys-dir "$KEYS")
	bee=$W/pkg/kernel-obs-1.0.0.bee
	say "push it to oci://$REGISTRY and append it to the upatch tree"
	shirudo bpm push "$bee" "oci://$REGISTRY/shirudo/kernel-obs" \
		--keys-dir "$KEYS" --new-index
	shirudo bpm tree append "$bee" "oci://$REGISTRY/shirudo/end2end-tree" \
		--keys-dir "$KEYS"
	tar --no-same-owner -xzf "$bee" -C "$W/pkg"
	payload "$W/pkg/kernel-obs-1.0.0/upatches/kernel-obs.upatch" >"$W/payload"
	publish_java
	publish_cve
	build_shield_jars
	payload "$POLICY_FIXTURE" >"$W/policy-payload"
	openssl rand -hex 16 >"$W/nonce"
}

verify() {
	[ -s "$W/evidence.json" ] || die "no evidence to verify in $W"
	ak=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["ak"]["name"])' \
		"$W/evidence.json")
	say "verify the evidence"
	shirudo attest verify --evidence="$W/evidence.json" \
		--nonce="$(cat "$W/nonce")" --ak-name="$ak" \
		--allow-runtime-events --require-initrd >"$W/verify.out" 2>&1 || {
		cat "$W/verify.out" >&2
		die "the evidence does not verify"
	}
	grep -qx 'Verdict: *OK' "$W/verify.out" || die "the evidence does not verify"
	say "the target loaded what was published"
	# The records replay to the register the TPM certified, so the last load
	# and tree operation they name are the target's.
	python3 - "$W/evidence.json" "$(cat "$W/payload")" \
		"$(cat "$W/policy-payload")" "$BPM_OCI_CA_FILE" "$REGISTRY" \
		"$(cat "$W/java-payload")" "$(cat "$W/cve-payload")" \
		"$(cat "$W/java-agent-payload")" <<'PY' ||
import json, ssl, sys, urllib.request

(evidence, payload, policy_payload, ca, registry, java_payload,
 cve_payload, java_agent_payload) = sys.argv[1:9]
ctx = ssl.create_default_context(cafile=ca)


def get(path, accept=None):
    request = urllib.request.Request(f"https://{registry}/v2/{path}")
    if accept:
        request.add_header("Accept", accept)
    return urllib.request.urlopen(request, context=ctx).read()


def document(repo, reference):
    manifest = json.loads(get(f"{repo}/manifests/{reference}",
                              "application/vnd.oci.image.manifest.v1+json"))
    for layer in manifest["layers"]:
        try:
            value = json.loads(get(f"{repo}/blobs/{layer['digest']}"))
        except ValueError:
            continue
        if isinstance(value, dict) and "operations" in value:
            return value
    return None


# The tag names a head, which holds no operations and names the segment
# that holds the newest.
repo = "shirudo/end2end-tree"
head = document(repo, "stable")
assert head, "no publication in the tree"
segment = document(repo, head["base"]["segment_manifest_digest"])
assert segment and segment["operations"], "no operation in the tree"
published = segment["operations"][-1]
assert published["seq"] == head["head"]["seq"], (published, head)
records = json.load(open(evidence))["eventlog"]
loads = [r["upatch"] for r in records if r["type"] == "upatch_load"]
assert {"name": "kernel-obs", "payload_sha256": payload} in loads, loads
assert {"name": "cve-2026-31431-alg-splice-block",
        "payload_sha256": cve_payload} in loads, loads
assert loads[-1] == {"name": "policy-exec-graph",
                     "payload_sha256": policy_payload}, loads[-1]
java_loads = [r["upatch"] for r in records if r["type"] == "java_load"]
assert java_loads == [{"name": "java-agent",
                       "payload_sha256": java_agent_payload},
                      {"name": "e2e-java",
                       "payload_sha256": java_payload}], java_loads
ops = [r["tree"] for r in records if r["type"] == "tree_op"]
assert ops[-1] == {key: published[key] for key in
                   ("seq", "op", "id", "operation_digest")}, (ops[-1], published)
PY
		die "the target did not load what was published"
}

case "${1:-}" in
publish) publish ;;
verify) verify ;;
*)
	printf 'usage: %s publish|verify\n' "$0" >&2
	exit 2
	;;
esac
