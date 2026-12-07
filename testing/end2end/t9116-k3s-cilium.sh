#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9116 -- Kubernetes (k3s with containerd/runc) and Cilium running on a
# target booted in shared enforcement. Verifies that runc starts pods,
# Cilium installs with kube-proxy replacement and VXLAN, pod-to-pod and
# ClusterIP traffic pass, bpftool lists root's objects without error and
# without moving ObjGet, a signed upatch loads and unloads cleanly beside
# Cilium, and restarting the Cilium agent preserves connectivity and
# Status: ok.
#
# end2end/host.sh runs it on the host after t9115 against a fresh edge
# node booted with TEST_VM_ENFORCEMENT=shared.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
RUNTIME=/usr/local/bin/shirudo-runtime
K3S_VERSION=${K3S_VERSION:-v1.37.2+k3s1}
CILIUM_VERSION=${CILIUM_VERSION:-1.20.5}
CILIUM_CLI_VERSION=${CILIUM_CLI_VERSION:-v0.20.3}
TEST_IMAGE=${K3S_TEST_IMAGE:-docker.io/library/busybox:1.37}

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it against a shared-enforcement node"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
. ./end2end/node-lib.sh
node_wait edge 0 || test_skip_all "the shared edge node is not up"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

on_edge() {
	node_sh edge "$@"
}

status_json() {
	on_edge "$RUNTIME status --json"
}

status_field() {
	status_json | python3 -c '
import json, sys
d = json.load(sys.stdin)
for key in sys.argv[1].split("."):
    d = d[key]
print(d)
' "$1"
}

check_status_ok() {
	status_json >"$W/status.json" &&
	python3 -c '
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d["enforcement"] == "shared", d["enforcement"]
assert d["status"] == "ok", d["status"]
conds = {c["type"]: c["status"] for c in d.get("conditions", [])}
for name in ("ChainIntact", "UpatchesMeasured"):
    assert conds.get(name) == "OK", (name, conds.get(name))
' "$W/status.json"
}

test_expect_success 'the node boots in shared enforcement with status ok and cgroup v2 controllers' '
	check_status_ok &&
	controllers=$(on_edge "cat /sys/fs/cgroup/cgroup.controllers") &&
	echo "$controllers" | grep -qw cpu &&
	echo "$controllers" | grep -qw memory &&
	echo "$controllers" | grep -qw pids
'

test_expect_success 'k3s starts without flannel or kube-proxy' '
	on_edge "curl -fsSL https://get.k3s.io | \
		INSTALL_K3S_VERSION=$K3S_VERSION \
		INSTALL_K3S_EXEC=\"server --flannel-backend=none --disable-kube-proxy \
			--disable=traefik --disable=servicelb --disable=metrics-server \
			--write-kubeconfig-mode=0644\" sh -" &&
	on_edge "i=0; until k3s kubectl get nodes --no-headers 2>/dev/null | grep -q . && \
			k3s kubectl get serviceaccount default >/dev/null 2>&1; do \
		i=\$((i + 1)); [ \$i -lt 60 ] || exit 1; sleep 2; done"
'

test_expect_success 'a hostNetwork pod starts under runc in shared enforcement' '
	on_edge "k3s kubectl apply -f - <<-\EOF
	apiVersion: v1
	kind: Pod
	metadata:
	  name: hostnet-probe
	spec:
	  hostNetwork: true
	  tolerations:
	  - operator: Exists
	  containers:
	  - name: probe
	    image: $TEST_IMAGE
	    command: [\"sh\", \"-c\", \"sleep 3600\"]
	EOF" &&
	on_edge "k3s kubectl wait --for=condition=Ready pod/hostnet-probe --timeout=180s" &&
	on_edge "k3s kubectl delete pod hostnet-probe --wait=false"
'

test_expect_success 'Cilium installs with kube-proxy replacement and becomes ready' '
	on_edge "case \"\$(uname -m)\" in \
			x86_64) arch=amd64 ;; \
			aarch64) arch=arm64 ;; \
			*) exit 1 ;; \
		esac && \
		curl -fsSL \"https://github.com/cilium/cilium-cli/releases/download/$CILIUM_CLI_VERSION/cilium-linux-\${arch}.tar.gz\" \
			-o /tmp/cilium.tgz && \
		tar -xzf /tmp/cilium.tgz -C /usr/local/bin cilium && \
		rm -f /tmp/cilium.tgz && \
		KUBECONFIG=/etc/rancher/k3s/k3s.yaml cilium install \
			--version $CILIUM_VERSION \
			--set kubeProxyReplacement=true \
			--set operator.replicas=1 \
			--set routingMode=tunnel \
			--set tunnelProtocol=vxlan \
			--set hubble.enabled=false && \
		KUBECONFIG=/etc/rancher/k3s/k3s.yaml cilium status --wait --wait-duration=300s && \
		k3s kubectl wait --for=condition=Ready node --all --timeout=120s"
'

test_expect_success 'pod-to-pod and ClusterIP service connectivity work through Cilium' '
	on_edge "k3s kubectl apply -f - <<-\EOF
	apiVersion: v1
	kind: Pod
	metadata:
	  name: web
	  labels:
	    app: web
	spec:
	  containers:
	  - name: web
	    image: $TEST_IMAGE
	    command: [\"sh\", \"-c\", \"mkdir -p /www && echo ok-from-pod >/www/index.html && httpd -f -p 8080 -h /www\"]
	    ports:
	    - containerPort: 8080
	---
	apiVersion: v1
	kind: Service
	metadata:
	  name: web
	spec:
	  selector:
	    app: web
	  ports:
	  - port: 80
	    targetPort: 8080
	---
	apiVersion: v1
	kind: Pod
	metadata:
	  name: client
	spec:
	  containers:
	  - name: client
	    image: $TEST_IMAGE
	    command: [\"sh\", \"-c\", \"sleep 3600\"]
	EOF" &&
	on_edge "k3s kubectl wait --for=condition=Ready pod/web pod/client --timeout=180s" &&
	pod_ip=$(on_edge "k3s kubectl get pod web -o jsonpath='{.status.podIP}'") &&
	[ -n "$pod_ip" ] &&
	[ "$(on_edge "k3s kubectl exec client -- wget -qO- -T 10 http://$pod_ip:8080/")" = "ok-from-pod" ] &&
	[ "$(on_edge "k3s kubectl exec client -- wget -qO- -T 10 http://web.default.svc.cluster.local/")" = "ok-from-pod" ]
'

test_expect_success 'bpftool lists Cilium objects without error and ObjGet stays flat' '
	before=$(status_field tamper_attempts.counters.ObjGet) &&
	on_edge "bpftool prog show > /tmp/progs && \
		bpftool map show > /tmp/maps && \
		bpftool link show > /tmp/links && \
		[ -s /tmp/progs ] && [ -s /tmp/maps ] && \
		! grep -E \"shirudo_|seal_\" /tmp/progs /tmp/maps" &&
	after=$(status_field tamper_attempts.counters.ObjGet) &&
	[ "$after" = "$before" ]
'

test_expect_success 'a signed upatch loads, measures and unloads beside Cilium' '
	on_edge ". /etc/shirudo-test-vm.env && \
		$RUNTIME upatch load \"\$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-basic.upatch\"" &&
	check_status_ok &&
	on_edge ". /etc/shirudo-test-vm.env && \
		$RUNTIME upatch unload \"\$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-basic.unload.upatch\"" &&
	check_status_ok
'

test_expect_success 'restarting the Cilium agent preserves connectivity and status ok' '
	on_edge "k3s kubectl -n kube-system rollout restart ds/cilium && \
		k3s kubectl -n kube-system rollout status ds/cilium --timeout=300s && \
		KUBECONFIG=/etc/rancher/k3s/k3s.yaml cilium status --wait --wait-duration=180s" &&
	[ "$(on_edge "k3s kubectl exec client -- wget -qO- -T 10 http://web.default.svc.cluster.local/")" = "ok-from-pod" ] &&
	check_status_ok
'

test_done
