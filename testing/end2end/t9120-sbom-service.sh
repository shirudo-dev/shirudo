#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9120 -- an operator stores the SBOM of the image a node runs through
# the SBOM service, and the backend maps what the scan finds in it to
# that node. The SBOM service of tools/backend/enroll-server runs on the
# host, called with `shirudo backend sbom` from the session of `shirudo
# backend login --sbom`, and runs the backend's jobs/sbom-put and
# jobs/sbom-delete on a store of the test. The edge node, enrolled into
# the tenant acme and given a tenant token the tree service makes for
# `shirudo backend tenant token`, which is all the tree service is
# started for, sends a keepalive that names its image. The operator
# puts the SBOM of that image, which is pending until jobs/sbom-scan
# reads the store; then the image is ok, the service answers with its
# finding, and node_vulns holds the finding against the node. The same
# SBOM again changes nothing and another is refused. An operator of
# another tenant reads, changes and removes nothing of it, and stores
# nothing for a tenant the backend has no token of. Deleted, the image
# leaves the store and the tables, and the next refresh leaves the node
# without the finding.
#
# end2end/host.sh runs it on the host last, after t9119 and against its
# edge node, which keeps the tree subscription of t9119's config and
# finds no assignment there.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
FIX=$PWD/fixtures/pipeline
S=$REPO/shirudo
STACK_NAME=${STACK_NAME:-shirudo-end2end}
RUNTIME=/usr/local/bin/shirudo-runtime
TREES=${END2END_TREE_SERVER-}
SBOM_SERVER=${END2END_SBOM_SERVER-}
TOKEN=${TREES%/*}/tree-server-token
FIXTURES=${TEST_VM_HOST_BUNDLE-}/verity
PORT=15447
ADMIN=15448
SBOM_PORT=15450
CLICKHOUSE_URL=http://${BACKEND_CLICKHOUSE:-127.0.0.1:18125}
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it last, with a keepalive backend"
BACKEND=$END2END_BACKEND
[ -n "$SBOM_SERVER" ] && [ -x "$SBOM_SERVER" ] ||
	test_skip_all "no SBOM service: END2END_SBOM_SERVER names none"
[ -n "$TREES" ] && [ -x "$TREES" ] ||
	test_skip_all "no tree service: END2END_TREE_SERVER names none"
[ -x "$TOKEN" ] ||
	test_skip_all "no tree-server-token beside END2END_TREE_SERVER"
[ -s "$FIXTURES/enroll-server.pem" ] && [ -s "$FIXTURES/enroll-server.key" ] ||
	test_skip_all "the bundle holds no TLS identity for the services"
command -v docker >/dev/null 2>&1 || test_skip_all "no docker"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "${SHIRUDO_BACKEND-}" ] ||
	test_skip_all "no shirudo-backend: SHIRUDO_BACKEND names none"
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the edge node of t9119 is not up"
# The name comes from the builder of the node's vTPM, never from the node.
AK=$(node_builder_name edge ak)
IMAGE_ID=$(sed -n "s/^IMAGE_ID=//p" vm/files/end2end.os-release)
IMAGE_VERSION=$(sed -n "s/^IMAGE_VERSION=//p" vm/files/end2end.os-release)
SHA=$(sha256sum "$FIX/sbom.cdx.json" | cut -d " " -f 1)
W=$(mktemp -d)

cleanup() {
	service_stop "$W/sbom.pid"
	service_stop "$W/trees.pid"
	rm -rf "$W"
}
trap cleanup EXIT

# `shirudo backend sbom` from the session of `shirudo backend login`,
# with the words that follow, and the same under the token of an
# operator of the tenant globex.
sboms() {
	backend_call "$SBOM_PORT" session sbom "$@"
}

globex() {
	backend_call "$SBOM_PORT" globex sbom "$@"
}

# The objects the store holds, each by its path under the store.
stored() {
	(cd "$W/store" && find . -type f | sort | tr "\n" " ")
}

# The finding the node has from an SBOM, as node_vulns holds it.
node_findings() {
	refresh node_status_mv node_vulns_mv &&
	ch "SELECT tenant, vuln_id, package, exposure FROM shirudo.node_vulns
		WHERE ak_name = '$AK' AND source = 'sbom' AND vuln_id != ''
		FORMAT TSV"
}

test_expect_success 'the backend starts empty and knows the tenant and its node' '
	ch "DROP DATABASE IF EXISTS shirudo SYNC" &&
	ch "DROP DATABASE IF EXISTS otel SYNC" &&
	stack_backend_schema "$BACKEND" &&
	service_issuer &&
	cat >"$W/trees-policy.json" <<-EOF &&
	{"tokens": {"issuer": "end2end-issuer", "audience": "tree-server",
	            "keys_file": "$W/keys.json"}}
	EOF
	trees_start &&
	service_token trees tree-server &&
	node_tenant_token trees &&
	"$BACKEND/jobs/enroll-put" "$NODES_DIR/node-edge/enroll.json" >&2 &&
	test "$(ch "SELECT count() FROM shirudo.sbom_images")" = 0
'

test_expect_success 'the node says which image it runs, as a node of its tenant' '
	unit_ok edge shirudo-keepalive.service &&
	ch_wait "SELECT tenant, image_id, image_version, image_root
		FROM shirudo.keepalive_latest FINAL
		WHERE ak_name = '\''$AK'\'' FORMAT TSV" \
		"$(printf "acme\t%s\t%s\t\\\\N" "$IMAGE_ID" "$IMAGE_VERSION")" &&
	test "$(ch "SELECT count() FROM shirudo.rejected")" = 0 &&
	test -z "$(node_findings)"
'

test_expect_success 'the service takes the token made for it and no other' '
	mkdir "$W/store" &&
	cat >"$W/sbom-policy.json" <<-EOF &&
	{"limits": {"list_images": 2, "list_findings": 8},
	 "tokens": {"issuer": "end2end-issuer", "audience": "sbom-server",
	            "keys_file": "$W/keys.json"},
	 "store": "file://$W/store",
	 "jobs_dir": "$BACKEND/jobs"}
	EOF
	sbom_start &&
	test "$(service_call "$SBOM_PORT" "" GET /v1/sboms)" = 401 &&
	test "$(backend_call "$SBOM_PORT" trees sbom list)" = 401 &&
	test "$(backend_call "$SBOM_PORT" "" health)" = 200 &&
	grep -qx ok "$W/reply" &&
	backend_login sbom &&
	grep -q "^Services (1):$" "$W/login.out" &&
	test "$(backend_call "$SBOM_PORT" session session --service sbom)" = 200 &&
	test "$(reply tenant) $(reply operator) $(reply audience)" = \
		"acme ci sbom-server" &&
	test "$(sboms list)" = 200 &&
	test "$(reply images)" = "[]"
'

test_expect_success 'an SBOM put through the service is stored and pending' '
	test "$(sboms get "$IMAGE_ID" "$IMAGE_VERSION")" = 404 &&
	test "$(sboms findings "$IMAGE_ID" "$IMAGE_VERSION")" = 404 &&
	test "$(sboms put "$IMAGE_ID" "$IMAGE_VERSION" \
		--sbom "$FIX/sbom.cdx.json" --built-at 2026-11-12T08:00:00Z)" = 200 &&
	test "$(reply schema) $(reply state) $(reply scanned_at)" = \
		"shirudo.sbom.image/1 pending 0" &&
	test "$(reply sbom_sha256) $(reply sbom_format) $(reply built_at)" = \
		"$SHA cyclonedx-json 1794470400" &&
	test "$(reply image_id) $(reply image_version)" = \
		"$IMAGE_ID $IMAGE_VERSION" &&
	test -z "$(reply image_root)" &&
	where=./acme/$IMAGE_ID/$IMAGE_VERSION/- &&
	test "$(stored)" = "$where/image.json $where/sbom.cdx.json " &&
	cmp "$W/store/$where/sbom.cdx.json" "$FIX/sbom.cdx.json" &&
	test "$(sboms get "$IMAGE_ID" "$IMAGE_VERSION")" = 200 &&
	test "$(reply state)" = pending &&
	test "$(sboms findings "$IMAGE_ID" "$IMAGE_VERSION")" = 200 &&
	test "$(reply state) $(reply findings)" = "pending []" &&
	test -z "$(node_findings)"
'

test_expect_success 'the scan reads what the service stored, and the node has the finding' '
	"$BACKEND/jobs/sbom-scan" --store "file://$W/store" \
		--trivy "$FIX/trivy" >&2 &&
	test "$(sboms get "$IMAGE_ID" "$IMAGE_VERSION")" = 200 &&
	test "$(reply state) $(reply sbom_sha256)" = "ok $SHA" &&
	test "$(reply scanned_at)" -gt 0 &&
	test "$(sboms findings "$IMAGE_ID" "$IMAGE_VERSION")" = 200 &&
	test "$(reply schema) $(reply state)" = "shirudo.sbom.findings/1 ok" &&
	python3 -c "
import json, sys
findings = json.load(open(sys.argv[1]))[\"findings\"]
assert [(f[\"vuln_id\"], f[\"package\"]) for f in findings] == \
    [(\"EXAMPLE-0202\", \"openssl\")], findings
assert set(findings[0]) == {\"vuln_id\", \"package\", \"installed\", \"fixed\",
                            \"severity\"}, findings" "$W/reply" &&
	test "$(node_findings)" = \
		"$(printf "acme\tEXAMPLE-0202\topenssl\texposed_no_shield")"
'

test_expect_success 'an image is stored once: the same SBOM changes nothing, another is refused' '
	stored >"$W/before" &&
	test "$(sboms put "$IMAGE_ID" "$IMAGE_VERSION" \
		--sbom "$FIX/sbom.cdx.json")" = 200 &&
	test "$(reply state) $(reply sbom_sha256)" = "ok $SHA" &&
	printf "{\"bomFormat\": \"CycloneDX\", \"components\": []}\n" >"$W/other.json" &&
	test "$(sboms put "$IMAGE_ID" "$IMAGE_VERSION" \
		--sbom "$W/other.json")" = 409 &&
	grep -qx "another sbom" "$W/reply" &&
	printf "{\"spdxVersion\": \"SPDX-2.3\"}\n" >"$W/spdx.json" &&
	test "$(sboms put "$IMAGE_ID" end2end-spdx --sbom "$W/spdx.json")" = 400 &&
	test "$(stored)" = "$(cat "$W/before")" &&
	cmp "$W/store/acme/$IMAGE_ID/$IMAGE_VERSION/-/sbom.cdx.json" \
		"$FIX/sbom.cdx.json"
'

test_expect_success 'a list longer than one answer comes in several' '
	root=$(printf "%064d" 7 | tr 0 a) &&
	test "$(sboms put "$IMAGE_ID" end2end-2 --sbom "$W/other.json")" = 200 &&
	test "$(sboms put "$IMAGE_ID" end2end-2 --sbom "$W/other.json" \
		--root "$root")" = 200 &&
	test "$(reply image_root) $(reply state)" = "$root pending" &&
	test "$(sboms get "$IMAGE_ID" end2end-2 --root "$root")" = 200 &&
	test "$(sboms list)" = 200 &&
	test "$(reply next)" = "$IMAGE_ID/end2end-2/-" &&
	python3 -c "
import json, sys
images = json.load(open(sys.argv[1]))[\"images\"]
assert [(i[\"image_version\"], i[\"image_root\"], i[\"state\"]) for i in images] == \
    [(\"end2end-1\", \"\", \"ok\"), (\"end2end-2\", \"\", \"pending\")], images" \
		"$W/reply" &&
	test "$(sboms list --after "$IMAGE_ID/end2end-2/-")" = 200 &&
	python3 -c "
import json, sys
page = json.load(open(sys.argv[1]))
assert [i[\"image_root\"] for i in page[\"images\"]] == [sys.argv[2]], page
assert \"next\" not in page, page" "$W/reply" "$root"
'

test_expect_success 'another tenant reads, changes and removes nothing of it' '
	service_token globex sbom-server globex &&
	stored >"$W/before" &&
	test "$(backend_call "$SBOM_PORT" globex session)" = 200 &&
	test "$(reply tenant)" = globex &&
	test "$(globex list)" = 200 &&
	test "$(reply images)" = "[]" &&
	test "$(globex get "$IMAGE_ID" "$IMAGE_VERSION")" = 404 &&
	test "$(globex findings "$IMAGE_ID" "$IMAGE_VERSION")" = 404 &&
	test "$(globex delete "$IMAGE_ID" "$IMAGE_VERSION")" = 404 &&
	test "$(globex put "$IMAGE_ID" "$IMAGE_VERSION" \
		--sbom "$W/other.json")" = 404 &&
	test "$(stored)" = "$(cat "$W/before")" &&
	test "$(ch "SELECT DISTINCT tenant FROM shirudo.sbom_images FINAL")" = acme &&
	test "$(sboms get "$IMAGE_ID" "$IMAGE_VERSION")" = 200 &&
	test "$(reply state) $(reply sbom_sha256)" = "ok $SHA" &&
	test "$(node_findings)" = \
		"$(printf "acme\tEXAMPLE-0202\topenssl\texposed_no_shield")"
'

test_expect_success 'an image deleted leaves the store and the tables, and the node its finding' '
	test "$(sboms delete "$IMAGE_ID" "$IMAGE_VERSION")" = 200 &&
	test "$(reply state) $(reply sbom_sha256)" = "ok $SHA" &&
	test "$(sboms get "$IMAGE_ID" "$IMAGE_VERSION")" = 404 &&
	test "$(sboms findings "$IMAGE_ID" "$IMAGE_VERSION")" = 404 &&
	test "$(sboms delete "$IMAGE_ID" "$IMAGE_VERSION")" = 404 &&
	test ! -e "$W/store/acme/$IMAGE_ID/$IMAGE_VERSION/-/image.json" &&
	test ! -e "$W/store/acme/$IMAGE_ID/$IMAGE_VERSION/-/sbom.cdx.json" &&
	test "$(ch "SELECT count() FROM shirudo.sbom_images FINAL
		WHERE image_version = '\''$IMAGE_VERSION'\''")" = 0 &&
	test -z "$(node_findings)" &&
	for root in "" "$(printf "%064d" 7 | tr 0 a)"; do
		test "$(sboms delete "$IMAGE_ID" end2end-2 \
			${root:+--root "$root"})" = 200 || exit 1
	done &&
	test "$(sboms list)" = 200 &&
	test "$(reply images)" = "[]" &&
	test -z "$(stored)"
'

test_expect_success 'the service logged each change with who made it, and no token' '
	for t in trees globex; do
		! grep -qF "$(cat "$W/$t.token")" "$W/sbom.log" || exit 1
	done &&
	! grep -qF "$(session_token sbom)" "$W/sbom.log" &&
	grep "changed" "$W/sbom.log" | grep -q "acme" &&
	grep "changed" "$W/sbom.log" | grep -q "ci"
'

test_done
