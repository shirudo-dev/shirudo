#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# The JSON Schemas of tools/backend/schema/otlp against what the code
# sends: the keepalive body `status --keepalive` prints and the fixture
# bodies, the keepalive document of each severity, the map snapshot,
# the map metrics and the reference to a snapshot in S3. A document
# changed so that it no longer has the form is refused, so that a schema
# which takes anything does not pass. Needs python3 with jsonschema.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=$(realpath ../shirudo)
H=$(realpath helper/test-otel-map)
M=$(realpath helper)
SCHEMAS=$(realpath ../tools/backend/schema/otlp)
FIXTURES=$(realpath fixtures/keepalive)

command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$H" ] || test_skip_all "test-otel-map helper not built"
rc=0
python3 "$M/schema-check.py" "$SCHEMAS" || rc=$?
[ "$rc" -ne 3 ] || test_skip_all "python3 has no jsonschema module"

# No TPM answers here, and none is asked: `status --keepalive` prints
# the body without a quote.
export SHIRUDO_TPM_TCTI=device:/nonexistent/tpm

W=$(mktemp -d)
cleanup() {
	[ ! -s "$W/sink.pid" ] || kill "$(cat "$W/sink.pid")" 2>/dev/null || true
	rm -rf "$W"
}
trap cleanup EXIT
cd "$W"

# Whether the documents after the schema's name hold to it, and whether
# none of them does.
holds() {
	python3 "$M/schema-check.py" "$SCHEMAS" "$@"
}

refused() {
	for document in "$@"; do
		[ "$document" != "$1" ] || continue
		rc=0
		holds "$1" "$document" 2>>refusals || rc=$?
		[ "$rc" -eq 1 ] || return 1
	done
}

# Write the document $1 to $2 with the Python statements $3 run on it,
# as d.
changed() {
	python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
exec(sys.argv[3])
json.dump(d, open(sys.argv[2], "w"))' "$1" "$2" "$3"
}

# Start the sink helper/$1 with the arguments after it, and wait for
# the port it writes to the file port.
sink() {
	rm -f port
	sink_program=$1
	shift
	python3 "$M/$sink_program" "$@" &
	echo "$!" >sink.pid
	i=0
	while [ ! -s port ] && [ "$i" -lt 100 ]; do
		sleep .05
		i=$((i + 1))
	done
	[ -s port ]
}

sink_done() {
	wait "$(cat sink.pid)" && rm -f sink.pid
}

test_expect_success 'every file of the directory is a schema of the 2020-12 draft' '
	holds &&
	for name in common keepalive keepalive-body map-snapshot \
		map-snapshot-reference map-metrics; do
		test -s "$SCHEMAS/$name.json" || return 1
	done
'

test_expect_success 'the body status prints and the fixture bodies hold to keepalive-body.json' '
	"$S" status --keepalive >body.json &&
	holds keepalive-body.json body.json "$FIXTURES"/node-*.json
'

test_expect_success 'a body that lacks a key, has another or a value out of form is refused' '
	body=$FIXTURES/node-a-1.0.0.json &&
	changed "$body" no-mask.json "del d[\"mask\"]" &&
	changed "$body" extra.json "d[\"host\"] = \"a\"" &&
	changed "$body" verdict.json "d[\"verdict\"] = \"fine\"" &&
	changed "$body" tamper.json "d[\"tamper\"] = d[\"tamper\"][:-1]" &&
	changed "$body" root.json "d[\"image_root\"] = \"ABC\"" &&
	changed "$body" cond.json "d[\"cond\"] = 16384" &&
	changed "$body" count.json "d[\"count\"] = \"1\"" &&
	changed "$body" schema.json "d[\"schema\"] = \"shirudo.keepalive/2\"" &&
	refused keepalive-body.json no-mask.json extra.json verdict.json \
		tamper.json root.json cond.json count.json schema.json &&
	test "$(wc -l <refusals)" -ge 8
'

test_expect_success 'the keepalive document of each verdict holds to keepalive.json' '
	quote="attest=/1RDR4AY;sig=ABgACwAg;ak=ACMACwAE" &&
	for verdict in ok degraded init-pending reboot-pending lsm-off tampered
	do
		sink otel-mock.py success port "keepalive-$verdict.json" meta &&
		"$H" send-keepalive "http://127.0.0.1:$(cat port)" "$verdict" \
			"$FIXTURES/node-a-1.0.0.json" "$quote" &&
		sink_done &&
		holds keepalive.json "keepalive-$verdict.json" || return 1
	done
'

test_expect_success 'a keepalive document out of form is refused, its body included' '
	record="d[\"resourceLogs\"][0][\"scopeLogs\"][0][\"logRecords\"][0]" &&
	changed keepalive-ok.json severity.json "${record}[\"severityText\"] = \"WARN\"" &&
	changed keepalive-ok.json no-quote.json "${record}[\"attributes\"] = []" &&
	changed keepalive-ok.json quote.json \
		"${record}[\"attributes\"][0][\"value\"][\"stringValue\"] = \"attest=a\"" &&
	changed keepalive-ok.json kvlist.json \
		"${record}[\"body\"] = {\"kvlistValue\": {\"values\": []}}" &&
	changed keepalive-ok.json scope.json \
		"d[\"resourceLogs\"][0][\"scopeLogs\"][0][\"scope\"][\"name\"] = \"shirudo\"" &&
	changed keepalive-ok.json resource.json \
		"d[\"resourceLogs\"][0][\"resource\"][\"attributes\"].pop(0)" &&
	changed keepalive-ok.json body.json \
		"${record}[\"body\"][\"stringValue\"] = \"{\\\"schema\\\":\\\"shirudo.keepalive/1\\\"}\"" &&
	: >refusals &&
	refused keepalive.json severity.json no-quote.json quote.json \
		kvlist.json scope.json resource.json body.json &&
	grep -q "^body.json: body/" refusals
'

test_expect_success 'the map snapshot and the map metrics hold to their schemas' '
	"$H" log >snapshot.json &&
	holds map-snapshot.json snapshot.json &&
	"$H" metric >metrics.json &&
	holds map-metrics.json metrics.json &&
	record="d[\"resourceLogs\"][0][\"scopeLogs\"][0][\"logRecords\"][0]" &&
	changed snapshot.json event.json "${record}[\"eventName\"] = \"shirudo.keepalive\"" &&
	changed snapshot.json attrs.json "${record}[\"attributes\"].pop()" &&
	refused map-snapshot.json event.json attrs.json metrics.json &&
	refused map-metrics.json snapshot.json
'

test_expect_success 'the reference to a snapshot in S3 holds to map-snapshot-reference.json' '
	sink otel-s3-mock.py success port s3.snapshot reference.json s3.meta &&
	AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=secret AWS_REGION=us-east-1 \
	OTEL_EXPORTER_OTLP_LOGS_ENDPOINT="http://127.0.0.1:$(cat port)/v1/logs" \
		"$H" send-s3 "http://127.0.0.1:$(cat port)" 0 2>/dev/null &&
	sink_done &&
	holds map-snapshot-reference.json reference.json &&
	record="d[\"resourceLogs\"][0][\"scopeLogs\"][0][\"logRecords\"][0]" &&
	changed reference.json no-uri.json \
		"${record}[\"attributes\"] = [a for a in ${record}[\"attributes\"] if a[\"key\"] != \"shirudo.map.snapshot.uri\"]" &&
	refused map-snapshot-reference.json no-uri.json snapshot.json &&
	refused map-snapshot.json reference.json
'

test_done
