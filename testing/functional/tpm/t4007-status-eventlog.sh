#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t4007 -- status --include-eventlog lists the eventlog line by line: a
# NUL in the log hides no record behind it, the line that holds it is
# listed as one that does not parse, an append that did not finish is no
# entry, and the entries counted are the entries listed. The walk read
# the log as one string, so that the list ended at a NUL without a word.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

SHIRUDO=${SHIRUDO:-../shirudo}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
export SHIRUDO_EVENTLOG_PATH="$W/eventlog"

record() {
	printf '{"schema":1,"ts":"2026-11-20T00:00:0%sZ","type":"%s","digest":"%064d","upatch":{"name":"%s","payload_sha256":"%064d"}}' \
		"$1" "$2" "$1" "$3" "$1"
}

# A link a device refused; $4 is the device's name as the record holds it.
refused() {
	printf '{"schema":1,"ts":"2026-11-20T00:00:0%sZ","type":"link_refused","digest":"%064d","upatch":{"name":"%s","payload_sha256":"%064d"},"link":{"program":"%s","ifindex":7,"device":"%s","category":"xdp_device_occupied"}}' \
		"$1" "$1" "$2" "$1" "$3" "$4"
}

# A link a file refused; $4 is the build ID of the file.
refused_in_file() {
	printf '{"schema":1,"ts":"2026-11-20T00:00:0%sZ","type":"link_refused","digest":"%064d","upatch":{"name":"%s","payload_sha256":"%064d"},"link":{"program":"%s","build_id":"%s","offset":219424,"category":"uprobe_refused"}}' \
		"$1" "$1" "$2" "$1" "$3" "$4"
}

# How many events of the JSON report have type $1.
events() {
	"$SHIRUDO" status --json --include-eventlog 2>/dev/null |
		grep -o "\"type\":\"$1\"" | wc -l
}

entries() {
	"$SHIRUDO" status --json --include-eventlog 2>/dev/null |
		grep -o '"entries":[0-9]*' | cut -d: -f2
}

test_expect_success 'every record of the log is listed' '
	{ record 1 upatch_load one; echo; record 2 upatch_unload one; echo; } \
		>"$SHIRUDO_EVENTLOG_PATH" &&
	[ "$(entries)" = 2 ] &&
	[ "$(events upatch_load)" = 1 ] &&
	[ "$(events upatch_unload)" = 1 ] &&
	"$SHIRUDO" status --include-eventlog >"$W/table" 2>/dev/null &&
	grep -q "upatch_unload  *one  *0\{16\}\.\.$" "$W/table"
'

test_expect_success 'a NUL in the log hides no record behind it' '
	{ record 1 upatch_load one; echo; printf "\000"; record 2 upatch_load two
	  echo; record 3 upatch_unload one; echo; } >"$SHIRUDO_EVENTLOG_PATH" &&
	[ "$(entries)" = 3 ] &&
	[ "$(events upatch_load)" = 1 ] &&
	[ "$(events unparseable)" = 1 ] &&
	[ "$(events upatch_unload)" = 1 ] &&
	"$SHIRUDO" status --include-eventlog >"$W/table" 2>/dev/null &&
	grep -q "unparseable" "$W/table" &&
	grep -q "upatch_unload  *one  *0\{16\}\.\.$" "$W/table"
'

test_expect_success 'an append that did not finish is no entry' '
	{ record 1 upatch_load one; echo; record 2 upatch_unload one; } \
		>"$SHIRUDO_EVENTLOG_PATH" &&
	[ "$(entries)" = 1 ] &&
	[ "$(events upatch_load)" = 1 ] &&
	[ "$(events upatch_unload)" = 0 ] &&
	"$SHIRUDO" status --include-eventlog >"$W/table" 2>/dev/null &&
	! grep -q "upatch_unload" "$W/table"
'

test_expect_success 'status lists this boot only without --include-eventlog' '
	boot=$(cat /proc/sys/kernel/random/boot_id) &&
	{ printf "{\"schema\":1,\"ts\":\"2026-11-20T00:00:01Z\",\"type\":\"init\",\"digest\":\"%064d\",\"boot_id\":\"other\"}\n" 1
	  printf "{\"schema\":1,\"ts\":\"2026-11-20T00:00:02Z\",\"type\":\"init\",\"digest\":\"%064d\",\"boot_id\":\"%s\"}\n" 2 "$boot"; } \
		>"$SHIRUDO_EVENTLOG_PATH" &&
	"$SHIRUDO" status >"$W/table" 2>/dev/null &&
	grep -q "^Events (this boot, 1):" "$W/table" &&
	grep -q "^  2026-11-20T00:00:02Z  init " "$W/table" &&
	! grep -q "00:00:01Z" "$W/table" &&
	"$SHIRUDO" status --include-eventlog >"$W/table" 2>/dev/null &&
	grep -q "^Eventlog (2):" "$W/table" &&
	grep -q "00:00:01Z" "$W/table"
'

test_expect_success 'a link a device refused is listed under its upatch, and in the JSON with its program, device and category' '
	{ record 1 upatch_load one; echo; refused 2 one xdp_main eth7; echo; } \
		>"$SHIRUDO_EVENTLOG_PATH" &&
	[ "$(entries)" = 2 ] &&
	[ "$(events link_refused)" = 1 ] &&
	"$SHIRUDO" status --json --include-eventlog >"$W/json" 2>/dev/null &&
	grep -q "\"link\":{\"program\":\"xdp_main\",\"ifindex\":7,\"device\":\"eth7\",\"category\":\"xdp_device_occupied\"}" \
		"$W/json" &&
	"$SHIRUDO" status --include-eventlog >"$W/table" 2>/dev/null &&
	grep -q "link_refused  *one  *0\{16\}\.\.$" "$W/table"
'

test_expect_success 'a link a file refused is listed under its upatch, and in the JSON with its program, build ID, offset and category' '
	{ record 1 upatch_load one; echo
	  refused_in_file 2 one on_call 9512711d7e2d4f6c8a3b5d0e1f2a3b4c5d6e7f80
	  echo; refused_in_file 3 one on_ret 9512711d; echo; } \
		>"$SHIRUDO_EVENTLOG_PATH" &&
	[ "$(entries)" = 3 ] &&
	[ "$(events link_refused)" = 2 ] &&
	"$SHIRUDO" status --json --include-eventlog >"$W/json" 2>/dev/null &&
	grep -q "\"link\":{\"program\":\"on_call\",\"build_id\":\"9512711d7e2d4f6c8a3b5d0e1f2a3b4c5d6e7f80\",\"offset\":219424,\"category\":\"uprobe_refused\"}" \
		"$W/json" &&
	grep -q "\"link\":{\"program\":\"on_ret\",\"build_id\":\"9512711d\",\"offset\":219424,\"category\":\"uprobe_refused\"}" \
		"$W/json" &&
	! grep -q "\"ifindex\"" "$W/json" &&
	"$SHIRUDO" status --include-eventlog >"$W/table" 2>/dev/null &&
	[ "$(grep -c "link_refused  *one  *0\{16\}\.\.$" "$W/table")" = 2 ]
'

test_done
