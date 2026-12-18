#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatches/metrics-bridge/test/run-tests.sh -- test the metrics-bridge program
# and its decoders on a Linux host, outside shirudo.
#
#   sudo upatches/metrics-bridge/test/run-tests.sh
#
# The program is compiled as shirudo-build compiles it, with a header of
# test reporters, loaded and attached with bpftool, and driven with stat()
# calls from sh, Python and find. It does not go through the signed loader, so it shows that the
# program, the path rules and the decoders work on this kernel, not that
# shirudo loads and exports them: `shirudo upatch map metrics-bridge metrics
# --json --peek` on a target does that. Needs root, clang 23, bpftool,
# jq, python3 and luajit.
#
#   CLANG    the compiler. Default: clang
#   BPFTOOL  Default: bpftool
#
# Exit status: 0 when every case passes, 1 when one fails, 2 when the
# test cannot run.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
pkg=$(dirname "$here")
root=$(cd "$pkg/../.." && pwd)
clang=${CLANG:-clang}
bpftool=${BPFTOOL:-bpftool}

prefix=/.shirudo-m/v1
# The reporters of the header written below: one that may report every
# name, one that may report the names that begin with scoped., and one
# with two prefixes.
key=0123456789abcdef
scoped=fedcba9876543210
multi=00112233445566ff
cp=$prefix/c/$key
gp=$prefix/g/$key
counter=99
gauge=103
pass=0
nfail=0
work=
pins=

die() {
	printf 'run-tests: %s\n' "$1" >&2
	exit 2
}

ok() {
	pass=$((pass + 1))
	printf '  ok   %s\n' "$*"
}

bad() {
	nfail=$((nfail + 1))
	printf '  FAIL %s\n' "$*"
}

unload() {
	[ -z "$pins" ] || rm -rf "$pins" "$pins-maps" || true
	pins=
}

cleanup() {
	unload
	[ -z "$work" ] || rm -rf "$work" || true
}

trap cleanup EXIT
trap 'exit 1' HUP INT TERM

for tool in "$clang" "$bpftool" jq python3 luajit; do
	command -v "$tool" >/dev/null 2>&1 || die "$tool not found"
done
[ "$(id -u)" -eq 0 ] || die 'needs root to load a BPF program'

work=$(mktemp -d)
mkdir "$work/reporters"
cat >"$work/reporters/metrics-bridge-reporters.h" <<EOF
METRIC_REPORTER("$key", "")
METRIC_REPORTER("$scoped", "scoped.")
METRIC_REPORTER("$multi", "multi.a.")
METRIC_REPORTER("$multi", "multi.b.")
EOF

# build <object> [flags]: the program as shirudo-build compiles it.
build() {
	out=$1
	shift
	"$clang" -target bpf -mcpu=v4 -fno-jump-tables -O2 -g \
		-Wall -Wextra -Wshadow -Wtype-limits -Werror \
		-Wno-missing-declarations -Wno-unused-parameter \
		-I"$root/vendor/linux" -I"$root/vendor/libbpf" -I"$root/bpf/lib" \
		"$@" -c "$pkg/metrics-bridge.bpf.c" -o "$work/$out" \
		2>"$work/clang.err" || {
		cat "$work/clang.err" >&2
		die 'the program does not compile'
	}
}

build metrics-bridge.o -I"$work/reporters"
build metrics-bridge-noreporters.o

# load [object]: start from empty maps.
load() {
	unload
	pins=/sys/fs/bpf/metrics-bridge-test-$$
	mkdir "$pins-maps"
	"$bpftool" prog loadall "$work/${1:-metrics-bridge.o}" "$pins" autoattach \
		pinmaps "$pins-maps" 2>"$work/load.err" || {
		cat "$work/load.err" >&2
		die 'the program does not load'
	}
}

# report <path>: the call a reporter makes.
report() {
	stat "$1" >/dev/null 2>&1 || true
}

dump() {
	"$bpftool" -j map dump pinned "$pins-maps/metrics"
}

# value <kind> <name>: the value of a metric, added over cgroups.
value() {
	dump | jq -r --argjson k "$1" --arg n "$2" \
		'[.[] | select(.formatted.key.kind == $k and .formatted.key.name == $n)
		 | .formatted.value.value] | add // 0'
}

events() {
	dump | jq -r --argjson k "$1" --arg n "$2" \
		'[.[] | select(.formatted.key.kind == $k and .formatted.key.name == $n)
		 | .formatted.value.events] | add // 0'
}

entries() {
	dump | jq -r 'length'
}

# stat_total <index>: accepted 0, rejected 1, dropped 2, unauthorized 3,
# added over CPUs.
stat_total() {
	"$bpftool" -j map dump pinned "$pins-maps/metric_stats" | jq -r --argjson i "$1" \
		'[.[] | select(.formatted.key == $i) | .formatted.values[].value] | add // 0'
}

expect() {
	if [ "$2" = "$3" ]; then
		ok "$1"
	else
		bad "$1: got $2, want $3"
	fi
}

load

echo 'counters and gauges'
report "$cp/t.basic/1"
report "$cp/t.basic/1"
report "$cp/t.basic/1"
expect 'counter adds 1 three times' "$(value $counter t.basic)" 3
expect 'counter counts three events' "$(events $counter t.basic)" 3
report "$cp/t.step/41"
expect 'counter adds n' "$(value $counter t.step)" 41
report "$gp/t.level/7"
report "$gp/t.level/3"
expect 'gauge keeps the last n' "$(value $gauge t.level)" 3
expect 'gauge counts both events' "$(events $gauge t.level)" 2
report "$cp/t.level/5"
expect 'a counter and a gauge of one name are two metrics' \
	"$(value $counter t.level)/$(value $gauge t.level)" 5/3
report "$cp/t.big/999999999999999999"
expect 'n of 18 digits is exact' "$(value $counter t.big)" 999999999999999999
name47=$(printf '%047d' 0 | tr 0 a)
report "$cp/$name47/1"
expect 'a name of 47 characters is accepted' "$(value $counter "$name47")" 1
acc=$(stat_total 0)
len=1
while [ "$len" -le 47 ]; do
	report "$cp/$(printf 'x%0*d' $((len - 1)) 0 | tr 0 y)/1"
	len=$((len + 1))
done
expect 'a name of every length from 1 to 47 is accepted' \
	"$(($(stat_total 0) - acc))" 47
acc=$(stat_total 0)
report "$cp/u_n.d_e.r_s.c_o.r_e.s_i.n_t.h_e.n_a.m_e/1"
expect 'underscores and dots are name characters' \
	"$(($(stat_total 0) - acc))" 1

echo 'malformed reports'
before=$(entries)
acc=$(stat_total 0)
rej=$(stat_total 1)
name48=$(printf '%048d' 0 | tr 0 a)
unauth=$(stat_total 3)
bad_paths=0
for path in \
	"$cp/Upper/1" \
	"$cp/has-dash/1" \
	"$cp/has space/1" \
	"$prefix/x/$key/t.kind/1" \
	"$cp//1" \
	"$cp/t.nodigits/" \
	"$cp/t.letters/1x" \
	"$cp/t.slash/1/" \
	"$cp/t.signed/-1" \
	"$cp/t.long/1234567890123456789" \
	"$cp/$name48/1" \
	"$cp/t.deep/1/2/3" \
	"$prefix/c" \
	"$prefix/c/$key" \
	"$prefix/c/$key/" \
	"$prefix/c/t.nokey/1" \
	"$prefix/c/0123456789abcde/t.short/1" \
	"$prefix/c/0123456789abcdef0/t.long/1" \
	"$prefix/c/0123456789ABCDEF/t.upper/1" \
	"$prefix/c/0123456789abcdeg/t.nothex/1" \
	"$prefix/c/${key}x/t.glued/1" \
	"$prefix/c/$key.t.noslash/1" \
	"$prefix/"; do
	report "$path"
	bad_paths=$((bad_paths + 1))
done
expect 'malformed reports create no entry' "$(entries)" "$before"
expect 'malformed reports are counted as rejected' \
	"$(($(stat_total 1) - rej))" "$bad_paths"
expect 'a malformed report is not counted as unauthorized' \
	"$(stat_total 3)" "$unauth"
expect 'malformed reports are not accepted' "$(stat_total 0)" "$acc"

echo 'keys and prefixes'
before=$(entries)
acc=$(stat_total 0)
rej=$(stat_total 1)
una=$(stat_total 3)
for k in 0123456789abcdee 0000000000000000 ffffffffffffffff fedcba9876543211; do
	report "$prefix/c/$k/t.wrong/1"
done
report "$prefix/g/0123456789abcdee/t.wrong/1"
expect 'a key that is not listed is unauthorized' \
	"$(($(stat_total 3) - una))" 5
expect 'an unauthorized report creates no entry' "$(entries)" "$before"
expect 'an unauthorized report is not accepted' "$(stat_total 0)" "$acc"
expect 'an unauthorized report is not rejected' "$(stat_total 1)" "$rej"
expect 'an unauthorized report does not count' "$(value $counter t.wrong)" 0

report "$prefix/c/$scoped/scoped.ok/2"
report "$prefix/g/$scoped/scoped.depth/6"
report "$prefix/c/$scoped/scoped./1"
expect 'a key reports a name that begins with its prefix' \
	"$(value $counter scoped.ok)/$(value $gauge scoped.depth)" 2/6
expect 'a name equal to the prefix is accepted' "$(value $counter scoped.)" 1
una=$(stat_total 3)
for name in other.name scoped x.scoped.y sc; do
	report "$prefix/c/$scoped/$name/1"
done
expect 'a key cannot report a name outside its prefix' \
	"$(($(stat_total 3) - una))" 4
expect 'a name outside the prefix counts nowhere' \
	"$(value $counter other.name)/$(value $counter scoped)" 0/0
report "$cp/scoped.by.all/3"
expect 'a key with an empty prefix reports every name' \
	"$(value $counter scoped.by.all)" 3
report "$prefix/c/$scoped/t.basic/1"
expect 'a key does not report into the metric of another reporter' \
	"$(value $counter t.basic)" 3

una=$(stat_total 3)
report "$prefix/c/$multi/multi.a.x/1"
report "$prefix/c/$multi/multi.b.x/2"
report "$prefix/c/$multi/multi.c.x/4"
report "$prefix/c/$multi/t.basic/4"
expect 'a key with two prefixes reports under either' \
	"$(value $counter multi.a.x)/$(value $counter multi.b.x)" 1/2
expect 'a key with two prefixes reports under no other' \
	"$(($(stat_total 3) - una))" 2
report "$prefix/c/$scoped/multi.a.x/8"
expect 'the prefixes of one key do not pass to another' \
	"$(value $counter multi.a.x)" 1

echo 'near misses of the prefix'
rej=$(stat_total 1)
for path in \
	/.shirudo-m/v2/c/$key/t.near/1 \
	/.shirudo-mx/v1/c/$key/t.near/1 \
	/.shirudo-m/v1x/c/$key/t.near/1 \
	./.shirudo-m/v1/c/$key/t.near/1 \
	.shirudo-m/v1/c/$key/t.near/1 \
	//.shirudo-m/v1/c/$key/t.near/1 \
	/./.shirudo-m/v1/c/$key/t.near/1 \
	/tmp/.shirudo-m/v1/c/$key/t.near/1 \
	/.shirudo-m \
	/.shirudo-m/v1 \
	/.Shirudo-m/v1/c/$key/t.near/1; do
	report "$path"
done
expect 'near misses are ignored' "$(value $counter t.near)" 0
expect 'near misses are not even rejected' "$(stat_total 1)" "$rej"

echo 'callers'
want=$(($(value $counter t.caller) + 1))
test -e "$cp/t.caller/1" || true
expect 'sh test -e' "$(value $counter t.caller)" "$want"
want=$((want + 1))
python3 -c "import os; os.stat('$cp/t.caller/1')" 2>/dev/null || true
expect 'python os.stat' "$(value $counter t.caller)" "$want"
want=$((want + 1))
python3 -c "
try: open('$cp/t.caller/1')
except OSError: pass" 2>/dev/null || true
expect 'python open' "$(value $counter t.caller)" "$want"
want=$((want + 1))
python3 -c "import os; os.lstat('$cp/t.caller/1')" 2>/dev/null || true
expect 'python os.lstat' "$(value $counter t.caller)" "$want"
want=$((want + 1))
python3 -c "
import ctypes
ctypes.CDLL(None).statx(-100, b'$cp/t.caller/1', 0, 0xfff, ctypes.create_string_buffer(256))" \
	2>/dev/null || true
expect 'statx' "$(value $counter t.caller)" "$want"
want=$((want + 1))
cat "$cp/t.caller/1" >/dev/null 2>&1 || true
expect 'cat' "$(value $counter t.caller)" "$want"

echo 'reporters in other situations'
cat >"$work/reporter.c" <<'EOF'
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* reporter <path> s|x: a stat() or a statx() of the path. */
int main(int argc, char **argv)
{
	struct stat st;

	if (argc != 3)
		return 2;
	if (argv[2][0] == 'x')
		syscall(SYS_statx, AT_FDCWD, argv[1], 0, 0xfff, (void *)0);
	else
		stat(argv[1], &st);
	return 0;
}
EOF
# situation <label> <name> <command>...: the command reports <name> once.
situation() {
	label=$1
	name=$2
	shift 2
	was=$(value $counter "$name")
	"$@" >/dev/null 2>&1 || true
	expect "$label" "$(($(value $counter "$name") - was))" 1
}
chmod 755 "$work"
if command -v perl >/dev/null 2>&1; then
	situation 'perl stat' t.perl perl -e "stat('$cp/t.perl/1')"
fi
if command -v busybox >/dev/null 2>&1; then
	situation 'busybox test -e' t.busybox busybox sh -c "test -e $cp/t.busybox/1"
fi
if "$clang" -O2 -o "$work/reporter" "$work/reporter.c" 2>/dev/null; then
	situation 'a C reporter with stat' t.c.stat "$work/reporter" "$cp/t.c.stat/1" s
	situation 'a C reporter with statx' t.c.statx "$work/reporter" "$cp/t.c.statx/1" x
else
	printf '  skip C reporters: no native compiler\n'
fi
if "$clang" -O2 -static -o "$work/reporter-static" "$work/reporter.c" 2>/dev/null; then
	situation 'a static C reporter' t.c.static "$work/reporter-static" "$cp/t.c.static/1" s
	mkdir "$work/jail"
	cp "$work/reporter-static" "$work/jail/reporter"
	situation 'a reporter in a chroot' t.chroot chroot "$work/jail" /reporter "$cp/t.chroot/1" s
	if command -v setpriv >/dev/null 2>&1; then
		situation 'a user with no capabilities and no new privileges' t.nobody \
			setpriv --reuid 65534 --regid 65534 --clear-groups --bounding-set -all \
			--no-new-privs "$work/reporter-static" "$cp/t.nobody/1" s
	fi
	if command -v unshare >/dev/null 2>&1 && unshare --user --map-root-user true 2>/dev/null; then
		situation 'a reporter in a user, mount and PID namespace' t.userns \
			unshare --user --map-root-user --mount --pid --fork \
			"$work/reporter-static" "$cp/t.userns/1" s
	fi
	if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
		mkdir "$work/image"
		cp "$work/reporter-static" "$work/image/reporter"
		tar -C "$work/image" -c reporter | docker import - metrics-bridge-test >/dev/null
		situation 'a read-only container without capabilities' t.container \
			docker run --rm --read-only --cap-drop ALL --user 65534:65534 \
			--network none --security-opt no-new-privileges \
			metrics-bridge-test /reporter "$cp/t.container/1" s
		docker rmi metrics-bridge-test >/dev/null 2>&1 || true
	fi
fi

echo 'no report from ordinary work'
acc=$(stat_total 0)
rej=$(stat_total 1)
before=$(entries)
find /usr -maxdepth 5 >/dev/null 2>&1 || true
ls -lR /etc >/dev/null 2>&1 || true
python3 -c "
import os
for p in ('/etc/passwd', '/', '/.shirudo-x', '/.shirudo-m', '/run', '/nope'):
    try: os.stat(p)
    except OSError: pass" || true
expect 'ordinary work is not accepted' "$(stat_total 0)" "$acc"
expect 'ordinary work is not rejected' "$(stat_total 1)" "$rej"
expect 'ordinary work creates no entry' "$(entries)" "$before"

echo 'the cgroup of the caller'
cgroup=$(sed -n 's/^0:://p' /proc/self/cgroup)
cgid=$(stat -c %i "/sys/fs/cgroup$cgroup")
report "$cp/t.cgroup/1"
got=$(dump | jq -r --argjson k $counter \
	'[.[] | select(.formatted.key.name == "t.cgroup") | .formatted.key.cgroup] | first')
expect 'the entry carries the cgroup id of the caller' "$got" "$cgid"
if command -v systemd-run >/dev/null 2>&1; then
	scope=$(systemd-run --quiet --scope sh -c \
		"stat $cp/t.scope/1 >/dev/null 2>&1; sed -n 's/^0:://p' /proc/self/cgroup" \
		2>/dev/null || true)
	if [ -n "$scope" ] && [ "$scope" != "$cgroup" ]; then
		scopeid=$(stat -c %i "/sys/fs/cgroup$scope" 2>/dev/null || true)
		got=$(dump | jq -r '[.[] | select(.formatted.key.name == "t.scope")
				     | .formatted.key.cgroup] | first')
		expect 'a caller in another cgroup is told apart' "$got" "$scopeid"
	else
		printf '  skip a caller in another cgroup: no transient scope\n'
	fi
fi

echo 'parallel callers'
base=$(value $counter t.parallel)
n=0
while [ "$n" -lt 8 ]; do
	python3 -c "
import os
for i in range(20000):
    try: os.stat('$cp/t.parallel/1')
    except OSError: pass" &
	n=$((n + 1))
done
wait
expect 'eight processes of 20000 calls add up exactly' \
	"$(($(value $counter t.parallel) - base))" 160000

echo 'decoders'
dump >"$work/dump.json"
jq -r '"return {startTimeUnixNano=\"1\", timeUnixNano=\"2\", data={entries={"
	+ ([.[] | "{key_hex=\"" + (.key | map(.[2:]) | join(""))
		+ "\", value_hex=\"" + (.value | map(.[2:]) | join("")) + "\"},"] | join(""))
	+ "}}}"' "$work/dump.json" >"$work/input.lua"
luajit "$here/decode.lua" "$pkg/decoders/metrics.lua" "$work/input.lua" \
	>"$work/metrics.json" 2>"$work/metrics.err" ||
	bad "metrics decoder: $(cat "$work/metrics.err")"
expect 'the decoder returns a monotonic sum for a counter' \
	"$(jq -r '.[] | select(.name == "shirudo.app.t.basic") | .sum.isMonotonic' "$work/metrics.json")" true
expect 'the decoder returns the counter value' \
	"$(jq -r '.[] | select(.name == "shirudo.app.t.basic") | .sum.dataPoints[0].asInt' "$work/metrics.json")" 3
expect 'the decoder returns a gauge as a gauge' \
	"$(jq -r '[.[] | select(.name == "shirudo.app.t.level" and .gauge != null)] | length' "$work/metrics.json")" 1
expect 'the decoder returns the gauge value' \
	"$(jq -r '.[] | select(.gauge != null and .name == "shirudo.app.t.level") | .gauge.dataPoints[0].asInt' "$work/metrics.json")" 3
expect 'the decoder names the cgroup' \
	"$(jq -r '.[] | select(.name == "shirudo.app.t.cgroup") | .sum.dataPoints[0].attributes[0].value.intValue' "$work/metrics.json")" "$cgid"
expect 'the decoder returns the longest name whole' \
	"$(jq -r --arg n "shirudo.app.$name47" '[.[] | select(.name == $n)] | length' "$work/metrics.json")" 1

python3 - "$bpftool" "$pins-maps/metric_stats" >"$work/stats-input.lua" <<'EOF'
import json, subprocess, sys

def raw(octets):
    return "".join(octet[2:] for octet in octets)

rows = json.loads(subprocess.check_output(
    [sys.argv[1], "-j", "map", "dump", "pinned", sys.argv[2]]))
entries = ['{key_hex="%s",value_hex="%s"}'
           % (raw(row["key"]), "".join(raw(cpu["value"]) for cpu in row["values"]))
           for row in rows]
print('return {startTimeUnixNano="1", timeUnixNano="2", data={value_size=8, n_cpus=%d, entries={%s}}}'
      % (len(rows[0]["values"]), ",".join(entries)))
EOF
luajit "$here/decode.lua" "$pkg/decoders/metric_stats.lua" "$work/stats-input.lua" \
	>"$work/stats.json" 2>"$work/stats.err" ||
	bad "stats decoder: $(cat "$work/stats.err")"
expect 'the stats decoder returns the accepted count' \
	"$(jq -r '.[0].sum.dataPoints[] | select(.attributes[0].value.stringValue == "accepted") | .asInt' "$work/stats.json")" \
	"$(stat_total 0)"
expect 'the stats decoder returns the rejected count' \
	"$(jq -r '.[0].sum.dataPoints[] | select(.attributes[0].value.stringValue == "rejected") | .asInt' "$work/stats.json")" \
	"$(stat_total 1)"
expect 'the stats decoder returns the unauthorized count' \
	"$(jq -r '.[0].sum.dataPoints[] | select(.attributes[0].value.stringValue == "unauthorized") | .asInt' "$work/stats.json")" \
	"$(stat_total 3)"

echo 'decoder limits'
for table in 1 512; do
	if luajit "$here/decode.lua" "$pkg/decoders/metrics.lua" \
		--synthetic "$table" >/dev/null 2>"$work/limit.err"; then
		ok "$table entries of the longest name decode: $(cat "$work/limit.err")"
	else
		bad "$table entries of the longest name: $(tail -1 "$work/limit.err")"
	fi
done

echo 'a full table'
load
python3 - "$cp" <<'EOF'
import os, sys

for i in range(600):
    try:
        os.stat("%s/ovf.%d/1" % (sys.argv[1], i))
    except OSError:
        pass
EOF
expect 'the table holds 512 entries' "$(entries)" 512
expect 'the reports it kept are accepted' "$(stat_total 0)" 512
expect 'the reports that did not fit are dropped' "$(stat_total 2)" 88
report "$cp/ovf.0/1"
expect 'a metric that is in the table still counts' "$(value $counter ovf.0)" 2

echo 'a build without reporters'
load metrics-bridge-noreporters.o
report "$cp/t.any/1"
report "$gp/t.any/1"
expect 'with no reporters every well-formed report is unauthorized' \
	"$(stat_total 3)" 2
expect 'with no reporters nothing is accepted or kept' \
	"$(stat_total 0)/$(entries)" 0/0
report "$cp/Bad/1"
expect 'with no reporters a malformed report is still rejected' \
	"$(stat_total 1)" 1

if [ "$nfail" -gt 0 ]; then
	printf '%d cases passed, %d failed\n' "$pass" "$nfail" >&2
	exit 1
fi
printf '%d cases passed\n' "$pass"
