#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3016 -- an attach script reads the devices of a network namespace from
# the kernel through bpf/lib/netdev.lua, and the plan it returns names
# them: by kind, by an alternative name, with the facts of each record,
# behind a device that outgrew the default buffer of a dump and one
# whose answer fits no datagram of 64 KiB, and on more devices than the
# constant instruction budget pays for.
# Needs a private network namespace and dummy and veth devices (skips
# otherwise).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

H="$(pwd)/helper/test-attach-script"
LIB="$(pwd)/../bpf/lib/netdev.lua"
export H LIB

[ -x "$H" ] || test_skip_all "test-attach-script not built (make -C testing test-helpers)"
command -v ip >/dev/null 2>&1 || test_skip_all "no ip"
command -v unshare >/dev/null 2>&1 || test_skip_all "no unshare"
if unshare --net true 2>/dev/null; then
	NS="unshare --net"
elif unshare --user --map-root-user --net true 2>/dev/null; then
	NS="unshare --user --map-root-user --net"
else
	test_skip_all "no private network namespace"
fi
# shellcheck disable=SC2086 # a command with its options, to be split
$NS sh -c 'ip link add d0 type dummy && ip link add v0 type veth peer name v1' \
	2>/dev/null || test_skip_all "no dummy or veth devices"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export WORK

# rule <name> <condition on dev>: a script that plans xdp_main on each
# device the condition holds for.
rule() {
	cat >"$WORK/$1.lua" <<EOF
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
function attach(input)
	local plan = { links = {} }

	for _, dev in ipairs(netdev.list()) do
		if $2 then
			plan.links[#plan.links + 1] = {
				program = "xdp_main", ifindex = dev.ifindex,
			}
		end
	end
	return plan
end
EOF
}

# The commands of one case run in a namespace of their own, in which
# plan <rule> prints the plan of that script and ifindex <device> the
# index of a device.
in_netns() {
	# shellcheck disable=SC2086 # a command with its options, to be split
	$NS sh -c '
		plan() {
			"$H" load attach xdp_main=xdp.frags - "$LIB" "$WORK/$1.lua"
		}
		ifindex() {
			ip -o link show dev "$1" | cut -d: -f1
		}
		'"$1"
}

rule dummies 'dev.kind == "dummy"'
rule uplink 'netdev.known_as(dev, "uplink0")'
rule late 'dev.name == "late"'

test_expect_success 'a rule by kind plans a link for each device of the kind' '
	in_netns "
		ip link add d0 type dummy &&
		ip link add v0 type veth peer name v1 &&
		ip link add d1 type dummy &&
		plan dummies >\$WORK/kind.out &&
		printf \"link xdp_main %s fail\\n\" \$(ifindex d0) \$(ifindex d1) >\$WORK/kind.want &&
		cmp \$WORK/kind.out \$WORK/kind.want
	"
'

test_expect_success 'a device answers to its name and to an alternative one' '
	in_netns "
		ip link add d0 type dummy &&
		ip link add d1 type dummy &&
		ip link property add dev d1 altname uplink0 &&
		plan uplink >\$WORK/alt.out &&
		echo \"link xdp_main \$(ifindex d1) fail\" >\$WORK/alt.want &&
		cmp \$WORK/alt.out \$WORK/alt.want &&
		ip link property del dev d1 altname uplink0 &&
		ip link set dev d0 name uplink0 &&
		plan uplink >\$WORK/name.out &&
		echo \"link xdp_main \$(ifindex uplink0) fail\" >\$WORK/name.want &&
		cmp \$WORK/name.out \$WORK/name.want
	"
'

cat >"$WORK/facts.lua" <<'EOF'
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
local function fact(dev, field, want)
	if dev[field] ~= want then
		error(dev.name .. "." .. field .. " is " .. tostring(dev[field]))
	end
end

function attach(input)
	local by_name = {}

	for _, dev in ipairs(netdev.list()) do
		by_name[dev.name] = dev
	end
	local lo, d0, v0, v1 = by_name.lo, by_name.d0, by_name.v0, by_name.v1

	fact(lo, "ifindex", 1)
	fact(lo, "loopback", true)
	fact(lo, "up", false)
	fact(lo, "kind", "")
	fact(lo, "link", 0)
	fact(lo, "master", 0)
	fact(lo, "link_netns", nil)
	fact(lo, "data", nil)
	if netdev.l2_len(lo) ~= 0 or #lo.altnames ~= 0 then
		error("lo has a link layer header or an alternative name")
	end
	fact(d0, "kind", "dummy")
	fact(d0, "loopback", false)
	fact(d0, "up", true)
	fact(d0, "mtu", 1400)
	fact(d0, "alias", "edge of the test")
	fact(d0, "slave_kind", "")
	if netdev.l2_len(d0) ~= 14 or #d0.altnames ~= 2 or
	   d0.altnames[1] ~= "first" or d0.altnames[2] ~= "second" then
		error("d0 has another header or other alternative names")
	end
	fact(v0, "kind", "veth")
	fact(v0, "link", v1.ifindex)
	fact(v1, "link", v0.ifindex)
	fact(v0, "alias", "")
	return { links = { { program = "xdp_main", ifindex = d0.ifindex } } }
end
EOF

test_expect_success 'the record of a device carries what the kernel reports of it' '
	in_netns "
		ip link add d0 mtu 1400 type dummy &&
		ip link add v0 type veth peer name v1 &&
		ip link set dev d0 up alias \"edge of the test\" &&
		ip link property add dev d0 altname first altname second &&
		plan facts >\$WORK/facts.out &&
		echo \"link xdp_main \$(ifindex d0) fail\" >\$WORK/facts.want &&
		cmp \$WORK/facts.out \$WORK/facts.want
	"
'

cat >"$WORK/features.lua" <<'EOF'
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
function attach(input)
	local features = netdev.xdp_features()
	local plan = { links = {} }

	for _, dev in ipairs(netdev.list()) do
		if features[dev.ifindex] == nil then
			error(dev.name .. " has no features")
		end
		if features[dev.ifindex] ~= "0" then
			plan.links[#plan.links + 1] = {
				program = "xdp_main", ifindex = dev.ifindex,
				on_refusal = "skip",
			}
		end
	end
	return plan
end
EOF

test_expect_success 'the XDP features of every device come from the netdev family' '
	in_netns "
		ip link add d0 type dummy &&
		ip link add v0 type veth peer name v1 &&
		plan features >\$WORK/features.out &&
		grep -qx \"link xdp_main \$(ifindex v0) skip\" \$WORK/features.out &&
		grep -qx \"link xdp_main \$(ifindex v1) skip\" \$WORK/features.out
	"
'

# 240 names of 127 bytes make an answer of 32 KiB, which the buffer of a
# dump without IFLA_EXT_MASK does not hold.
i=0
while [ "$i" -lt 240 ]; do
	printf 'link property add dev d0 altname n%03d%0123d\n' "$i" 0
	i=$((i + 1))
done >"$WORK/names.batch"

test_expect_success 'a device with 240 alternative names hides no device after it' '
	in_netns "
		ip link add d0 type dummy &&
		ip -batch \$WORK/names.batch &&
		ip link add late type dummy &&
		plan late >\$WORK/late.out &&
		echo \"link xdp_main \$(ifindex late) fail\" >\$WORK/late.want &&
		cmp \$WORK/late.out \$WORK/late.want &&
		plan dummies >\$WORK/both.out &&
		test \$(wc -l <\$WORK/both.out) -eq 2
	"
'

# A device takes 496 names, and its answer of 66 KiB then outgrows a
# datagram of 64 KiB.
while [ "$i" -lt 496 ]; do
	printf 'link property add dev d0 altname n%03d%0123d\n' "$i" 0
	i=$((i + 1))
done >"$WORK/more-names.batch"

test_expect_success 'a device with every alternative name it takes is read, and those after it' '
	in_netns "
		ip link add d0 type dummy &&
		ip -batch \$WORK/names.batch &&
		ip -batch \$WORK/more-names.batch &&
		ip link add late type dummy &&
		plan late >\$WORK/all.out &&
		echo \"link xdp_main \$(ifindex late) fail\" >\$WORK/all.want &&
		cmp \$WORK/all.out \$WORK/all.want &&
		plan dummies >\$WORK/all-dummies.out &&
		test \$(wc -l <\$WORK/all-dummies.out) -eq 2
	"
'

# The million instructions a script starts with read 3,000 devices through
# the library and run out before 4,500.
i=0
while [ "$i" -lt 6000 ]; do
	echo "link add m$i type dummy"
	i=$((i + 1))
done >"$WORK/many.batch"

test_expect_success 'each answer of a dump pays for the work of reading it' '
	in_netns "
		ip -batch \$WORK/many.batch &&
		plan dummies >\$WORK/many.out &&
		test \$(wc -l <\$WORK/many.out) -eq 6000
	"
'

test_expect_success 'a rule that fails prints its error and no plan' '
	rule broken "dev.nothing.here" &&
	! in_netns "plan broken" >"$WORK/broken.out" 2>"$WORK/broken.err" &&
	! test -s "$WORK/broken.out" &&
	grep -q "^attach script: .*broken.lua.*nothing" "$WORK/broken.err"
'

test_done
