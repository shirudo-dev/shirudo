#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3016 -- an attach script reads the devices of a network namespace from
# the kernel through bpf/lib/netdev.lua, and the plan it returns names
# them: by kind, by an alternative name, as the end of a pair whose peer
# is in another namespace, with the facts of each record,
# behind a device that outgrew the default buffer of a dump and one
# whose answer fits no datagram of 64 KiB, and on more devices than the
# constant instruction budget pays for. A plan carries the entries it
# wants in the maps of its upatch as bytes. An export function of the
# script joins the devices it reads with the links it is given, and
# returns the same record for the same devices. A run that records its
# dumps leaves a file from which a rule gives its plan in a namespace
# without those devices.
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
# plan <rule> prints the plan of that script, record <rule> <links> what
# its export function returns over those links, and ifindex <device> the
# index of a device. plan_recorded <rule> <file> writes the dumps of the
# run to the file beside the plan, and plan_replayed <rule> <file> prints
# the plan the rule gives over them.
in_netns() {
	# shellcheck disable=SC2086 # a command with its options, to be split
	$NS sh -c '
		plan() {
			"$H" load attach xdp_main=xdp.frags - "$LIB" "$WORK/$1.lua"
		}
		record() {
			"$H" "export=$2" export xdp_main=xdp.frags - "$LIB" "$WORK/$1.lua"
		}
		plan_recorded() {
			"$H" "--record=$2" load attach xdp_main=xdp.frags - "$LIB" "$WORK/$1.lua"
		}
		plan_replayed() {
			"$H" "--replay=$2" load attach xdp_main=xdp.frags - "$LIB" "$WORK/$1.lua"
		}
		ifindex() {
			ip -o link show dev "$1" | cut -d: -f1
		}
		'"$1"
}

rule dummies 'dev.kind == "dummy"'
rule uplink 'netdev.known_as(dev, "uplink0")'
rule late 'dev.name == "late"'
rule endpoints 'netdev.endpoint(dev)'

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

# Run in a namespace of its own with the PID of a process in another one:
# the peer of h0 goes there, and both ends of v0 stay here.
cat >"$WORK/beside.sh" <<'EOF'
ip link add d0 type dummy &&
ip link add v0 type veth peer name v1 &&
ip link add h0 type veth peer name p0 netns "$1" &&
"$H" load attach xdp_main=xdp.frags - "$LIB" "$WORK/endpoints.lua" >"$WORK/beside.out" &&
echo "link xdp_main $(ip -o link show dev h0 | cut -d: -f1) fail" >"$WORK/beside.want"
EOF

# What the kernel of the test may not build, netkit, and a device that is
# no end of a pair, from records made up here.
cat >"$WORK/pairs.lua" <<'EOF'
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
function attach(input)
	local records = {
		{ { kind = "veth", link_netns = 0 }, true },
		{ { kind = "netkit", link_netns = 7 }, true },
		{ { kind = "veth" }, false },
		{ { kind = "netkit" }, false },
		{ { kind = "vlan", link_netns = 0 }, false },
		{ { kind = "", link_netns = 0 }, false },
	}

	for i, record in ipairs(records) do
		if netdev.endpoint(record[1]) ~= record[2] then
			error("record " .. i .. " is " .. tostring(netdev.endpoint(record[1])))
		end
	end
	return { links = {} }
end
EOF

test_expect_success 'the end of a pair is an endpoint while its peer is in another namespace' '
	in_netns "
		plan pairs &&
		ip link add v0 type veth peer name v1 &&
		plan endpoints >\$WORK/here.out &&
		! test -s \$WORK/here.out &&
		unshare --net sh \$WORK/beside.sh \$\$ &&
		cmp \$WORK/beside.out \$WORK/beside.want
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

# The devices of kind dummy and veth with the links shirudo found on
# each, and whether the rule of the dummies selects the device.
cat >"$WORK/report.lua" <<'EOF'
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
function export(input)
	local found, devices = {}, {}

	for _, link in ipairs(input.attached) do
		local links = found[link.ifindex] or {}

		links[#links + 1] = {
			program = link.program, state = link.state,
			reason = link.reason,
		}
		found[link.ifindex] = links
	end
	for _, dev in ipairs(netdev.list()) do
		if dev.kind == "dummy" or dev.kind == "veth" then
			devices[#devices + 1] = {
				name = dev.name, ifindex = dev.ifindex,
				selected = dev.kind == "dummy",
				links = found[dev.ifindex] or {},
			}
		end
	end
	return { devices = devices, programs = #input.programs }
end
EOF

# plain <file>: the OTLP value of a record as the JSON of its table.
cat >"$WORK/plain.py" <<'EOF'
import json, sys

def plain(value):
    if "kvlistValue" in value:
        return {kv["key"]: plain(kv["value"])
                for kv in value["kvlistValue"]["values"]}
    if "arrayValue" in value:
        return [plain(item) for item in value["arrayValue"]["values"]]
    if "intValue" in value:
        return int(value["intValue"])
    for kind in ("stringValue", "boolValue", "doubleValue"):
        if kind in value:
            return value[kind]
    raise SystemExit("unknown value %r" % value)

print(json.dumps(plain(json.load(open(sys.argv[1]))), sort_keys=True))
EOF

# want <d0> <v0> <v1>: the record of a dummy with a link and a veth pair
# of which one end refused its link, by their indexes.
cat >"$WORK/want.py" <<'EOF'
import json, sys

d0, v0, v1 = (int(arg) for arg in sys.argv[1:])
devices = [
    {"name": "d0", "ifindex": d0, "selected": True,
     "links": [{"program": "xdp_main", "state": "attached"}]},
    {"name": "v0", "ifindex": v0, "selected": False,
     "links": [{"program": "xdp_main", "state": "refused",
                "reason": "another XDP program attached"}]},
    {"name": "v1", "ifindex": v1, "selected": False, "links": []},
]
devices.sort(key=lambda dev: dev["ifindex"])
print(json.dumps({"programs": 1, "devices": devices}, sort_keys=True))
EOF

test_expect_success 'an export function joins the devices it reads with the links it is given' '
	in_netns "
		ip link add d0 type dummy &&
		ip link add v0 type veth peer name v1 &&
		d0=\$(ifindex d0) && v0=\$(ifindex v0) && v1=\$(ifindex v1) &&
		record report \"xdp_main:\$d0:attached,xdp_main:\$v0:refused:another XDP program attached\" >\$WORK/record.out &&
		python3 \$WORK/plain.py \$WORK/record.out >\$WORK/record.got &&
		python3 \$WORK/want.py \$d0 \$v0 \$v1 >\$WORK/record.want &&
		cmp \$WORK/record.got \$WORK/record.want
	"
'

test_expect_success 'the record of the same devices is the same bytes from run to run' '
	in_netns "
		ip link add d0 type dummy &&
		ip link add v0 type veth peer name v1 &&
		links=xdp_main:\$(ifindex d0):attached &&
		record report \$links >\$WORK/same.first &&
		for run in 1 2 3 4 5 6 7 8; do
			record report \$links >\$WORK/same.again &&
			cmp \$WORK/same.first \$WORK/same.again || exit 1
		done
	"
'

test_expect_success 'an export function that fails prints its error and no record' '
	printf "%s\n" "-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause" \
		"function export(input) return netdev.list()[1].nothing.here end" \
		>"$WORK/unreported.lua" &&
	! in_netns "record unreported \"\"" >"$WORK/unreported.out" 2>"$WORK/unreported.err" &&
	! test -s "$WORK/unreported.out" &&
	grep -q "^attach script: .*unreported.lua.*nothing" "$WORK/unreported.err" &&
	! in_netns "\"\$H\" export missing xdp_main=xdp.frags - \"\$LIB\" \"\$WORK/report.lua\"" \
		>"$WORK/missing.out" 2>"$WORK/missing.err" &&
	! test -s "$WORK/missing.out" &&
	grep -q "^attach script: no function missing" "$WORK/missing.err"
'

cat >"$WORK/entries.lua" <<'EOF'
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
function attach(input)
	local plan = { links = {}, maps = {} }

	for _, dev in ipairs(netdev.list()) do
		if dev.kind == "dummy" then
			plan.maps[#plan.maps + 1] = {
				map = "dev_cfg",
				key = shirudo.u32le(dev.ifindex),
				value = shirudo.u16le(dev.mtu) .. string.char(dev.up and 1 or 0, 0),
			}
		end
	end
	plan.maps[#plan.maps + 1] = { map = "node_cfg", key = "\0\0\0\0", value = "dummies" }
	return plan
end
EOF

test_expect_success 'a plan carries the entries of its maps as bytes, by map and by key' '
	in_netns "
		ip link add d0 type dummy &&
		ip link add v0 type veth peer name v1 &&
		ip link add d1 mtu 9000 type dummy &&
		ip link set dev d1 up &&
		plan entries >\$WORK/entries.out &&
		{
			printf \"map dev_cfg %02x000000 dc050000\\n\" \$(ifindex d0) &&
			printf \"map dev_cfg %02x000000 28230100\\n\" \$(ifindex d1) &&
			echo \"map node_cfg 00000000 64756d6d696573\"
		} >\$WORK/entries.want &&
		cmp \$WORK/entries.out \$WORK/entries.want
	"
'

cat >"$WORK/owned.lua" <<'EOF'
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
function attach(input)
	local plan = { links = {}, maps = {}, owned = { "node_cfg", "dev_cfg" } }

	for _, dev in ipairs(netdev.list()) do
		if dev.kind == "dummy" then
			plan.maps[#plan.maps + 1] = {
				map = "dev_cfg",
				key = shirudo.u32le(dev.ifindex),
				value = shirudo.u16le(dev.mtu),
			}
		end
	end
	return plan
end
EOF

test_expect_success 'a plan names the maps it owns, one without an entry too' '
	in_netns "
		ip link add d0 type dummy &&
		plan owned >\$WORK/owned.out &&
		{
			printf \"map dev_cfg %02x000000 dc05\\n\" \$(ifindex d0) &&
			echo \"owned dev_cfg\" &&
			echo \"owned node_cfg\"
		} >\$WORK/owned.want &&
		cmp \$WORK/owned.out \$WORK/owned.want
	"
'

cat >"$WORK/twice.lua" <<'EOF'
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
function attach(input)
	return { links = {}, owned = { "dev_cfg", "dev_cfg" } }
end
EOF

test_expect_success 'a plan that owns a map twice is no plan' '
	! in_netns "plan twice" >"$WORK/twice.out" 2>"$WORK/twice.err" &&
	! test -s "$WORK/twice.out" &&
	grep -q "the plan owns the map dev_cfg twice" "$WORK/twice.err"
'

test_expect_success 'a rule that fails prints its error and no plan' '
	rule broken "dev.nothing.here" &&
	! in_netns "plan broken" >"$WORK/broken.out" 2>"$WORK/broken.err" &&
	! test -s "$WORK/broken.out" &&
	grep -q "^attach script: .*broken.lua.*nothing" "$WORK/broken.err"
'

test_expect_success 'a rule gives its plan again over the dumps a run recorded' '
	in_netns "
		ip link add d0 type dummy &&
		ip link add v0 type veth peer name v1 &&
		ip link add d1 type dummy &&
		ip link property add dev d1 altname uplink0 &&
		plan_recorded dummies \$WORK/node.rec >\$WORK/recorded.out &&
		printf \"link xdp_main %s fail\\n\" \$(ifindex d0) \$(ifindex d1) >\$WORK/recorded.want &&
		printf \"link xdp_main %s fail\\n\" \$(ifindex d1) >\$WORK/uplink.want &&
		cmp \$WORK/recorded.out \$WORK/recorded.want
	" &&
	in_netns "
		plan dummies >\$WORK/elsewhere.out &&
		! test -s \$WORK/elsewhere.out &&
		plan_replayed dummies \$WORK/node.rec >\$WORK/replayed.out &&
		cmp \$WORK/replayed.out \$WORK/recorded.want
	"
'

test_expect_success 'another rule reads the same recording' '
	in_netns "
		plan_replayed uplink \$WORK/node.rec >\$WORK/other-rule.out &&
		cmp \$WORK/other-rule.out \$WORK/uplink.want
	"
'

cat >"$WORK/addresses.lua" <<'EOF'
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
local RTM_GETADDR = 22

function attach(input)
	shirudo.nl_dump(0, RTM_GETADDR, string.rep("\0", 8))
	return { links = {} }
end
EOF

test_expect_success 'a dump the recording does not hold fails the rule' '
	in_netns "plan addresses" >"$WORK/addresses.out" &&
	! in_netns "plan_replayed addresses \$WORK/node.rec" \
		>"$WORK/lacking.out" 2>"$WORK/lacking.err" &&
	! test -s "$WORK/lacking.out" &&
	grep -q "nl_dump: the recording holds no answer to this request" "$WORK/lacking.err"
'

test_expect_success 'a file that is no recording gives no plan' '
	head -c 100 "$WORK/node.rec" >"$WORK/cut.rec" &&
	{ cat "$WORK/node.rec" && printf "\\0"; } >"$WORK/long.rec" &&
	echo junk >"$WORK/junk.rec" &&
	for rec in cut long junk; do
		! in_netns "plan_replayed dummies \$WORK/$rec.rec" \
			>"$WORK/$rec.out" 2>"$WORK/$rec.err" &&
		! test -s "$WORK/$rec.out" &&
		grep -q "$rec.rec: Bad message" "$WORK/$rec.err" || return 1
	done
'

test_done
