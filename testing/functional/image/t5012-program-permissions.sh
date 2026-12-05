#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t5012 -- a labelled program on a program image holds the permissions that
# its label and the runtime image's allow line both name, and nothing else
# on the target does. It runs in a VM of its own that the image family
# boots with a config that lists three program images, of which the
# runtime image allows two something and the list marks one as external,
# for another task to map. A listed and allowed root counts on a
# mapping another task made as well, while that mapping is an enforcing
# one. With the bpf permission a program loads and attaches programs of
# the types that filter what passes them, keeps maps of its own and
# reaches nothing of the runtime's. The VM boots twice: the first boot
# adds another image and stages a config that lists it, and the second
# finds it mapped. One image no config lists: the runtime image does, as
# external and with a grant for the path of its probe, which holds under
# either config, and a config that lists the image again is refused. A
# bundle that TEST_VM_RUNC gave a runc binary has an image of it listed
# the same way, with bpf granted to its path. runc then runs a container
# under the device rules of its spec, under either config, and is
# refused the device filter where it holds no permission.
#
# The image family boots a third VM, program-clash, with the config that
# lists the image of the runtime image again. No config comes to be
# active that way by image stage, which refuses it: a release does it,
# that comes to list what a deployed config lists. The cases of that VM
# find the target up, warned once, the image counted, and the grant as
# the runtime image gives it.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

[ "${SHIRUDO_TEST_PROGRAM_IMAGES_VM:-0}" = 1 ] ||
	test_skip_all "run with make -C testing functional/image (a VM whose boot config lists program images)"
P=/run/shirudo/images/probe/usr/bin
I=/var/lib/shirudo/images
F=/run/shirudo/runtime/usr/bin/shirudo-image-fault
T=/tmp/shirudo-permission-probe.table
W=$(mktemp -d) || exit 1
C=/var/tmp/shirudo-test-container
RUNC=$W/merged/usr/bin/runc
trap 'umount "$W/bind" 2>/dev/null || :
	umount "$W/merged" 2>/dev/null || :
	umount "$W/mnt" 2>/dev/null || :; rm -rf "$W" "$T" "$C"' EXIT

# The pid a probe told on its first line of $1, once it is there.
probe_pid()
{
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
		pid=$(sed -n "s/^pid=//p" "$1")
		[ -z "$pid" ] || return 0
		sleep 0.1
	done
	return 1
}

# Whether a probe said the line $1 in $2; what it said instead is shown.
said()
{
	grep -qx "$1" "$2" || {
		cat "$2" >&2
		return 1
	}
}

# Map the image of prefix $1 as a task other than the runtime does, with
# the verity arguments $2 after its table. The labelled probe makes the
# mapping from the table in $T: it holds the device-mapper permission,
# which veritysetup has not.
map_device()
{
	data=$(losetup --read-only --find --show "$1.img") &&
	hash=$(losetup --read-only --find --show "$1.verity") &&
	python3 - "$1" "$data" "$hash" "$2" >"$T" <<"PYTABLE" &&
import os, struct, sys

prefix, data, tree, arguments = sys.argv[1:]
with open(prefix + ".verity", "rb") as f:
    superblock = f.read(512)
assert superblock[:8] == b"verity\0\0", superblock[:8]
hash_type, = struct.unpack_from("<I", superblock, 12)
algorithm = superblock[32:64].rstrip(b"\0").decode()
data_block, hash_block, blocks = struct.unpack_from("<IIQ", superblock, 64)
salt_size, = struct.unpack_from("<H", superblock, 80)
salt = superblock[88:88 + salt_size].hex() or "-"
with open(prefix + ".roothash") as f:
    root = f.read().strip()

def device(path):
    number = os.stat(path).st_rdev
    return "%d:%d" % (os.major(number), os.minor(number))

print("%d %d %s %s %d %d %d 1 %s %s %s%s" % (
    blocks * data_block // 512, hash_type, device(data), device(tree),
    data_block, hash_block, blocks, algorithm, root, salt, arguments))
PYTABLE
	"$P/probe" verity-map >"$W/map" &&
	said "map=0" "$W/map"
}

unmap_device()
{
	"$P/probe" verity-unmap >"$W/unmap" &&
	said "unmap=0" "$W/unmap" &&
	losetup --detach "$data" "$hash"
}

# The same, mounted at $W/mnt.
map_as_another_task()
{
	map_device "$1" "$2" &&
	mkdir -p "$W/mnt" &&
	mount -o ro,nosuid,nodev \
		"/dev/dm-$(sed -n "s/^minor=//p" "$W/map")" "$W/mnt"
}

unmap()
{
	umount "$W/mnt" &&
	unmap_device
}

# How many devices are recorded as the runtime image.
runtime_records()
{
	"$F" device-records |
		grep -c "^kind=1 allow=0 root=$(cat "$I/runtime.roothash")\$"
}

# What the labelled program of the image mounted at $W/mnt gets from the
# device-mapper guard: 0, or the errno of the refusal.
mapped_probe()
{
	"$W/mnt/usr/bin/probe" dm >"$W/out" &&
	said "dm=$1" "$W/out"
}

# Merge the image at $W/mnt at $W/merged as an extension image is merged
# into /usr: the lowest layer but one of an overlay, below the layers $2
# and with the mount options $1, both empty or ending in their separator.
merge()
{
	mkdir -p "$W/base" "$W/merged" &&
	mount -t overlay overlay -o "$1lowerdir=$2$W/mnt:$W/base" "$W/merged"
}

# What the program $1 of the merged image gets from the device-mapper
# guard: 0, or the errno of the refusal.
merged()
{
	"$W/merged/usr/bin/$1" dm >"$W/out" &&
	said "dm=$2" "$W/out"
}

# Label the file $1 as one that asks for the device-mapper permission.
label()
{
	python3 -c "
import os, sys
os.setxattr(sys.argv[1], \"security.bpf.shirudo.allow\", (1).to_bytes(8, \"little\"))
" "$1"
}

# The tamper counter $1, as status tells it.
counter()
{
	"$SHIRUDO_BIN" status --json | python3 -c "
import json, sys
print(json.load(sys.stdin)[\"tamper_attempts\"][\"counters\"][sys.argv[1]])
" "$1"
}

# How many refusals the guards counted in all.
tampers()
{
	"$SHIRUDO_BIN" status --json | python3 -c "
import json, sys
print(json.load(sys.stdin)[\"tamper_attempts\"][\"total\"])
"
}

# runc proxies the notification socket of the unit it runs in and waits
# for a READY=1 that no container of this test sends.
unset NOTIFY_SOCKET

# Map and merge the image of the container runtime, and write a bundle
# for it at $C: the guest's static busybox as the root file system, with
# a node for a device that the standard device rules leave out, and the
# spec that runc writes, but for the command, the terminal and what the
# guest's kernel was built without, a namespace or the mqueue file
# system.
container_bundle()
{
	map_as_another_task "$I/program-runc" "" &&
	merge ro, "" &&
	rm -rf "$C" &&
	mkdir -p "$C/rootfs/bin" "$C/rootfs/dev" "$C/rootfs/proc" \
		"$C/rootfs/sys" &&
	! ldd "$(command -v busybox)" >/dev/null 2>&1 &&
	cp "$(command -v busybox)" "$C/rootfs/bin/busybox" &&
	ln -s busybox "$C/rootfs/bin/sh" &&
	mknod -m 666 "$C/rootfs/kmsg" c 1 11 &&
	( exec 3<"$C/rootfs/kmsg" ) &&
	cat >"$C/rootfs/devices" <<"DEVICES" &&
for f in /dev/null /dev/urandom /kmsg; do
	if ( exec 3<"$f" ) 2>/dev/null; then
		echo "$f opens"
	else
		echo "$f is refused"
	fi
done
echo "$(($(busybox head -c 4 /dev/urandom | busybox wc -c))) bytes of /dev/urandom"
DEVICES
	(cd "$C" && "$RUNC" spec) &&
	python3 - "$C/config.json" <<"PYSPEC"
import json, os, sys

with open(sys.argv[1]) as f:
    spec = json.load(f)
with open("/proc/filesystems") as f:
    mqueue = "mqueue" in f.read().split()
names = {"network": "net", "mount": "mnt"}
spec["process"]["terminal"] = False
spec["process"]["args"] = ["/bin/sh", "/devices"]
spec["linux"]["namespaces"] = [
    n for n in spec["linux"]["namespaces"]
    if os.path.exists("/proc/self/ns/" + names.get(n["type"], n["type"]))]
spec["mounts"] = [m for m in spec["mounts"] if mqueue or m["type"] != "mqueue"]
assert spec["linux"]["resources"]["devices"] == [
    {"allow": False, "access": "rwm"}], spec["linux"]["resources"]
with open(sys.argv[1], "w") as f:
    json.dump(spec, f)
PYSPEC
}

container_done()
{
	umount "$W/merged" &&
	unmap
}

# The status and the pid that runc tells of the test's container.
container_state()
{
	"$RUNC" state shirudo-test | python3 -c "
import json, sys
state = json.load(sys.stdin)
print(state[\"status\"], state[\"pid\"])
"
}

# What the device rules let the container open, run by the runc $1 with
# the options after it.
contained()
{
	runc=$1 &&
	shift &&
	"$runc" "$@" run --bundle "$C" shirudo-test >"$W/out" 2>"$W/err" &&
	said "/dev/null opens" "$W/out" &&
	said "/dev/urandom opens" "$W/out" &&
	said "/kmsg is refused" "$W/out" &&
	said "4 bytes of /dev/urandom" "$W/out"
}

if [ "${SHIRUDO_TEST_PROGRAM_CLASH:-0}" = 1 ]; then

test_expect_success 'a boot config that lists an image of the runtime image again does not stop init' '
	grep -q "\"name\":\"shipped\"" /run/shirudo/config/etc/shirudo/images.json &&
	grep -q "\"name\":\"shipped\"" /run/shirudo/runtime/etc/shirudo/images.json &&
	mountpoint -q /run/shirudo/images/probe &&
	"$P/probe" dm >"$W/out" &&
	said "dm=0" "$W/out"
'

test_expect_success 'init warned once, of the image by its name and with the reason' '
	journalctl -b -u shirudo-initrd.service --no-pager >"$W/journal" &&
	grep "ignoring" "$W/journal" >"$W/warned" &&
	[ "$(wc -l <"$W/warned")" = 1 ] &&
	grep -q "image: ignoring program image shipped of the config: the runtime image lists an image of that name\$" "$W/warned" &&
	"$SHIRUDO_BIN" init >"$W/init" 2>&1 &&
	[ "$(grep -c "ignoring" "$W/init")" = 1 ] &&
	grep -q "ignoring program image shipped of the config: the runtime image lists an image of that name\$" "$W/init"
'

test_expect_success 'image status counts the image that init left out' '
	"$SHIRUDO_BIN" image status --json >"$W/status" &&
	python3 -c "
import json, sys
sys.exit(json.load(open(sys.argv[1]))[\"ignored_program_images\"] != 1)
" "$W/status" &&
	"$SHIRUDO_BIN" image status >"$W/text" &&
	grep -Eq "^Ignored images: +1\$" "$W/text"
'

test_expect_success 'the image holds what the runtime image grants it and nothing the config adds' '
	root=$(cat "$I/program-shipped.roothash") &&
	grep -q "/usr/bin/plain" /run/shirudo/config/etc/shirudo/images.json &&
	! grep -q "/usr/bin/plain" /run/shirudo/runtime/etc/shirudo/images.json &&
	map_as_another_task "$I/program-shipped" "" &&
	"$F" device-records >"$W/records" &&
	grep -qx "kind=4 allow=1 root=$root" "$W/records" &&
	mapped_probe 0 &&
	"$W/mnt/usr/bin/plain" dm >"$W/out" &&
	said "dm=1" "$W/out" &&
	unmap
'

test_done
fi

if [ "${SHIRUDO_TEST_BOOT:-1}" = 2 ]; then

test_expect_success 'the staged config booted and init mapped the image that was added' '
	mountpoint -q /run/shirudo/images/probe &&
	mountpoint -q /run/shirudo/images/added &&
	! [ -e /run/shirudo/images/unallowed ]
'

test_expect_success 'the labelled program of the added image holds the device-mapper permission' '
	/run/shirudo/images/added/usr/bin/probe dm >"$W/out" &&
	grep -qx "dm=0" "$W/out" &&
	/run/shirudo/images/added/usr/bin/plain dm >"$W/out" &&
	grep -qx "dm=1" "$W/out" &&
	"$P/probe" dm >"$W/out" &&
	grep -qx "dm=0" "$W/out"
'

test_expect_success 'init fails on a listed image that left the cache, and not on an external one' '
	added=$(cat "$I/program-added.roothash") &&
	! [ -e "$I/$(cat "$I/program-extension.roothash")" ] &&
	"$SHIRUDO_BIN" init >/dev/null 2>&1 &&
	"$F" cache-hide "$added" &&
	! "$SHIRUDO_BIN" init >"$W/init" 2>&1 &&
	grep -q "cannot map program image added" "$W/init" &&
	"$F" cache-restore "$added" &&
	"$SHIRUDO_BIN" init >/dev/null 2>&1
'

test_expect_success 'a label asks for bpf in vain where the allow line of its image names device-mapper alone' '
	/run/shirudo/images/added/usr/bin/probe bpf-load >"$W/out" &&
	said "load=13" "$W/out" &&
	"$P/probe" bpf-load >"$W/out" &&
	said "load=0" "$W/out"
'

test_expect_success 'what the runtime image lists holds under another config as well' '
	root=$(cat "$I/program-shipped.roothash") &&
	! grep -q shipped /run/shirudo/config/etc/shirudo/images.json &&
	map_as_another_task "$I/program-shipped" "" &&
	"$F" device-records >"$W/records" &&
	grep -qx "kind=4 allow=1 root=$root" "$W/records" &&
	mapped_probe 0 &&
	"$W/mnt/usr/bin/plain" dm >"$W/out" &&
	said "dm=1" "$W/out" &&
	unmap
'

if [ -s "$I/program-runc.roothash" ]; then

test_expect_success 'runc runs its container under another config as well' '
	! grep -q runc /run/shirudo/config/etc/shirudo/images.json &&
	container_bundle &&
	"$F" device-records >"$W/records" &&
	grep -qx "kind=4 allow=2 root=$(cat "$I/program-runc.roothash")" \
		"$W/records" &&
	contained "$RUNC" &&
	container_done
'

fi

test_done
fi

test_expect_success 'init mapped the listed image that the runtime image allows something' '
	mountpoint -q /run/shirudo/images/probe &&
	findmnt -n -o OPTIONS /run/shirudo/images/probe | tr , "\n" >"$W/options" &&
	grep -qx ro "$W/options" && grep -qx nosuid "$W/options" &&
	grep -qx nodev "$W/options" && ! grep -qx noexec "$W/options"
'

test_expect_success 'a listed image without an allow line is not mapped' '
	[ -s "$I/program-unallowed.roothash" ] &&
	[ -s "$I/$(cat "$I/program-unallowed.roothash")/image.img" ] &&
	! [ -e /run/shirudo/images/unallowed ]
'

test_expect_success 'init neither looks for an external image in the cache nor maps it' '
	root=$(cat "$I/program-extension.roothash") &&
	! [ -e "$I/$root" ] &&
	! [ -e /run/shirudo/images/extension ] &&
	"$F" device-records >"$W/records" &&
	! grep -q "root=$root" "$W/records"
'

test_expect_success 'a labelled program of the image holds the device-mapper permission' '
	"$P/probe" dm >"$W/out" &&
	grep -qx "dm=0" "$W/out"
'

test_expect_success 'an unlabelled program of the image holds none' '
	"$P/plain" dm >"$W/out" &&
	grep -qx "dm=1" "$W/out"
'

test_expect_success 'a labelled copy outside the image holds none' '
	cp "$P/probe" "$W/probe" &&
	python3 -c "
import os, sys
os.setxattr(sys.argv[1], \"security.bpf.shirudo.allow\", (1).to_bytes(8, \"little\"))
" "$W/probe" &&
	"$W/probe" dm >"$W/out" &&
	grep -qx "dm=1" "$W/out"
'

test_expect_success 'a fork keeps the permission and the next exec decides it again' '
	"$P/probe" fork-dm >"$W/out" &&
	grep -qx "dm=0" "$W/out" &&
	"$P/probe" exec-unlabelled >"$W/out" &&
	grep -qx "dm=1" "$W/out" &&
	"$P/plain" exec-labelled >"$W/out" &&
	grep -qx "dm=0" "$W/out"
'

test_expect_success 'a task with a permission maps executable code of its own image alone' '
	"$P/probe" map-image >"$W/out" &&
	grep -qx "map=0" "$W/out" &&
	"$P/probe" map-outside >"$W/out" &&
	grep -qx "map=13" "$W/out" &&
	"$P/probe" map-anonymous >"$W/out" &&
	grep -qx "map=13" "$W/out" &&
	"$P/plain" map-outside >"$W/out" &&
	grep -qx "map=0" "$W/out"
'

test_expect_success 'another task cannot read the memory of one with a permission' '
	"$P/plain" wait >"$W/plain-pid" &
	probe_pid "$W/plain-pid" &&
	cat "/proc/$pid/environ" >/dev/null &&
	kill "$pid" &&
	"$P/probe" wait >"$W/probe-pid" &
	probe_pid "$W/probe-pid" &&
	! cat "/proc/$pid/environ" >/dev/null 2>&1 &&
	kill "$pid"
'

test_expect_success 'a traced exec of a labelled program is refused' '
	python3 - "$P/probe" <<"PYTEST"
import ctypes, errno, os, sys

libc = ctypes.CDLL(None, use_errno=True)
pid = os.fork()
if pid == 0:
    libc.ptrace(0, 0, 0, 0)  # PTRACE_TRACEME
    try:
        os.execv(sys.argv[1], [sys.argv[1], "dm"])
    except OSError as e:
        os._exit(13 if e.errno == errno.EACCES else 1)
    os._exit(2)
_, status = os.waitpid(pid, 0)
assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 13, status
PYTEST
'

test_expect_success 'a listed root that another task maps is a program image while it is mapped' '
	root=$(cat "$I/program-probe.roothash") &&
	map_as_another_task "$I/program-probe" "" &&
	mapped_probe 0 &&
	"$W/mnt/usr/bin/plain" dm >"$W/out" &&
	grep -qx "dm=1" "$W/out" &&
	"$F" device-records >"$W/records" &&
	grep -qx "kind=3 allow=3 root=$root" "$W/records" &&
	grep -qx "kind=4 allow=3 root=$root" "$W/records" &&
	unmap &&
	"$F" device-records >"$W/records" &&
	grep -qx "kind=3 allow=3 root=$root" "$W/records" &&
	! grep -q "^kind=4 " "$W/records"
'

test_expect_success 'a listed root counts only on a mapping that refuses every corrupted block' '
	map_as_another_task "$I/program-probe" " 1 restart_on_corruption" &&
	mapped_probe 0 &&
	unmap &&
	map_as_another_task "$I/program-probe" " 1 ignore_corruption" &&
	mapped_probe 1 &&
	unmap &&
	map_as_another_task "$I/program-probe" " 1 check_at_most_once" &&
	mapped_probe 1 &&
	unmap
'

test_expect_success 'a listed mapping reloaded with a table that does not enforce keeps no record' '
	root=$(cat "$I/program-probe.roothash") &&
	map_as_another_task "$I/program-probe" "" &&
	mapped_probe 0 &&
	sed -i "s/\$/ 1 ignore_corruption/" "$T" &&
	"$P/probe" verity-reload >"$W/out" &&
	said "reload=0" "$W/out" &&
	"$F" device-records >"$W/records" &&
	! grep -q "^kind=4 " "$W/records" &&
	mapped_probe 1 &&
	sed -i "s/ 1 ignore_corruption\$//" "$T" &&
	"$P/probe" verity-reload >"$W/out" &&
	said "reload=0" "$W/out" &&
	"$F" device-records >"$W/records" &&
	grep -qx "kind=4 allow=3 root=$root" "$W/records" &&
	mapped_probe 0 &&
	unmap
'

test_expect_success 'a root the config does not list, or lists with no allow line, gives nothing' '
	map_as_another_task "$I/program-added" "" &&
	mapped_probe 1 &&
	unmap &&
	map_as_another_task "$I/program-unallowed" "" &&
	mapped_probe 1 &&
	unmap
'

test_expect_success 'a program keeps its permission where an overlay without an upper layer shows the image' '
	map_as_another_task "$I/program-probe" "" &&
	merge ro, "" &&
	merged probe 0 &&
	merged plain 1 &&
	"$W/merged/usr/bin/probe" bpf-load >"$W/out" &&
	said "load=0" "$W/out" &&
	"$W/merged/usr/bin/plain" bpf-load >"$W/out" &&
	said "load=13" "$W/out" &&
	umount "$W/merged" &&
	unmap
'

test_expect_success 'a labelled copy in a layer above the image holds no permission' '
	map_as_another_task "$I/program-probe" "" &&
	mkdir -p "$W/shadow/usr/bin" "$W/work" &&
	cp "$W/mnt/usr/bin/probe" "$W/shadow/usr/bin/probe" &&
	label "$W/shadow/usr/bin/probe" &&
	merge ro, "$W/shadow:" &&
	merged probe 1 &&
	umount "$W/merged" &&
	merge "upperdir=$W/shadow,workdir=$W/work," "" &&
	merged probe 1 &&
	umount "$W/merged" &&
	unmap
'

test_expect_success 'a label that another layer holds for a program of the image gives no permission' '
	map_as_another_task "$I/program-probe" "" &&
	mkdir -p "$W/upper" "$W/work-upper" &&
	merge "metacopy=on,upperdir=$W/upper,workdir=$W/work-upper," "" &&
	label "$W/merged/usr/bin/plain" &&
	python3 -c "
import os, sys
os.getxattr(sys.argv[1], \"trusted.overlay.metacopy\")
" "$W/upper/usr/bin/plain" &&
	merged plain 1 &&
	merged probe 1 &&
	umount "$W/merged" &&
	merge ro,metacopy=on, "$W/upper:" &&
	merged plain 1 &&
	merged probe 0 &&
	umount "$W/merged" &&
	unmap
'

test_expect_success 'an external image is a program image once another task maps it' '
	root=$(cat "$I/program-extension.roothash") &&
	map_as_another_task "$I/program-extension" "" &&
	mapped_probe 0 &&
	"$W/mnt/usr/bin/probe" bpf-load >"$W/out" &&
	said "load=0" "$W/out" &&
	"$F" device-records >"$W/records" &&
	grep -qx "kind=4 allow=3 root=$root" "$W/records" &&
	unmap
'

test_expect_success 'a path the list grants gives an unlabelled program its permission, cut to what its image is allowed' '
	root=$(cat "$I/program-packaged.roothash") &&
	map_as_another_task "$I/program-packaged" "" &&
	! python3 -c "
import os, sys
os.getxattr(sys.argv[1], \"security.bpf.shirudo.allow\")
" "$W/mnt/usr/bin/probe" 2>/dev/null &&
	mapped_probe 0 &&
	"$W/mnt/usr/bin/probe" bpf-load >"$W/out" &&
	said "load=13" "$W/out" &&
	"$F" device-records >"$W/records" &&
	grep -qx "kind=4 allow=1 root=$root" "$W/records" &&
	merge ro, "" &&
	merged probe 0 &&
	umount "$W/merged" &&
	unmap
'

test_expect_success 'the grant is for the path inside the image, whatever a caller sees it under' '
	map_as_another_task "$I/program-packaged" "" &&
	merge ro, "" &&
	merged plain 1 &&
	[ "$W/mnt/usr/bin/linked" -ef "$W/mnt/usr/bin/paired" ] &&
	"$W/mnt/usr/bin/paired" dm >"$W/out" &&
	said "dm=0" "$W/out" &&
	"$W/mnt/usr/bin/linked" dm >"$W/out" &&
	said "dm=1" "$W/out" &&
	mkdir -p "$W/bind" &&
	mount --bind "$W/mnt/usr/bin" "$W/bind" &&
	"$W/bind/probe" dm >"$W/out" &&
	said "dm=0" "$W/out" &&
	"$W/bind/plain" dm >"$W/out" &&
	said "dm=1" "$W/out" &&
	umount "$W/bind" &&
	umount "$W/merged" &&
	unmap
'

test_expect_success 'through an overlay a file of several names holds no grant by path, whichever name was opened first' '
	map_as_another_task "$I/program-packaged" "" &&
	merge ro, "" &&
	merged paired 1 &&
	merged linked 1 &&
	merged probe 0 &&
	umount "$W/merged" &&
	unmap
'

test_expect_success 'the granted path gives nothing in an image the config does not list' '
	map_as_another_task "$I/program-added" "" &&
	merge ro, "" &&
	merged probe 1 &&
	umount "$W/merged" &&
	unmap
'

test_expect_success 'an image that the runtime image lists alone gives its program what the list grants the path' '
	root=$(cat "$I/program-shipped.roothash") &&
	grep -q "\"name\":\"shipped\"" /run/shirudo/runtime/etc/shirudo/images.json &&
	! grep -q shipped /run/shirudo/config/etc/shirudo/images.json &&
	! [ -e "$I/$root" ] &&
	"$SHIRUDO_BIN" image status --json >"$W/status" &&
	python3 -c "
import json, sys
sys.exit(json.load(open(sys.argv[1]))[\"ignored_program_images\"] != 0)
" "$W/status" &&
	map_as_another_task "$I/program-shipped" "" &&
	! python3 -c "
import os, sys
os.getxattr(sys.argv[1], \"security.bpf.shirudo.allow\")
" "$W/mnt/usr/bin/probe" 2>/dev/null &&
	"$F" device-records >"$W/records" &&
	grep -qx "kind=4 allow=1 root=$root" "$W/records" &&
	mapped_probe 0 &&
	"$W/mnt/usr/bin/probe" bpf-load >"$W/out" &&
	said "load=13" "$W/out" &&
	merge ro, "" &&
	merged probe 0 &&
	umount "$W/merged" &&
	unmap
'

test_expect_success 'another program of that image, and its probe in an image no list names, hold nothing' '
	map_as_another_task "$I/program-shipped" "" &&
	cmp "$W/mnt/usr/bin/plain" "$W/mnt/usr/bin/probe" &&
	"$W/mnt/usr/bin/plain" dm >"$W/out" &&
	said "dm=1" "$W/out" &&
	unmap &&
	map_as_another_task "$I/program-added" "" &&
	merge ro, "" &&
	merged plain 1 &&
	umount "$W/merged" &&
	unmap
'

test_expect_success 'a config that lists an image of the runtime image again is refused' '
	! "$SHIRUDO_BIN" image stage "$I/config-programs-clash" 2>"$W/err" &&
	grep -q "the config lists program image shipped, a name or a root that the runtime image lists" "$W/err" &&
	! "$SHIRUDO_BIN" image update "$I/config-programs-clash" 2>"$W/err" &&
	grep -q "the config lists program image shipped, a name or a root that the runtime image lists" "$W/err"
'

if [ -s "$I/program-runc.roothash" ]; then

test_expect_success 'a stock runc that the runtime image lists with bpf for its path runs a container under its device rules' '
	grep -q runc /run/shirudo/runtime/etc/shirudo/images.json &&
	! grep -q runc /run/shirudo/config/etc/shirudo/images.json &&
	container_bundle &&
	! python3 -c "
import os, sys
os.getxattr(sys.argv[1], \"security.bpf.shirudo.allow\")
" "$W/mnt/usr/bin/runc" 2>/dev/null &&
	before=$(tampers) &&
	contained "$RUNC" &&
	[ "$(tampers)" = "$before" ] &&
	container_done
'

test_expect_success 'runc does so in a cgroup that systemd makes for it' '
	container_bundle &&
	before=$(tampers) &&
	contained "$RUNC" --systemd-cgroup &&
	[ "$(tampers)" = "$before" ] &&
	container_done
'

test_expect_success 'the runc init that runc starts from the copy it seals of itself holds no permission' '
	container_bundle &&
	"$RUNC" create --bundle "$C" shirudo-test >"$W/out" 2>"$W/err" &&
	state=$(container_state) &&
	[ "${state% *}" = created ] &&
	"$F" task-record "${state#* }" >"$W/record" &&
	said "trusted=0 permissions=0" "$W/record" &&
	"$RUNC" start shirudo-test &&
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		[ "$(container_state)" != "stopped 0" ] || break
		sleep 0.5
	done &&
	[ "$(container_state)" = "stopped 0" ] &&
	said "/kmsg is refused" "$W/out" &&
	"$RUNC" delete shirudo-test &&
	container_done
'

test_expect_success 'a copy of runc outside the image is refused the device filter of its container' '
	container_bundle &&
	cp "$RUNC" "$C/runc" &&
	before=$(counter LoadNotLoader) &&
	! "$C/runc" run --bundle "$C" shirudo-test >"$W/out" 2>"$W/err" &&
	grep -q "BPF_PROG_LOAD" "$W/err" &&
	[ "$(counter LoadNotLoader)" -gt "$before" ] &&
	container_done
'

test_expect_success 'a copy inside the image at a path the list grants nothing is refused it as well' '
	container_bundle &&
	cmp "$W/mnt/usr/bin/runc-ungranted" "$W/mnt/usr/bin/runc" &&
	! [ "$W/mnt/usr/bin/runc-ungranted" -ef "$W/mnt/usr/bin/runc" ] &&
	before=$(counter LoadNotLoader) &&
	! "$W/merged/usr/bin/runc-ungranted" run --bundle "$C" shirudo-test \
		>"$W/out" 2>"$W/err" &&
	grep -q "BPF_PROG_LOAD" "$W/err" &&
	[ "$(counter LoadNotLoader)" -gt "$before" ] &&
	container_done
'

fi

test_expect_success 'the same image listed without external has to be in the image cache' '
	! "$SHIRUDO_BIN" image stage "$I/config-programs-required" 2>"$W/err" &&
	grep -q "program image extension is not in the image cache" "$W/err" &&
	! "$SHIRUDO_BIN" image update "$I/config-programs-required" 2>"$W/err" &&
	grep -q "program image list differs from the active one" "$W/err"
'

test_expect_success 'the runtime root that another task maps is the runtime only on a mapping that enforces it' '
	[ "$(runtime_records)" = 1 ] &&
	map_device "$I/runtime" " 1 ignore_corruption" &&
	[ "$(runtime_records)" = 1 ] &&
	unmap_device &&
	map_device "$I/runtime" " 1 check_at_most_once" &&
	[ "$(runtime_records)" = 1 ] &&
	unmap_device &&
	map_device "$I/runtime" "" &&
	[ "$(runtime_records)" = 2 ] &&
	unmap_device &&
	[ "$(runtime_records)" = 1 ]
'

test_expect_success 'a root that left the recorded list counts no more, and again once it is back' '
	root=$(cat "$I/program-probe.roothash") &&
	"$F" program-roots &&
	map_as_another_task "$I/program-probe" "" &&
	mapped_probe 1 &&
	unmap &&
	"$F" program-roots "$root" 3 \
		"$(cat "$I/program-extension.roothash")" 3 \
		"$(cat "$I/program-packaged.roothash")" 1 &&
	map_as_another_task "$I/program-probe" "" &&
	mapped_probe 0 &&
	unmap
'

test_expect_success 'a program with the bpf permission loads a cgroup device program and attaches it' '
	unsigned=$(counter LoadNotLoader) &&
	unverified=$(counter LoadUnverified) &&
	"$P/probe" bpf-device >"$W/out" &&
	printf "%s\n" cgroup=0 load=0 attach=0 "full=1 null=0" detach=0 \
		detached=0 link=0 linked=1 unlinked=0 >"$W/expected" &&
	cmp "$W/out" "$W/expected" &&
	[ "$(counter LoadNotLoader)" = "$unsigned" ] &&
	[ "$(counter LoadUnverified)" = "$unverified" ]
'

test_expect_success 'a fork keeps the bpf permission and a program without it loads nothing' '
	"$P/probe" bpf-fork-load >"$W/out" &&
	said "load=0" "$W/out" &&
	"$P/plain" bpf-load >"$W/out" &&
	said "load=13" "$W/out" &&
	"$P/probe" bpf-exec-unlabelled >"$W/out" &&
	said "load=13" "$W/out" &&
	map_as_another_task "$I/program-unallowed" "" &&
	"$W/mnt/usr/bin/probe" bpf-load >"$W/out" &&
	said "load=13" "$W/out" &&
	unmap
'

test_expect_success 'the bpf permission loads no program that looks inside the kernel and attaches none' '
	"$P/probe" bpf-refused >"$W/out" &&
	printf "%s=13\n" kprobe tracepoint raw-tracepoint perf-event fentry \
		lsm struct-ops syscall extension raw-tracepoint-open \
		test-run perf-link fentry-link lsm-attach >"$W/expected" &&
	cmp "$W/out" "$W/expected"
'

test_expect_success 'its program gets no helper that reads kernel memory or writes user memory' '
	"$P/probe" bpf-helpers >"$W/out" &&
	printf "%s\n" comm=0 read-kernel=22 read-kernel-named=1 \
		write-user=22 write-user-named=1 >"$W/expected" &&
	cmp "$W/out" "$W/expected"
'

test_expect_success 'it keeps maps of its own, of the types listed for it' '
	"$P/probe" bpf-map >"$W/out" &&
	printf "%s\n" create=0 update=0 lookup=0 value=42 delete=0 bind=0 \
		freeze=0 by-id=13 struct-ops=13 btf=0 >"$W/expected" &&
	cmp "$W/out" "$W/expected"
'

test_expect_success 'it reaches none of the maps, links, programs and pins of the runtime' '
	"$P/probe" bpf-runtime-objects >"$W/out" &&
	printf "%s\n" "maps=some maps-opened=0" "links=some links-opened=0" \
		"programs=some programs-opened=0" link-detach=13 \
		link-update=13 pin-open=13 pin=13 >"$W/expected" &&
	cmp "$W/out" "$W/expected" &&
	! [ -e /run/shirudo/bpffs/shirudo-permission-probe ]
'

test_expect_success 'a live update keeps the image list and another list waits for the next boot' '
	"$SHIRUDO_BIN" image update "$I/config-programs-same" &&
	! "$SHIRUDO_BIN" image update "$I/config-programs-other" 2>"$W/err" &&
	grep -q "program image list differs from the active one" "$W/err" &&
	"$SHIRUDO_BIN" image stage "$I/config-programs-other" &&
	"$SHIRUDO_BIN" image stage --cancel &&
	"$P/probe" dm >"$W/out" &&
	grep -qx "dm=0" "$W/out"
'

test_expect_success 'a config that lists a program image missing from the cache is not staged' '
	! "$SHIRUDO_BIN" image stage "$I/config-programs-added" 2>"$W/err" &&
	grep -q "program image added is not in the image cache" "$W/err"
'

test_expect_success 'image add refuses a program image whose data does not match its root' '
	for suffix in img verity roothash; do
		cp "$I/program-added.$suffix" "$W/damaged.$suffix" || exit 1
	done &&
	python3 -c "
import sys
with open(sys.argv[1], \"r+b\") as f:
    f.seek(8192)
    byte = f.read(1)
    f.seek(8192)
    f.write(bytes([byte[0] ^ 1]))
" "$W/damaged.img" &&
	! "$SHIRUDO_BIN" image add "$W/damaged" &&
	! [ -e "$I/$(cat "$I/program-added.roothash")" ]
'

test_expect_success 'image add keeps a program image under its root and the config that lists it is staged' '
	root=$(cat "$I/program-added.roothash") &&
	"$SHIRUDO_BIN" image add "$I/program-added" >"$W/added" &&
	grep -qx "$root" "$W/added" &&
	[ -s "$I/$root/image.img" ] && [ -s "$I/$root/image.verity" ] &&
	! [ -e "$I/$root/image.p7s" ] &&
	! [ -e /run/shirudo/images/added ] &&
	"$SHIRUDO_BIN" image stage "$I/config-programs-added"
'

test_done
