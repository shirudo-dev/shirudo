#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# testing/fixtures/go/run.sh -- build the Go fixtures beside this script
# and the Go examples of upatches/ with a real TinyGo and check the
# objects. t3024 runs a TinyGo stub, so this script is the check of the
# fixtures, of bpf/go/ and of what bpf-go-build makes of TinyGo's
# output. CI runs it from .github/scripts/go-upatches.sh. It builds each
# source twice through bpf-go-build. The two objects must be the same
# and hold none of the shim's functions. A fixture must define the
# programs, maps and settings listed below, an example those of the C
# source beside it, no more and no fewer. With KERNEL_DIR, a guest of
# that kernel then loads each object, so that its verifier checks them.
#
#   TINYGO=<tinygo> [KERNEL_DIR=<dir>] [OBJECTS_DIR=<dir>] \
#   	testing/fixtures/go/run.sh
#
# TINYGO is the TinyGo release Makefile.version pins. BPF_GO_BUILD is the
# driver, vendor/bpf-rs/target/release/bpf-go-build unless set, which
# make -f Makefile.shirudo bpf-rs-driver builds. KERNEL_DIR holds the
# bzImage of a staged test kernel, as artifacts/bpf-next-kernel-debs does.
# The guest step runs on x86-64 with KVM and needs qemu-system-x86_64,
# cpio and bpftool. OBJECTS_DIR, an existing directory, takes the objects
# as <name>.bpf.o with the decoders of the examples, which is what
# TEST_VM_GO_OBJECTS of the test VM's bundle names.

set -eu

cd "$(git rev-parse --show-toplevel)"

die() {
	printf 'run.sh: %s\n' "$1" >&2
	exit 1
}

need() {
	command -v "$1" >/dev/null 2>&1 || {
		printf 'run.sh: %s not found; install %s\n' "$1" "$2" >&2
		exit 2
	}
}

: "${TINYGO:?set TINYGO to the pinned TinyGo}"
driver=${BPF_GO_BUILD:-$PWD/vendor/bpf-rs/target/release/bpf-go-build}
kernel_dir=${KERNEL_DIR:-}
objects_dir=${OBJECTS_DIR:-}
readelf=${READELF:-readelf}
vmlinux_h=$PWD/vendor/linux/vmlinux.h

case $TINYGO in
/*) ;;
*) die "TINYGO must be an absolute path, not $TINYGO" ;;
esac
[ -x "$TINYGO" ] || die "cannot execute $TINYGO"
[ -x "$driver" ] || die "no driver at $driver; run make -f Makefile.shirudo bpf-rs-driver"
[ -r "$vmlinux_h" ] || die "no $vmlinux_h; run make"
[ -z "$objects_dir" ] || [ -d "$objects_dir" ] || die "no directory $objects_dir"
need "$readelf" binutils
need go go
need clang clang
need llvm-link llvm
need opt llvm
need llc llvm

# The programs, maps and settings of each fixture, by the names shirudo
# and a Beefile find them under, and main.<function> for a Go function
# the fixture keeps out of line.
names() {
	case $1 in
	arena-records)
		echo shirudo_test__arena record_exec shirudo_serialize__recs \
			recs shirudo_ser recs_runs
		;;
	exec-count)
		echo count_exec forget_exit execs exec_drops main.counted
		;;
	file-open-deny) echo deny_file_open deny_uid ;;
	probe-read)
		echo see_open see_readlink see_mount last_open last_readlink \
			last_mount
		;;
	*) die "no names listed for the fixture $1" ;;
	esac
}

work=
cleanup() {
	[ -z "$work" ] || rm -rf "$work" || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d)

# build <source> <object>
build() {
	mkdir "$work/build"
	"$driver" "$PWD/$1" "$2" "$work/build" \
		"$PWD/bpf/go" "$vmlinux_h" "$PWD/vendor/libbpf" "$PWD/bpf/lib" \
		"$TINYGO" "$(command -v go)" "$(command -v clang)" \
		"$(command -v llvm-link)" "$(command -v opt)" \
		"$(command -v llc)" || return
	rmdir "$work/build"
}

# build_twice <source> <name>: the object and its symbols
build_twice() {
	object=$work/objs/$2.o
	build "$1" "$object"
	build "$1" "$work/again.o"
	cmp -s "$object" "$work/again.o" ||
		die "two builds of $2 give different objects"
	LC_ALL=C "$readelf" -sW "$object" >"$work/symbols"
	if grep -q '__shirudo_go_' "$work/symbols"; then
		die "$2: the object holds a function of the shim"
	fi
}

# The programs, maps and settings an object defines.
defined() {
	LC_ALL=C "$readelf" -sW "$1" | awk '
		($4 == "FUNC" || $4 == "OBJECT") && $5 == "GLOBAL" && $7 != "UND" {
			print $4, $8
		}' | LC_ALL=C sort
}

mkdir "$work/objs"
count=0
for source in testing/fixtures/go/*.bpf.go; do
	fixture=${source##*/}
	fixture=${fixture%.bpf.go}
	build_twice "$source" "$fixture"
	for name in $(names "$fixture"); do
		case $name in
		main.*) binding=LOCAL ;;
		*) binding=GLOBAL ;;
		esac
		grep -Eq " (FUNC|OBJECT) +$binding +DEFAULT +[0-9]+ $name\$" \
			"$work/symbols" ||
			die "$fixture: the object defines no $name"
	done
	count=$((count + 1))
done
[ "$count" -gt 0 ] || die "no fixture in testing/fixtures/go"

find upatches -name '*.bpf.go' | LC_ALL=C sort >"$work/examples"
while IFS= read -r source; do
	example=${source##*/}
	example=${example%.bpf.go}
	c=${source%.go}.c
	[ -r "$c" ] || die "$source has no $c beside it"
	build_twice "$source" "$example"
	clang -target bpf -mcpu=v4 -fno-jump-tables -O2 -g \
		-Wno-missing-declarations -Ivendor/linux -Ivendor/libbpf \
		-Ibpf/lib -c "$c" -o "$work/c.o"
	defined "$work/c.o" >"$work/c.names"
	defined "$object" >"$work/go.names"
	diff "$work/c.names" "$work/go.names" >&2 ||
		die "$example: the C and the Go object define other symbols"
	count=$((count + 1))
done <"$work/examples"

# A kernel header without the registers of x86-64 refuses PtRegsX86.
sed 's/ orig_ax;/ other;/' "$vmlinux_h" >"$work/vmlinux.h"
if (vmlinux_h=$work/vmlinux.h &&
	build upatches/tls-pqc-kex/tls-pqc-kex.bpf.go "$work/again.o") \
	>"$work/error" 2>&1; then
	die "PtRegsX86 builds for a kernel that is not x86-64"
fi
grep -q 'undefined: bpf.PtRegsX86' "$work/error" || {
	cat "$work/error" >&2
	die "no message about PtRegsX86 in a build for another architecture"
}
rmdir "$work/build"

if [ -n "$objects_dir" ]; then
	mkdir -p "$objects_dir/decoders"
	for object in "$work"/objs/*.o; do
		name=${object##*/}
		cp "$object" "$objects_dir/${name%.o}.bpf.o"
	done
	while IFS= read -r source; do
		for decoder in "${source%/*}"/decoders/*.lua; do
			[ ! -e "$decoder" ] || cp "$decoder" "$objects_dir/decoders/"
		done
	done <"$work/examples"
fi

if [ -z "$kernel_dir" ]; then
	printf 'run.sh: %d programs built, none loaded: KERNEL_DIR is not set\n' \
		"$count"
	exit 0
fi

[ "$(uname -m)" = x86_64 ] || die "the guest step runs on x86-64 only"
[ -r "$kernel_dir/bzImage" ] || die "no bzImage in $kernel_dir"
need qemu-system-x86_64 qemu
need cpio cpio
need bpftool bpftool

# The guest: this host's sh, mount and bpftool with their libraries, and
# an init that loads every object and names each one the kernel refuses.
root=$work/root
mkdir -p "$root/usr/bin" "$root/usr/lib" "$root/objs" "$root/tmp" \
	"$root/dev" "$root/proc" "$root/sys"
ln -s usr/bin "$root/bin"
ln -s usr/lib "$root/lib"
ln -s usr/lib "$root/lib64"
for tool in sh mount bpftool; do
	path=$(command -v "$tool")
	cp -L "$path" "$root/usr/bin/$tool"
	LC_ALL=C ldd "$path" |
		awk '$3 ~ /^\// { print $3 } $1 ~ /^\// { print $1 }'
done | sort -u >"$work/libs"
while IFS= read -r lib; do
	cp -L "$lib" "$root/usr/lib/${lib##*/}"
done <"$work/libs"
cp "$work"/objs/*.o "$root/objs/"
cat >"$root/init" <<'INIT'
#!/bin/sh
PATH=/usr/bin
mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t bpf bpf /sys/fs/bpf
for obj in /objs/*.o; do
	name=${obj##*/}
	name=${name%.o}
	result=pass
	bpftool prog loadall "$obj" "/sys/fs/bpf/$name" >"/tmp/$name" 2>&1 ||
		result=FAIL
	# libbpf loads the programs without BTF when the kernel refuses it.
	while IFS= read -r line; do
		case $line in
		*'BTF is optional'*) result=FAIL ;;
		esac
	done <"/tmp/$name"
	printf 'RESULT %s: %s\n' "$name" "$result"
	[ "$result" = pass ] || while IFS= read -r line; do
		printf '  %s\n' "$line"
	done <"/tmp/$name"
done
printf 'RESULT end\n'
INIT
chmod 755 "$root/init"
(cd "$root" && find . | cpio -o -H newc --quiet) >"$work/initramfs"

# init exits, the kernel panics, panic=-1 reboots at once and -no-reboot
# ends QEMU.
timeout 600 qemu-system-x86_64 -enable-kvm -cpu host -m 2G \
	-display none -monitor none -no-reboot \
	-kernel "$kernel_dir/bzImage" -initrd "$work/initramfs" \
	-append 'console=ttyS0 panic=-1 loglevel=4' -serial stdio \
	</dev/null >"$work/console" 2>&1 || true
tr -d '\r' <"$work/console" | grep -E '^(RESULT|  )' >"$work/results" || true
grep -q '^RESULT end$' "$work/results" || {
	cat "$work/console" >&2
	die "the guest did not finish"
}
if grep -q '^RESULT .*: FAIL$' "$work/results"; then
	cat "$work/results" >&2
	die "the kernel of $kernel_dir refuses a program"
fi
loaded=$(grep -c '^RESULT .*: pass$' "$work/results")
[ "$loaded" -eq "$count" ] ||
	die "the guest loaded $loaded of $count programs"
printf 'run.sh: %d programs built and loaded by the kernel of %s\n' \
	"$count" "$kernel_dir"
