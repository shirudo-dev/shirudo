# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# shellcheck shell=bash

die()
{
	printf '%s: %s\n' "${0##*/}" "$*" >&2
	exit 1
}

require_command()
{
	command -v "$1" >/dev/null || die "$2"
}

# A target takes only ML-DSA-87 certificates and refuses any other at
# boot, when it no longer comes up protected: have the helper find one
# among the certificates while the image is still being made.
check_certificates()
{
	local builder=$1

	shift
	[ $# -eq 0 ] || "$builder" keys check "$@" ||
		die 'an image takes only ML-DSA-87 certificates'
}

# A target reads the list of program images in an image at boot, and a
# list it cannot take is found there, too late. Have the helper read the
# list of the root in $2 as a target does; with --runtime in $3, as the
# list of a runtime image.
check_image_list()
{
	local builder=$1 root=$2

	shift 2
	"$builder" image check-list "$@" "$root" ||
		die 'the list of program images is not one a target takes'
}

require_new_output()
{
	[ ! -e "$1" ] && [ ! -L "$1" ] ||
		die "${2:-output} already exists: $1"
}

check_image_options()
{
	local output=$1 keys_dir=$2 size=$3 suffix

	[ -n "$output" ] || die '--output is required'
	[ -n "$keys_dir" ] && [ -d "$keys_dir" ] ||
		die '--keys-dir needs a directory'
	case "$size" in ''|*[!0-9]*) die '--size must be an integer in MiB' ;; esac
	[ "${#size}" -le 7 ] && [ "$size" -ge 1 ] && [ "$size" -le 1048576 ] ||
		die '--size must be between 1 and 1048576 MiB'
	for suffix in .img .verity .roothash .p7s; do
		require_new_output "$output$suffix"
	done
}

escape_sed_replacement()
{
	printf '%s' "$1" | sed 's/[\\&|]/\\&/g'
}
