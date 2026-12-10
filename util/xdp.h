/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_XDP_H
#define SHIRUDO_XDP_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>

#define XDP_IFNAME_MAX 16

/*
 * What shirudo makes of a failed XDP attach. Positive, so that no errno a
 * lookup or the kernel returns along the way can be read as one of them.
 */
enum xdp_attach_err {
	/* The driver has no native XDP: the device is passed over. */
	XDP_ERR_NO_NATIVE = 1,
	/* Every XDP program is loaded with frags, so the device must report them. */
	XDP_ERR_NO_MULTIBUF,
	/* A driver with native XDP that rules it out in its current settings. */
	XDP_ERR_DRIVER_SETTINGS,
	/* The device runs another XDP program: the link create says so. */
	XDP_ERR_OCCUPIED,
	/* The kernel made the link for another device. */
	XDP_ERR_LINK_SCOPE,
};

struct xdp_device {
	char name[XDP_IFNAME_MAX];
	__u32 ifindex;
	/* The driver-mode XDP program it runs, and a generic or offloaded one. */
	__u32 xdp_drv_id;
	__u32 xdp_other_id;
};

/*
 * Whether err is the kernel's answer about this device and program: no
 * native XDP, no multi-buffer support, a driver setting, another program.
 * A link whose on_refusal is "skip" is left out for these alone.
 */
bool xdp_attach_refused(int err);

/*
 * Whether a failed attach is the device having gone since a plan named
 * it. The kernel reports a vanished ifindex as EINVAL, so ask, and take
 * only the answer that no device has the index: a lookup that itself
 * fails says nothing about the refusal.
 */
bool xdp_attach_device_gone(int err, __u32 ifindex);

int xdp_device_parse(const void *data, size_t len, struct xdp_device *out);

/*
 * The program the device runs, 0 for none. shirudo attaches in driver
 * mode only, so a generic or offloaded program is another's.
 */
__u32 xdp_device_attached(const struct xdp_device *dev);

/*
 * 0 in the initial network namespace, -EXDEV in another. Devices, and the
 * hook of a netfilter link, are the caller's namespace's.
 */
int netns_initial(void);

/* -ENODEV when no device has the index. */
int xdp_device_read(__u32 ifindex, struct xdp_device *out);
int xdp_features_parse(const void *data, size_t len, __u64 *features);
int xdp_device_features(__u32 ifindex, __u64 *features);

/* Native XDP without multi-buffer; a device with neither fails on its own. */
bool xdp_multibuf_refused(__u64 features);

/*
 * Whether a failed link create says the device has no native XDP. A driver
 * that has it refuses with the same EOPNOTSUPP in some settings, such as
 * virtio_net under host GRO_HW or bnxt with header-data split.
 */
bool xdp_attach_unsupported(int err, __u64 features);

/*
 * Whether a failed link create is the driver refusing in its current
 * settings: mlx5 with LRO says EINVAL, veth with too few rx queues ENOSPC,
 * a driver whose MTU is too large ERANGE.
 */
bool xdp_driver_refused(int err);

/* err is an enum xdp_attach_err or a negative errno. */
const char *xdp_attach_strerror(int err);

/* The negative errno a report carries for err. */
int xdp_attach_errno(int err);

enum link_place {
	/* Unregistered: the kernel detached the link. */
	LINK_GONE,
	/* In another network namespace, where the link keeps the program on it. */
	LINK_AWAY,
	LINK_HERE,
};

/*
 * Where the device is that an XDP link reports with ifindex, for the
 * program the link reports: an enum link_place, with dev read for
 * LINK_HERE, or a negative errno when the device cannot be read. A link
 * reports the index its device has in the namespace it is in, and
 * another device here may have that index. Only the device says whether
 * the link is on it: the one of this namespace runs the link's program
 * in driver mode, or the link is not here. A device that is away
 * therefore reads as here while one here with its index runs the same
 * program.
 */
int xdp_link_place(__u32 ifindex, __u32 prog_id, struct xdp_device *dev);

/*
 * The refusal a device shows before any attach, as an enum
 * xdp_attach_err: another program, no native XDP or no multi-buffer
 * support. 0 for a device that shows none, whose driver may still refuse
 * in its current settings, and for one whose features could not be read:
 * attached as above, features as read, unless features_err says they
 * could not be.
 */
int xdp_refusal_shown(__u32 attached, int features_err, __u64 features);

/* Why a device a program selects does not run it, from the same three. */
const char *xdp_uncovered_reason(__u32 attached, int features_err,
				 __u64 features);

#endif /* SHIRUDO_XDP_H */
