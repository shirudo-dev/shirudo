/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_BPF_VERITY_H
#define SHIRUDO_BPF_VERITY_H

#include "lsm.h"

#define DEVICE_RUNTIME		1
#define DEVICE_CONFIG		2
#define DEVICE_PROGRAM		3
/* A program image under a listed root that another task mapped. */
#define DEVICE_LISTED		4

/* IMAGE_PROGRAMS_MAX of util/image_list.h. */
#define LISTED_ROOTS_MAX	16

/* allow is the most a labelled program of a program image may hold. */
struct verity_device {
	__u32	dev;
	__u32	kind;
	__u8	root[32];
	__u64	diskseq;
	__u64	allow;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128);
	__type(key, __u64);
	__type(value, struct verity_device);
} shirudo_devices SEC(".maps");

/* Trusted userspace records the expected root for the preparing task. */
struct expected_root {
	__u8	root[32];
	__u32	valid;
	__u32	kind;
	__u64	allow;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct expected_root);
} shirudo_roots SEC(".maps");

/*
 * The roots the booted config lists as program images, each with what the
 * runtime image allows its name. An enforcing mapping of one is a program
 * image whoever made it.
 */
struct listed_root {
	__u8	root[32];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, LISTED_ROOTS_MAX);
	__uint(map_flags, BPF_F_RDONLY_PROG);
	__type(key, struct listed_root);
	__type(value, __u64);
} shirudo_images SEC(".maps");

/*
 * IMAGE_PROGRAM_PATH_MAX, IMAGE_PROGRAM_PATH_DEPTH and the product of
 * IMAGE_PROGRAMS_MAX and IMAGE_ENTRY_PROGRAMS_MAX of util/image_list.h.
 */
#define PROGRAM_PATH_MAX	128
#define PROGRAM_PATH_DEPTH	16
#define PROGRAM_PATHS_MAX	256

/*
 * What the booted config grants a program by its path inside the image of
 * a listed root, from the root of that image's file system and ended by
 * zeros. The image's allow mask cuts it like a label.
 */
struct program_path {
	__u8	root[32];
	char	path[PROGRAM_PATH_MAX];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, PROGRAM_PATHS_MAX);
	__uint(map_flags, BPF_F_RDONLY_PROG);
	__type(key, struct program_path);
	__type(value, __u64);
} shirudo_programs SEC(".maps");

struct inode *bpf_real_data_inode(struct file *file) __ksym;

static __always_inline bool shirudo_bootstrap_task(void)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct task_authority *authority;

	authority = bpf_task_storage_get(&shirudo_tasks, task, NULL, 0);
	return authority && authority->trusted == TASK_BOOTSTRAP;
}

#define PF_DUMPCORE		0x00000200
#define MMF_HAS_UPROBES		19

/* A task loses authority for good, and the cause is counted once. */
static __always_inline bool shirudo_revoke(struct task_authority *authority,
					   enum tamper_point point)
{
	if (!authority->revoked) {
		authority->revoked = 1;
		shirudo_tamper_count(point);
	}
	return false;
}

/*
 * A uprobe that reaches a task's memory, set through tracefs or perf
 * where no hook sees it, has the kernel add to a counter in the task's
 * writable data at every exec and registration: what the program then
 * reads is no longer what the runtime image holds.
 */
static __always_inline bool shirudo_mm_has_uprobes(struct task_struct *task)
{
	unsigned long flags = BPF_CORE_READ(task, mm, flags.__mm_flags[0]);

	return flags & (1UL << MMF_HAS_UPROBES);
}

/*
 * The mark changes only when exec commits, so failed exec keeps authority.
 * An exec that fails after its commit dumps core, and so does a crash:
 * the dump runs as the task and unlinks and creates the file
 * core_pattern names, which is root's choice, not the program's.
 */
static __always_inline bool
shirudo_authority_intact(struct task_struct *task,
			 struct task_authority *authority)
{
	if (authority->revoked)
		return false;
	if (BPF_CORE_READ(task, flags) & PF_DUMPCORE)
		return shirudo_revoke(authority, TAMPER_SEAL_CORE_DUMP);
	if (shirudo_mm_has_uprobes(task))
		return shirudo_revoke(authority, TAMPER_SEAL_UPROBE);
	return true;
}

static __always_inline bool shirudo_task_is_self(const struct sb_id *id)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct task_authority *authority;

	authority = bpf_task_storage_get(&shirudo_tasks, task, NULL, 0);
	return authority && authority->trusted &&
	       shirudo_authority_intact(task, authority);
}

/* The permissions the calling task holds now, lost as authority is. */
static __always_inline struct task_authority *shirudo_task_permissions(void)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct task_authority *authority;

	authority = bpf_task_storage_get(&shirudo_tasks, task, NULL, 0);
	if (!authority || !authority->permissions ||
	    !shirudo_authority_intact(task, authority))
		return NULL;
	return authority;
}

static __always_inline bool shirudo_task_permitted(__u64 permission)
{
	struct task_authority *authority = shirudo_task_permissions();

	return authority && (authority->permissions & permission);
}

static __always_inline bool
shirudo_protected_filesystem(const struct sb_id *id, __u32 dev)
{
	return dev == id->sb_dev || (id->run_dev && dev == id->run_dev);
}

/* Device pointers can be reused even when the free hook did not run. */
static __always_inline struct verity_device *
shirudo_bdev_device(struct block_device *bdev)
{
	struct verity_device *device;
	__u64 cookie = (__u64)bdev;

	if (!bdev)
		return NULL;
	device = bpf_map_lookup_elem(&shirudo_devices, &cookie);
	if (!device || !device->diskseq ||
	    device->dev != BPF_CORE_READ(bdev, bd_dev) ||
	    device->diskseq != BPF_CORE_READ(bdev, bd_disk, diskseq))
		return NULL;
	return device;
}

static __always_inline struct verity_device *
shirudo_inode_device(struct inode *inode)
{
	struct block_device *bdev;
	struct super_block *sb;

	if (!inode)
		return NULL;
	sb = BPF_CORE_READ(inode, i_sb);
	if (!sb || !(BPF_CORE_READ(sb, s_flags) & 1))
		return NULL;
	bdev = BPF_CORE_READ(sb, s_bdev);
	if (!bdev)
		return NULL;
	return shirudo_bdev_device(bdev);
}

#define OVERLAYFS_SUPER_MAGIC	0x794c7630

/* An overlay, its layers and one of its inodes, as far as read here. */
struct ovl_layer___shirudo {
	struct vfsmount *mnt;
} __attribute__((preserve_access_index));

struct ovl_fs___shirudo {
	struct ovl_layer___shirudo *layers;
} __attribute__((preserve_access_index));

struct ovl_path___shirudo {
	struct dentry *dentry;
} __attribute__((preserve_access_index));

struct ovl_entry___shirudo {
	unsigned int __numlower;
	struct ovl_path___shirudo __lowerstack[];
} __attribute__((preserve_access_index));

struct ovl_inode___shirudo {
	struct inode vfs_inode;
	struct dentry *__upperdentry;
	struct ovl_entry___shirudo *oe;
} __attribute__((preserve_access_index));

#define OVL_FIELD_KNOWN(type, field) \
	bpf_core_field_exists(struct type##___shirudo, field)

/*
 * The dentry behind the regular file that an overlay shows as inode, when
 * the overlay has no other to show for it: it has no upper layer, the
 * first of its layers, so that it never copies a file up, and the file
 * has one lower inode, which then holds its data, its attributes and its
 * labels alike. NULL for an inode of another file system, of an overlay
 * with an upper layer, and for a file whose attributes one layer holds
 * and whose data another.
 */
static __always_inline struct dentry *shirudo_overlay_lower(struct inode *inode)
{
	struct ovl_inode___shirudo *overlay;
	struct ovl_layer___shirudo *layers;
	struct ovl_entry___shirudo *entry;
	struct dentry *upper, *lower;
	struct ovl_fs___shirudo *fs;
	struct super_block *sb;
	unsigned int numlower;
	struct vfsmount *mnt;

	if (!inode || !OVL_FIELD_KNOWN(ovl_fs, layers) ||
	    !OVL_FIELD_KNOWN(ovl_layer, mnt) ||
	    !OVL_FIELD_KNOWN(ovl_inode, vfs_inode) ||
	    !OVL_FIELD_KNOWN(ovl_inode, __upperdentry) ||
	    !OVL_FIELD_KNOWN(ovl_inode, oe) ||
	    !OVL_FIELD_KNOWN(ovl_entry, __numlower) ||
	    !OVL_FIELD_KNOWN(ovl_entry, __lowerstack) ||
	    !OVL_FIELD_KNOWN(ovl_path, dentry))
		return NULL;
	sb = BPF_CORE_READ(inode, i_sb);
	if (!sb || BPF_CORE_READ(sb, s_magic) != OVERLAYFS_SUPER_MAGIC)
		return NULL;
	if (BPF_CORE_READ_INTO(&fs, sb, s_fs_info) || !fs ||
	    BPF_CORE_READ_INTO(&layers, fs, layers) || !layers ||
	    BPF_CORE_READ_INTO(&mnt, layers, mnt) || mnt)
		return NULL;
	overlay = (void *)inode -
		  bpf_core_field_offset(struct ovl_inode___shirudo, vfs_inode);
	if (BPF_CORE_READ_INTO(&upper, overlay, __upperdentry) || upper ||
	    BPF_CORE_READ_INTO(&entry, overlay, oe) || !entry ||
	    BPF_CORE_READ_INTO(&numlower, entry, __numlower) ||
	    numlower != 1 ||
	    BPF_CORE_READ_INTO(&lower, entry, __lowerstack[0].dentry))
		return NULL;
	return lower;
}

#undef OVL_FIELD_KNOWN

static __always_inline bool shirudo_file_runtime(struct file *file)
{
	struct verity_device *device;

	if (!file)
		return false;
	device = shirudo_inode_device(BPF_CORE_READ(file, f_inode));
	return device && device->kind == DEVICE_RUNTIME;
}

static __always_inline bool
shirudo_device_program(const struct verity_device *device)
{
	return device->kind == DEVICE_PROGRAM || device->kind == DEVICE_LISTED;
}

/* A file of the program image diskseq names, direct or as an overlay shows it. */
static __always_inline bool shirudo_file_program(struct file *file,
						 __u64 diskseq)
{
	struct verity_device *device;
	struct dentry *lower;
	struct inode *inode;

	if (!file)
		return false;
	inode = BPF_CORE_READ(file, f_inode);
	device = shirudo_inode_device(inode);
	if (!device) {
		lower = shirudo_overlay_lower(inode);
		if (lower)
			device = shirudo_inode_device(BPF_CORE_READ(lower,
								    d_inode));
	}
	return device && shirudo_device_program(device) &&
	       device->diskseq == diskseq;
}

#endif /* SHIRUDO_BPF_VERITY_H */
