/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_BPM_CLEANUP_H
#define SHIRUDO_BPM_CLEANUP_H

#include <stdbool.h>

struct bpm_state_entry;

/* Remove one directory below parent without crossing a mount. */
int bpm_pkg_remove_at(int parent, const char *name);
/* Unload the active version, then retire the complete package directory. */
int bpm_uninstall_at(int store, const struct bpm_state_entry *st);
/*
 * Whether the load member name of the upatches directory updir, or the
 * load an unload directive name pairs with, is a config upatch: false
 * also for a member that does not open as one.
 */
bool bpm_member_is_config(int updir, const char *name);

#endif /* SHIRUDO_BPM_CLEANUP_H */
