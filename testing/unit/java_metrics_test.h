/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_UNIT_JAVA_METRICS_H
#define SHIRUDO_UNIT_JAVA_METRICS_H

#include <bpf/bpf.h>

int __wrap_java_agent_payload(const char *name, __u8 *payload);
int __wrap_bpf_obj_get(const char *path);
int __wrap_bpf_map_get_info_by_fd(int fd, struct bpf_map_info *info, __u32 *len);
int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value);
int __wrap_bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags);

#endif
