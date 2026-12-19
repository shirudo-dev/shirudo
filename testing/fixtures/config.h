/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The settings a config upatch gives config-base.bpf.c.
 */
#ifndef SHIRUDO_TEST_CONFIG_H
#define SHIRUDO_TEST_CONFIG_H

struct test_config {
	__u32	mode;
	__u32	limit;
};

#endif /* SHIRUDO_TEST_CONFIG_H */
