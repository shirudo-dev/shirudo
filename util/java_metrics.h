/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_UTIL_JAVA_METRICS_H
#define SHIRUDO_UTIL_JAVA_METRICS_H

#include <stdbool.h>

#include <shirudo/misc.h>

int java_metrics_register(int pidfd, int out) __must_check;
int java_metrics_finish(int pidfd, int in, bool attached) __must_check;

#endif
