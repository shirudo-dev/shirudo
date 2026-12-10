// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The attach metadata proof for --attach-module: each fentry and fexit
 * program, sleepable or not, reads back in the module, beside an lsm or
 * a kprobe program that does not, and an object with no fentry or fexit
 * program for the module is refused.
 */

#define MODULE_OBJECTS
#define ATTACH_MODULE	"m"
#include "upatch-writer-prog-specs.c"
