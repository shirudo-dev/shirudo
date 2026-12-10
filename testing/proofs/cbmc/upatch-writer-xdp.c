// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The attach metadata proof for XDP sections, one program or two: the
 * writer takes xdp.frags alone, with no site, and refuses single-buffer
 * xdp and a section with anything behind either name, any TAIL bytes
 * included.
 */

#define XDP_OBJECTS
#include "upatch-writer-prog-specs.c"
