// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The attach metadata proof for tcx sections, one program or two: the
 * writer takes tcx/ingress and tcx/egress alone, each with the kind of
 * its direction and no site, and refuses tc and tcx with any TAIL bytes
 * behind them, a direction with a name behind it, classifier and action.
 */

#define TCX_OBJECTS
#include "upatch-writer-prog-specs.c"
