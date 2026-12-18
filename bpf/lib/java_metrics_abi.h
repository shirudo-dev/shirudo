/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_JAVA_METRICS_H
#define SHIRUDO_JAVA_METRICS_H

#define JAVA_METRICS_SHIELD	"java-pqc-tls"
#define JAVA_METRICS_BRIDGE	"metrics-bridge"
#define JAVA_METRICS_WATCH	"java-watch"
#define JAVA_METRICS_ISSUED_MAP	"java_issued"
#define JAVA_METRICS_MAP		"java_metrics"
#define JAVA_METRICS_NONCE_LEN	32
#define JAVA_METRICS_DIGEST_LEN	32

struct java_metrics_registration {
	__u8 nonce[JAVA_METRICS_NONCE_LEN];
	__u32 attached;
	__u32 received;
	__u8 digest[JAVA_METRICS_DIGEST_LEN];
};

#endif
