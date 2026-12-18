// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.impl;

/*
 * The key of this shield at the metrics-bridge upatch: 16 lowercase
 * hexadecimal characters that the operator picked for the reporter whose
 * prefix is pqctls. build.sh replaces the empty string with the value of
 * PQCTLS_METRICS_KEY. With no key the shield reports nothing.
 */
final class MetricsKey {
	static final String KEY = "";

	private MetricsKey() {
	}
}
