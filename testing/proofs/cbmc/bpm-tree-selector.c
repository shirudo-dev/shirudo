// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The selector pairs of util/bpm_tree.c, which a tree publication fills
 * from a registry, LEN of them: a pair is added only below its limit, as a
 * new zeroed one after those it keeps, a copy owns its pairs and leaves
 * its source's as they were, a freed selector holds none, and a tree
 * string has no control byte.
 */

/* util/malloc.c and util/string.c behind a file that includes their headers. */
#define MALLOC_INTERNAL
#define STRING_INTERNAL

#include "proof.h"
#include "../../../util/bpm_tree.c"
#include "../../../util/malloc.c"
#include "../../../util/string.c"

#define TEXT_MAX	8

static void text(void)
{
	char *s = any_bytes(TEXT_MAX + 1);
	bool control = false;
	size_t i;

	__CPROVER_assume(!s[TEXT_MAX]);
	for (i = 0; s[i]; i++)
		control |= (__u8)s[i] < 0x20;
	__CPROVER_assert(tree_text(s) == !control,
			 "a tree string has no control byte");
}

static void pair(struct tree_selector_kv *kv,
		 char (*values)[TREE_STRING_MAX])
{
	int count;

	__CPROVER_assume(count > 0 && count <= TREE_MAX_SELECTOR_VALUES);
	kv->n_values = count;
	kv->values = values;
}

/* A byte of every part of a pair, at any place. */
struct probe {
	size_t	i, j;
};

static struct probe any_probe(void)
{
	struct probe p;

	__CPROVER_assume(p.i < TREE_STRING_MAX &&
			 p.j < TREE_MAX_SELECTOR_VALUES);
	return p;
}

/* The probed bytes of a pair, to hold against another. */
struct sample {
	char	key, value;
	int	n_values;
};

/* Read a byte of the allocated array without forming a symbolic row. */
static char value_at(const struct tree_selector_kv *kv, struct probe p)
{
	const char *bytes = (const char *)kv->values;

	return p.j < (size_t)kv->n_values ?
	       bytes[p.j * TREE_STRING_MAX + p.i] : 0;
}

static struct sample sample(const struct tree_selector_kv *kv,
			    struct probe p)
{
	struct sample s = {
		kv->key[p.i], value_at(kv, p), kv->n_values,
	};

	return s;
}

static bool same(const struct tree_selector_kv *kv, struct sample s,
		 struct probe p)
{
	return kv->key[p.i] == s.key && value_at(kv, p) == s.value &&
	       kv->n_values == s.n_values;
}

static bool zeroed(const struct tree_selector_kv *kv, struct probe p)
{
	return !kv->key[p.i] && !kv->values && !kv->n_values;
}

static void add(void)
{
	struct tree_selector_kv *kvs, *was, *kv = NULL;
	struct probe p = any_probe();
	int n = LEN, max, ret, e;
	char values[TREE_MAX_SELECTOR_VALUES][TREE_STRING_MAX];
	struct sample kept;

	__CPROVER_assume(max >= 0 && e >= 0 && e < LEN + !LEN);
	kvs = NULL;
	if (LEN) {
		kvs = xcalloc(1, sizeof(*kvs));
		if (!kvs)
			__CPROVER_assume(false);
		pair(kvs, values);
		kept = sample(kvs, p);
	}
	was = kvs;
	ret = tree_selector_kv_add(&kvs, &n, max, &kv);
	if (ret) {
		__CPROVER_assert(kvs == was && n == LEN && !kv,
				 "a refusal changes nothing");
		__CPROVER_assert((ret == -E2BIG) == (max <= LEN),
				 "-E2BIG exactly at the limit");
		return;
	}
	__CPROVER_assert(max > LEN && n == LEN + 1 && kv == kvs + LEN,
			 "one more pair, the new one handed back");
	__CPROVER_assert(zeroed(kv, p), "the new pair zeroed");
	__CPROVER_assert(!LEN || same(&kvs[e], kept, p),
			 "the pairs before it kept");
}

static bool selector_empty(const struct tree_selector *s)
{
	return !s->kconfig && !s->labels && !s->n_kconfig && !s->n_labels &&
	       !s->kernel_release_prefix && !s->n_kernel_release_prefix &&
	       !s->kernel_build_id && !s->n_kernel_build_id &&
	       !s->architecture && !s->n_architecture;
}

static void copy(void)
{
	char releases[TREE_MAX_SELECTOR_VALUES][TREE_STRING_MAX];
	char builds[TREE_MAX_SELECTOR_VALUES][TREE_STRING_MAX];
	char arches[TREE_MAX_SELECTOR_VALUES][TREE_STRING_MAX];
	char options[TREE_MAX_SELECTOR_VALUES][TREE_STRING_MAX];
	char values[TREE_MAX_SELECTOR_VALUES][TREE_STRING_MAX];
	struct tree_selector_kv option, label;
	struct sample kconfig, labels;
	struct probe p = any_probe();
	struct tree_selector src = {}, dst;
	char release = 0, build = 0, arch = 0;
	int ret, e;

	__CPROVER_assume(e >= 0 && e < LEN + !LEN);
	src.n_kconfig = LEN;
	src.n_labels = LEN;
	if (LEN) {
		src.kernel_release_prefix = releases;
		src.kernel_build_id = builds;
		src.architecture = arches;
		src.n_kernel_release_prefix = LEN;
		src.n_kernel_build_id = LEN;
		src.n_architecture = LEN;
		release = releases[0][p.i];
		build = builds[0][p.i];
		arch = arches[0][p.i];
		pair(&option, options);
		pair(&label, values);
		src.kconfig = &option;
		src.labels = &label;
		kconfig = sample(&src.kconfig[e], p);
		labels = sample(&src.labels[e], p);
	}
	ret = tree_selector_copy(&dst, &src);
	__CPROVER_assert(!LEN || (releases[0][p.i] == release &&
				  builds[0][p.i] == build &&
				  arches[0][p.i] == arch),
			 "the source keeps its selector values");
	__CPROVER_assert(!LEN || (same(&src.kconfig[e], kconfig, p) &&
				  same(&src.labels[e], labels, p)),
			 "the source keeps its pairs");
	if (ret) {
		__CPROVER_assert(selector_empty(&dst), "a failed copy holds nothing");
		return;
	}
	__CPROVER_assert(dst.n_kconfig == LEN && dst.n_labels == LEN,
			 "as many pairs");
	__CPROVER_assert(dst.n_kernel_release_prefix == LEN &&
			 dst.n_kernel_build_id == LEN && dst.n_architecture == LEN,
			 "as many selector values");
	__CPROVER_assert(!LEN ||
			 (dst.kernel_release_prefix != src.kernel_release_prefix &&
			  dst.kernel_build_id != src.kernel_build_id &&
			  dst.architecture != src.architecture &&
			  dst.kernel_release_prefix[0][p.i] == release &&
			  dst.kernel_build_id[0][p.i] == build &&
			  dst.architecture[0][p.i] == arch),
			 "selector values copied into owned arrays");
	__CPROVER_assert(!LEN || (dst.kconfig != src.kconfig &&
				  dst.labels != src.labels &&
				  dst.kconfig[e].values != src.kconfig[e].values &&
				  dst.labels[e].values != src.labels[e].values &&
				  same(&dst.kconfig[e], kconfig, p) &&
				  same(&dst.labels[e], labels, p)),
			 "pairs and values of its own");
	tree_selector_free(&dst);
	__CPROVER_assert(selector_empty(&dst), "a freed selector holds nothing");
}

void harness(void)
{
	text();
	add();
	copy();
}
