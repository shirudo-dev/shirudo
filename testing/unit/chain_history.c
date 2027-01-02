// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "chain.h"
#include "hex.h"
#include "unit.h"

/*
 * The operation digests of a three-operation tree, and the history root
 * after none, one, two and all of them as Python's hashlib gives it:
 *
 *   root = bytes(32)
 *   for d in digests:
 *       root = sha256(b"shirudo-tree-history\0" + root + d).digest()
 */
static const char *const tree_operations[] = {
	"5841b2ec2276047733dee56bcb0d8794537e72097691ab7be51d4cfe5a55c574",
	"4aa4b0976163f7756c45caa47882c61ac772fd4a62855a38aaa0a8e6af689be0",
	"2c6a7bd4cd6c21a0eee4a2ce727f982001d294cda5ed5c6366180d7fd7bc7a78",
};

static const char *const history_roots[] = {
	"0000000000000000000000000000000000000000000000000000000000000000",
	"93b82cc36dc4c49afb64cc8325f54e521e532cc2a6ddefe3bfebd98aa72743c9",
	"39cb736311bfce651bacaf9d937f0fdbc2d7043e96f8e16f84fa2901b537fdc9",
	"d9ec70ce9420dc51adf6b31647c3c33d07689cd83ad2f0e9c64be0b5378f0e6e",
};

static void history_root_after(size_t n, char hex[2 * 32 + 1])
{
	__u8 root[32] = {}, digest[32];
	size_t i;

	for (i = 0; i < n; i++) {
		ASSERT_EQ(hex_decode(tree_operations[i], digest, 32), 0);
		ASSERT_EQ(chain_history_step(root, digest, root), 0);
	}
	hex_encode(root, sizeof(root), hex);
}

static void history_root_matches_the_reference(void)
{
	char hex[2 * 32 + 1];

	history_root_after(0, hex);
	EXPECT_STREQ(hex, history_roots[0]);
	history_root_after(1, hex);
	EXPECT_STREQ(hex, history_roots[1]);
	history_root_after(3, hex);
	EXPECT_STREQ(hex, history_roots[3]);
}

static void history_step_writes_beside_its_input(void)
{
	__u8 prev[32] = {}, zero[32] = {}, digest[32], out[32];
	char hex[2 * 32 + 1];

	ASSERT_EQ(hex_decode(tree_operations[0], digest, 32), 0);
	ASSERT_EQ(chain_history_step(prev, digest, out), 0);
	hex_encode(out, sizeof(out), hex);
	EXPECT_STREQ(hex, history_roots[1]);
	EXPECT_MEMEQ(prev, zero, sizeof(prev));
}

static void history_root_differs_from_the_projection_root(void)
{
	static const char *const projection_roots[] = {
		"c45f4e1a5e948ce3e2e3a81add3c9f50ebb5c25c580b29785b8d2df403ea9dbb",
		"f5bb09a5a074b3d928b28ad18fe879783456c068d294d537cd847a78fa8a11c4",
		"b90f96d03ebc2149e51273ac354f32defc039d78402edead0745a9f54cc811ec",
	};
	__u8 history[32] = {}, projection[32] = {}, digest[32];
	char hex[2 * 32 + 1];
	size_t i;

	for (i = 0; i < ARRAY_SIZE(tree_operations); i++) {
		ASSERT_EQ(hex_decode(tree_operations[i], digest, 32), 0);
		ASSERT_EQ(chain_history_step(history, digest, history), 0);
		ASSERT_EQ(sha256_2(projection, 32, digest, 32, projection), 0);
		hex_encode(projection, sizeof(projection), hex);
		EXPECT_STREQ(hex, projection_roots[i]);
		hex_encode(history, sizeof(history), hex);
		EXPECT_STREQ(hex, history_roots[i + 1]);
		EXPECT_TRUE(memcmp(history, projection, sizeof(history)) != 0);
	}
}

static const struct unit_case cases[] = {
	UNIT_CASE(history_root_matches_the_reference),
	UNIT_CASE(history_step_writes_beside_its_input),
	UNIT_CASE(history_root_differs_from_the_projection_root),
	{}
};

UNIT_SUITE(chain_history, cases);
