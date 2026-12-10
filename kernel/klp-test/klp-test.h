/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A livepatch for the klp upatch tests: /proc/cmdline reads as the
 * module's mark while it patches. Each module defines KLP_TEST_MARK,
 * KLP_TEST_REPLACE and KLP_TEST_SHOW before it includes this.
 *
 * KLP_TEST_SHOW names the function that writes the mark, a name no other
 * module and no function of vmlinux has, so that a BPF upatch can attach
 * to it by name and see each read the livepatch answers.
 */

#include <linux/livepatch.h>
#include <linux/module.h>
#include <linux/seq_file.h>

noinline int KLP_TEST_SHOW(struct seq_file *m);

noinline int KLP_TEST_SHOW(struct seq_file *m)
{
	seq_printf(m, "shirudo klp test %s\n", KLP_TEST_MARK);
	return 0;
}

static int klp_test_cmdline_show(struct seq_file *m, void *v)
{
	return KLP_TEST_SHOW(m);
}

static struct klp_func klp_test_funcs[] = {
	{
		.old_name = "cmdline_proc_show",
		.new_func = klp_test_cmdline_show,
	},
	{}
};

static struct klp_object klp_test_objs[] = {
	{ .funcs = klp_test_funcs },
	{}
};

static struct klp_patch klp_test_patch = {
	.mod = THIS_MODULE,
	.objs = klp_test_objs,
	.replace = KLP_TEST_REPLACE,
};

static int __init klp_test_init(void)
{
	return klp_enable_patch(&klp_test_patch);
}

static void __exit klp_test_exit(void)
{
}

module_init(klp_test_init);
module_exit(klp_test_exit);
MODULE_LICENSE("Dual BSD/GPL");
MODULE_DESCRIPTION("shirudo klp upatch test livepatch " KLP_TEST_MARK);
MODULE_INFO(livepatch, "Y");
