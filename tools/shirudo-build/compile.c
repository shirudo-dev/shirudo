// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Operator-side BPF compilation with a fixed clang and llc, and a
 * fixed rustc or the pinned rustup toolchain.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "compile.h"
#include "io.h"
#include "package.h"
#include "log.h"
#include "malloc.h"

#ifndef CLANG_PATH
#define CLANG_PATH	"/usr/bin/clang"
#endif

#ifndef BPF_INCDIR
#define BPF_INCDIR	"/usr/share/shirudo/bpf/include"
#endif

#define BUILD_MAX_ARGS	64
#define COMPILER_OUTPUT_MAX	65536
#define BPF_RUST_LIBDIR	"lib/rustlib/bpfel-unknown-none/lib"

#if defined(__x86_64__)
#define RUST_HOST	"x86_64-unknown-linux-gnu"
#elif defined(__aarch64__)
#define RUST_HOST	"aarch64-unknown-linux-gnu"
#elif defined(__riscv) && __riscv_xlen == 64
#define RUST_HOST	"riscv64gc-unknown-linux-gnu"
#endif

static int wait_compiler(pid_t pid, const char *path)
{
	int status;

	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			return -errno;
	}
	if (WIFEXITED(status) && !WEXITSTATUS(status))
		return 0;
	if (WIFSIGNALED(status)) {
		pr_err("%s killed by signal %d", path, WTERMSIG(status));
		return -EINTR;
	}
	pr_err("%s exited with status %d", path, WEXITSTATUS(status));
	return -EIO;
}

static int run_compiler(const char *path, const char *const *argv, char **output)
{
	int pipefd[2] = { -1, -1 };
	int ret = 0, status;
	size_t len;
	pid_t pid;

	if (output && pipe2(pipefd, O_CLOEXEC))
		return -errno;
	pid = fork();
	if (!pid) {
		/* The compiler inherits the pipe as its standard output. */
		if (!output ||
		    (dup3(pipefd[1], STDOUT_FILENO, O_CLOEXEC) >= 0 &&
		     !fcntl(STDOUT_FILENO, F_SETFD, 0)))
			execv(path, (char *const *)argv);
		fprintf(stderr, "exec %s: %s\n", path, strerror(errno));
		_exit(127);
	}
	if (pid < 0) {
		int err = errno ?: EIO;

		if (output) {
			close(pipefd[0]);
			close(pipefd[1]);
		}
		pr_err("fork: %s", strerror(err));
		return -err;
	}
	if (output) {
		close(pipefd[1]);
		ret = read_stream(pipefd[0], COMPILER_OUTPUT_MAX, output, &len);
		close(pipefd[0]);
		if (!ret && memchr(*output, '\0', len)) {
			xfree(*output, len + 1);
			*output = NULL;
			ret = -EINVAL;
		}
	}
	status = wait_compiler(pid, path);
	return ret ? ret : status;
}

static int push(const char **argv, int *n, const char *arg)
{
	if (*n >= BUILD_MAX_ARGS - 1)
		return -E2BIG;
	argv[(*n)++] = arg;
	return 0;
}

static bool readable_under(const char *dir, const char *name)
{
	char path[PATH_MAX];

	return strsprintf(path, sizeof(path), "%s/%s", dir, name) >= 0 &&
	       !access(path, R_OK);
}

/*
 * The nearest directory up from start that holds a shirudo checkout's
 * BPF headers, the vendored libbpf ones and bpf/lib, into root.
 */
static bool checkout_root(const char *start, char root[PATH_MAX])
{
	char *slash;

	if (!realpath(start, root))
		return false;
	for (;;) {
		if (readable_under(root, "bpf/lib/serializer.h") &&
		    readable_under(root, "vendor/libbpf/bpf/bpf_helpers.h"))
			return true;
		slash = strrchr(root, '/');
		if (!slash || slash == root)
			return false;
		*slash = '\0';
	}
}

/*
 * The -I options for libbpf's headers and shirudo's: those of the
 * checkout the source lies in or the current directory lies in, else the
 * installed ones. Never none, which would leave clang to find another
 * libbpf in the host's /usr/include.
 */
static int bpf_includes(const char *source, char *libbpf, char *own,
			size_t cap)
{
	char start[PATH_MAX], root[PATH_MAX], *slash;
	bool found = false;

	if (strscpy(start, source, sizeof(start)) >= 0) {
		slash = strrchr(start, '/');
		if (slash)
			*slash = '\0';
		found = checkout_root(slash ? start : ".", root);
	}
	if (found || checkout_root(".", root)) {
		if (strsprintf(libbpf, cap, "-I%s/vendor/libbpf", root) < 0 ||
		    strsprintf(own, cap, "-I%s/bpf/lib", root) < 0)
			return -ENAMETOOLONG;
		return 0;
	}
	if (readable_under(BPF_INCDIR, "bpf/bpf_helpers.h") &&
	    readable_under(BPF_INCDIR, "serializer.h")) {
		own[0] = '\0';
		return strscpy(libbpf, "-I" BPF_INCDIR, cap) < 0 ?
		       -ENAMETOOLONG : 0;
	}
	pr_err("%s: no BPF headers for %s: no shirudo checkout holds it or the current directory, and %s has none",
	       build_cmd, source, BPF_INCDIR);
	return -ENOENT;
}

int build_compile(const char *source, const char *output,
		  const char *vmlinux_h, const char *extra_cflags)
{
	const char *argv[BUILD_MAX_ARGS] = {};
	char inc_libbpf[PATH_MAX + 8], inc_own[PATH_MAX + 8];
	char inc_vmlinux[1024 + 8];
	char vmlinux_dir[1024];
	char *cf_copy = NULL;
	int ret = 0;
	int n = 0;

	if (access(CLANG_PATH, X_OK) != 0) {
		pr_err("%s: clang not at hardcoded path %s: %s",
		       build_cmd, CLANG_PATH, strerror(errno));
		return -ENOENT;
	}

	if (strscpy(vmlinux_dir, vmlinux_h, sizeof(vmlinux_dir)) < 0) {
		pr_err("%s: vmlinux.h path too long: %s", build_cmd, vmlinux_h);
		return -ENAMETOOLONG;
	}
	{
		char *slash = strrchr(vmlinux_dir, '/');

		if (slash)
			*slash = '\0';
		else
			strscpy_literal(vmlinux_dir, ".");
	}
	if (strsprintf(inc_vmlinux, sizeof(inc_vmlinux), "-I%s",
		       vmlinux_dir) < 0)
		return -ENAMETOOLONG;
	ret = bpf_includes(source, inc_libbpf, inc_own, sizeof(inc_libbpf));
	if (ret)
		return ret;

	push(argv, &n, CLANG_PATH);
	push(argv, &n, "-target");
	push(argv, &n, "bpf");
	/*
	 * The newest instruction set, which every kernel with signed BPF
	 * loaders runs, and not -mcpu=probe: the operator builds for its
	 * targets, not for the kernel it runs on.
	 */
	push(argv, &n, "-mcpu=v4");
	/*
	 * A switch stays in branches: clang 23 otherwise reads its results
	 * from a table in .rodata at an offset the verifier cannot bound.
	 */
	push(argv, &n, "-fno-jump-tables");
	push(argv, &n, "-O2");
	push(argv, &n, "-g");
	push(argv, &n, "-Wall");
	push(argv, &n, "-Wextra");
	push(argv, &n, "-Wshadow");
	push(argv, &n, "-Wtype-limits");
	/*
	 * vmlinux.h dumps anonymous struct forward declarations that
	 * trip -Wmissing-declarations -- unfixable upstream of us;
	 * BPF_PROG() macro expansion produces named-but-unused params
	 * that trip -Wunused-parameter. Both are pure noise; operators
	 * can re-enable via --extra-cflags if they want.
	 */
	push(argv, &n, "-Wno-missing-declarations");
	push(argv, &n, "-Wno-unused-parameter");
	push(argv, &n, inc_vmlinux);
	push(argv, &n, inc_libbpf);
	if (inc_own[0])
		push(argv, &n, inc_own);
#ifdef BPF_SYS_INCDIR
	/*
	 * Last, so that no header of the build host's architecture shadows
	 * one above: libbpf's usdt.bpf.h includes <linux/errno.h>, whose
	 * <asm/errno.h> a multiarch host keeps here.
	 */
	push(argv, &n, "-idirafter");
	push(argv, &n, BPF_SYS_INCDIR);
#endif
	push(argv, &n, "-c");
	push(argv, &n, source);
	push(argv, &n, "-o");
	push(argv, &n, output);

	if (extra_cflags && extra_cflags[0]) {
		size_t len;
		char *tok;

		cf_copy = xstrdup(extra_cflags);
		if (!cf_copy)
			return -ENOMEM;
		for_each_token(tok, len, cf_copy, strlen(cf_copy), " \t\n") {
			tok[len] = '\0';
			ret = push(argv, &n, tok);
			if (ret) {
				xstrfree(cf_copy);
				return ret;
			}
		}
	}
	argv[n] = NULL;

	ret = run_compiler(CLANG_PATH, argv, NULL);
	xstrfree(cf_copy);
	return ret;
}

static int compiler_executable(const char *name, const char *path)
{
	int err;

	if (!access(path, X_OK))
		return 0;
	err = errno;
	pr_err("cannot execute %s at %s: %s", name, path, strerror(err));
	return -err;
}

static int find_rustc(char path[PATH_MAX])
{
	const char *root = getenv("RUSTUP_HOME");
	const char *suffix = "";
	char absolute[PATH_MAX];
	int ret = -ENOENT;

	if (RUSTC_PATH[0]) {
		if (RUSTC_PATH[0] != '/') {
			pr_err("%s: configured rustc path must be absolute", build_cmd);
			return -EINVAL;
		}
		if (strscpy(path, RUSTC_PATH, PATH_MAX) < 0)
			return -ENAMETOOLONG;
		return compiler_executable("rustc", path);
	}
	if (!root || !*root) {
		root = getenv("HOME");
		suffix = "/.rustup";
	}
	if (root && *root && realpath(root, absolute))
		ret = strsprintf(path, PATH_MAX, "%s%s/toolchains/%s-%s/bin/rustc",
				 absolute, suffix, RUST_VERSION, RUST_HOST);
	if (ret >= 0 && !access(path, X_OK))
		return 0;
	pr_err("%s: rustc %s unavailable; run `rustup toolchain install %s --profile minimal`",
	       build_cmd, RUST_VERSION, RUST_VERSION);
	return ret < 0 ? ret : -ENOENT;
}

static const char *rust_version_field(const char *version, const char *key)
{
	while (*version) {
		const char *value = str_after_prefix(version, key);
		const char *end = strchr(version, '\n');

		if (value)
			return value;
		if (!end)
			break;
		version = end + 1;
	}
	return NULL;
}

static int check_rust_llvm(const struct build_rust_toolchain *toolchain)
{
	const char *rust_llvm = rust_version_field(toolchain->rustc_version,
						 "LLVM version: ");
	const char *llc_llvm = span_find(toolchain->llc_version,
					strlen(toolchain->llc_version), "LLVM version ");
	__u64 rust_major, llc_major;

	if (!rust_llvm ||
	    parse_u64(rust_llvm, digits(rust_llvm, strlen(rust_llvm)),
		      UINT_MAX, &rust_major)) {
		pr_err("%s: rustc -vV did not report an LLVM major version", build_cmd);
		return -EINVAL;
	}
	if (llc_llvm)
		llc_llvm += sizeof("LLVM version ") - 1;
	if (!llc_llvm ||
	    parse_u64(llc_llvm, digits(llc_llvm, strlen(llc_llvm)),
		      UINT_MAX, &llc_major)) {
		pr_err("%s: %s --version did not report an LLVM major version", build_cmd,
		       LLC_PATH);
		return -EINVAL;
	}
	if (rust_major > llc_major) {
		pr_err("%s: rustc uses LLVM %llu, newer than LLVM %llu in %s",
		       build_cmd, rust_major, llc_major, LLC_PATH);
		return -EINVAL;
	}
	return 0;
}

static int check_rust_sysroot(const struct build_rust_toolchain *toolchain,
			      bool required)
{
	const char *built, *current;
	char path[PATH_MAX];
	char *record;
	size_t len, hash_len;
	int ret;

	if (strsprintf(path, sizeof(path), "%s/rustc-vV.txt",
		       toolchain->sysroot) < 0)
		return -ENAMETOOLONG;
	ret = read_file(path, COMPILER_OUTPUT_MAX, &record, &len);
	if (ret == -ENOENT && !required)
		return 0;
	if (ret) {
		pr_err("%s: cannot read %s: %s", build_cmd, path, strerror(-ret));
		return ret;
	}
	built = rust_version_field(record, "commit-hash: ");
	current = rust_version_field(toolchain->rustc_version, "commit-hash: ");
	hash_len = built ? span_until(built, strlen(built), "\n") : 0;
	if (!hash_len || !current || hash_len != span_until(current, strlen(current), "\n") ||
	    memcmp(built, current, hash_len)) {
		pr_err("%s: rustc commit hash does not match %s", build_cmd, path);
		ret = -EINVAL;
	}
	xfree(record, len + 1);
	return ret;
}

static bool has_bpf_sysroot(const char *root)
{
	char path[PATH_MAX];
	struct stat st;

	return strsprintf(path, sizeof(path), "%s/" BPF_RUST_LIBDIR, root) >= 0 &&
	       !stat(path, &st) && S_ISDIR(st.st_mode);
}

static int find_rust_sysroot(struct build_rust_toolchain *toolchain,
			     const char *override)
{
	const char *const args[] = { toolchain->rustc, "--print", "sysroot", NULL };
	char *native = NULL;
	size_t len;
	int ret;

	if (override) {
		if (realpath(override, toolchain->sysroot))
			return check_rust_sysroot(toolchain, false);
		ret = -errno;
		pr_err("%s: --rust-sysroot %s: %s", build_cmd, override, strerror(-ret));
		return ret;
	}
	ret = run_compiler(toolchain->rustc, args, &native);
	if (ret || !native) {
		xstrfree(native);
		return ret ?: -EIO;
	}
	len = strlen(native);
	if (len && native[len - 1] == '\n')
		native[len - 1] = '\0';
	if (*native && has_bpf_sysroot(native)) {
		ret = strscpy(toolchain->sysroot, native, PATH_MAX) < 0 ? -ENAMETOOLONG : 0;
	} else if (has_bpf_sysroot(RUST_SYSROOT)) {
		strscpy_literal(toolchain->sysroot, RUST_SYSROOT);
		ret = check_rust_sysroot(toolchain, true);
	} else {
		pr_err("%s: no BPF sysroot; install shirudo-rust-bpf-%s or Debian's libstd-rust-dev-bpf, or use release rust-bpf-sysroot-%s-v4 with --rust-sysroot",
		       build_cmd, RUST_VERSION, RUST_VERSION);
		ret = -ENOENT;
	}
	xfree(native, len + 1);
	return ret;
}

int build_find_rust(struct build_rust_toolchain *toolchain, const char *sysroot)
{
	static const char *const llc_args[] = { LLC_PATH, "--version", NULL };
	const char *const args[] = { toolchain->rustc, "-vV", NULL };
	const char *hash;
	int ret;

	ret = find_rustc(toolchain->rustc);
	if (ret)
		return ret;
	ret = compiler_executable("llc", LLC_PATH);
	if (ret)
		return ret;
	ret = run_compiler(toolchain->rustc, args, &toolchain->rustc_version);
	if (ret || !toolchain->rustc_version)
		return ret ?: -EIO;
	hash = rust_version_field(toolchain->rustc_version, "commit-hash: ");
	if (!hash || !*hash || *hash == '\n') {
		pr_err("%s: rustc -vV did not report a commit hash", build_cmd);
		return -EINVAL;
	}
	ret = run_compiler(LLC_PATH, llc_args, &toolchain->llc_version);
	if (ret || !toolchain->llc_version)
		return ret ?: -EIO;
	ret = check_rust_llvm(toolchain);
	if (!ret)
		ret = find_rust_sysroot(toolchain, sysroot);
	return ret;
}

int build_core_versions(char **clang, char **opt, char **link)
{
	const char *const clang_args[] = { CLANG_PATH, "--version", NULL };
	const char *const opt_args[] = { OPT_PATH, "--version", NULL };
	const char *const link_args[] = { LLVM_LINK_PATH, "--version", NULL };
	int ret;

	ret = run_compiler(CLANG_PATH, clang_args, clang);
	if (!ret)
		ret = run_compiler(OPT_PATH, opt_args, opt);
	if (!ret)
		ret = run_compiler(LLVM_LINK_PATH, link_args, link);
	return ret;
}

int build_compile_rust(const char *source, const char *output,
		       const struct build_rust_toolchain *toolchain)
{
	char bitcode[] = "/tmp/shirudo-build-XXXXXX.bc";
	const char *rust_args[BUILD_MAX_ARGS] = {
		toolchain->rustc, "--edition=2024", "--crate-type=lib",
		"--crate-name", "shirudo_upatch", "--target", "bpfel-unknown-none",
		"-Ctarget-cpu=v4", "-Cjump-tables=no", "-Copt-level=2",
		"-Cdebuginfo=2", "-Cpanic=abort", "--emit=llvm-bc", "-o", bitcode,
		"--sysroot", toolchain->sysroot, "--", source,
	};
	const char *const llc_args[] = {
		LLC_PATH, "-march=bpfel", "-mcpu=v4", "-O=2", "-filetype=obj",
		"-o", output, bitcode, NULL,
	};
	int fd, ret;

	fd = mkstemps(bitcode, 3);
	if (fd < 0) {
		ret = -errno;
		pr_err("cannot create temporary Rust bitcode %s: %s", bitcode,
		       strerror(-ret));
		return ret;
	}
	close(fd);
	ret = run_compiler(toolchain->rustc, rust_args, NULL);
	if (!ret)
		ret = run_compiler(LLC_PATH, llc_args, NULL);
	unlink(bitcode);
	return ret;
}

int build_compile_rust_core(const char *source, const char *output,
			    const char *rustc, const char *sysroot,
			    const char *vmlinux_h)
{
	static const char *const files[] = {
		"libbpf_progs.rlib", "probe.a", "probe.bc", "probe.o", "shim.c",
		"shim.bc", "clean.a", "clean.bc", "linked.bc", "optimized.bc", "result.o",
	};
	char inc_libbpf[PATH_MAX + 8], inc_own[PATH_MAX + 8];
	char dir[] = "/tmp/shirudo-rust-core-XXXXXX";
	char path[PATH_MAX];
	const char *argv[15];
	size_t i;
	int ret;

	if (BPF_BUILD_PATH[0] != '/' || BPF_SOURCE_PATH[0] != '/') {
		pr_err("build: Rust BPF driver and crate paths must be absolute");
		return -EINVAL;
	}
	ret = bpf_includes(source, inc_libbpf, inc_own, sizeof(inc_libbpf));
	if (ret)
		return ret;
	if (!mkdtemp(dir))
		return -errno;
	argv[0] = BPF_BUILD_PATH;
	argv[1] = source;
	argv[2] = output;
	argv[3] = dir;
	argv[4] = vmlinux_h;
	argv[5] = inc_libbpf + 2;
	argv[6] = BPF_SOURCE_PATH;
	argv[7] = rustc;
	argv[8] = sysroot ? sysroot : "";
	argv[9] = CLANG_PATH;
	argv[10] = LLVM_LINK_PATH;
	argv[11] = OPT_PATH;
	argv[12] = LLC_PATH;
	argv[13] = LLVM_AR_PATH;
	argv[14] = NULL;
	ret = run_compiler(BPF_BUILD_PATH, argv, NULL);
	for (i = 0; i < ARRAY_SIZE(files); i++) {
		if (strsprintf(path, sizeof(path), "%s/%s", dir, files[i]) >= 0)
			unlink(path);
	}
	rmdir(dir);
	return ret;
}
