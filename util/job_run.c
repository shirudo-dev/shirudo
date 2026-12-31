// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Runs one job as a UID in a cgroup of its own and a temporary directory.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/sched.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "io.h"
#include "job_run.h"
#include "log.h"
#include "malloc.h"

#define CGROUP_MOUNT		"/sys/fs/cgroup"
#define CGROUP_RUNNER_LEAF	"runner"
#define JOB_READ_MAX		(64u * 1024u)
#define CGROUP_GONE_WAIT_MS	5000
#define CGROUP_GONE_STEP_MS	10
#define JOB_PATH			"/usr/bin:/bin"

static char cgroup_parent[PATH_MAX];
static __u32 cgroup_limits;

static int write_text(const char *path, const char *text)
{
	int fd, ret = 0;
	ssize_t n;

	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	n = write(fd, text, strlen(text));
	if (n < 0)
		ret = -errno;
	else if ((size_t)n != strlen(text))
		ret = -EIO;
	close(fd);
	return ret;
}

static int own_cgroup_path(char *out, size_t cap)
{
	char line[PATH_MAX + 8];
	FILE *f = fopen("/proc/self/cgroup", "re");
	int ret = -ENOENT;

	if (!f)
		return -errno;
	while (fgets(line, sizeof(line), f)) {
		size_t len = strlen(line);

		if (!str_has_prefix(line, "0::/"))
			continue;
		if (len && line[len - 1] == '\n')
			line[len - 1] = '\0';
		/* The kernel never names a dot-dot component; refuse one. */
		len = strlen(line);
		if (str_contains(line, "/../") ||
		    (len >= 3 && !strcmp(line + len - 3, "/.."))) {
			ret = -EINVAL;
			break;
		}
		ret = strsprintf(out, cap, "%s%s", CGROUP_MOUNT, line + 3) < 0 ?
		      -ENAMETOOLONG : 0;
		break;
	}
	fclose(f);
	return ret;
}

int job_cgroup_init(void)
{
	char path[PATH_MAX + 32];
	char pid[16];
	int ret;

	ret = own_cgroup_path(cgroup_parent, sizeof(cgroup_parent));
	if (ret)
		return ret;
	if (strsprintf(path, sizeof(path), "%s/" CGROUP_RUNNER_LEAF,
		       cgroup_parent) < 0)
		return -ENAMETOOLONG;
	if (mkdir(path, 0755) && errno != EEXIST)
		return -errno;
	if (strsprintf(path, sizeof(path),
		       "%s/" CGROUP_RUNNER_LEAF "/cgroup.procs",
		       cgroup_parent) < 0 ||
	    strsprintf(pid, sizeof(pid), "%d", getpid()) < 0)
		return -ENAMETOOLONG;
	ret = write_text(path, pid);
	if (ret)
		return ret;
	if (strsprintf(path, sizeof(path), "%s/cgroup.subtree_control",
		       cgroup_parent) < 0)
		return -ENAMETOOLONG;
	/*
	 * A kernel built without a controller cannot enable it: that job
	 * runs without its limit, and job_cgroup_limits() says so.
	 */
	cgroup_limits = 0;
	ret = write_text(path, "+memory");
	if (!ret)
		cgroup_limits |= JOB_LIMIT_MEMORY;
	else if (ret != -EINVAL && ret != -ENOENT)
		return ret;
	ret = write_text(path, "+pids");
	if (!ret)
		cgroup_limits |= JOB_LIMIT_PIDS;
	else if (ret != -EINVAL && ret != -ENOENT)
		return ret;
	return 0;
}

__u32 job_cgroup_limits(void)
{
	return cgroup_limits;
}

struct job_cgroup {
	char	path[PATH_MAX];
	int	fd;
};

static int job_cgroup_make(const struct job_run_spec *spec,
			   struct job_cgroup *cg)
{
	char file[PATH_MAX + 32];
	char value[24];
	int ret;

	if (!cgroup_parent[0])
		return -EINVAL;
	if (strsprintf(cg->path, sizeof(cg->path), "%s/job-%s-%d",
		       cgroup_parent, spec->name, getpid()) < 0)
		return -ENAMETOOLONG;
	if (mkdir(cg->path, 0755))
		return -errno;
	ret = 0;
	if (cgroup_limits & JOB_LIMIT_MEMORY)
		ret = strsprintf(file, sizeof(file), "%s/memory.max",
				 cg->path) < 0 ||
		      strsprintf(value, sizeof(value), "%llu",
				 (__u64)spec->memory_max) < 0 ?
		      -ENAMETOOLONG : write_text(file, value);
	if (!ret && (cgroup_limits & JOB_LIMIT_PIDS))
		ret = strsprintf(file, sizeof(file), "%s/pids.max",
				 cg->path) < 0 ||
		      strsprintf(value, sizeof(value), "%u", spec->pids_max) < 0 ?
		      -ENAMETOOLONG : write_text(file, value);
	if (!ret) {
		cg->fd = open(cg->path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		ret = cg->fd < 0 ? -errno : 0;
	}
	if (ret)
		rmdir(cg->path);
	return ret;
}

static bool cgroup_populated(const struct job_cgroup *cg)
{
	char file[PATH_MAX + 32];
	char buf[256];
	ssize_t n;
	int fd;

	if (strsprintf(file, sizeof(file), "%s/cgroup.events", cg->path) < 0)
		return true;
	fd = open(file, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return true;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n < 0)
		return true;
	buf[n] = '\0';
	return str_contains(buf, "populated 1");
}

static void nap_ms(__u32 ms)
{
	struct timespec ts = { .tv_nsec = (long)ms * 1000000L };

	nanosleep(&ts, NULL);
}

/*
 * Kill every process of the cgroup and remove it. The kill reaches a
 * process that called setsid or forked twice, which a signal to the
 * child's process group would not.
 */
static void job_cgroup_remove(struct job_cgroup *cg)
{
	char file[PATH_MAX + 32];
	__u32 waited = 0;

	if (strsprintf(file, sizeof(file), "%s/cgroup.kill", cg->path) >= 0 &&
	    write_text(file, "1"))
		pr_warn("job: cannot kill the cgroup %s", cg->path);
	while (cgroup_populated(cg) && waited < CGROUP_GONE_WAIT_MS) {
		nap_ms(CGROUP_GONE_STEP_MS);
		waited += CGROUP_GONE_STEP_MS;
	}
	close(cg->fd);
	if (rmdir(cg->path))
		pr_warn("job: cannot remove the cgroup %s: %s", cg->path,
			strerror(errno));
}

/*
 * Remove what is in the directory d reads, not following a
 * symbolic link and not crossing to another file system: the job's UID
 * made the names, so none of them is trusted.
 */
static int remove_contents(DIR *d, dev_t dev)
{
	struct dirent *e;
	int fd = dirfd(d);
	int ret = 0;

	if (fd < 0)
		return -errno;
	while ((e = readdir(d))) {
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (fstatat(fd, e->d_name, &st, AT_SYMLINK_NOFOLLOW)) {
			ret = ret ? ret : -errno;
			continue;
		}
		if (S_ISDIR(st.st_mode) && st.st_dev == dev) {
			int sub = openat(fd, e->d_name,
					 O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
					 O_CLOEXEC);
			DIR *sd = sub < 0 ? NULL : fdopendir(sub);
			int err;

			if (!sd) {
				err = -errno;
				if (sub >= 0)
					close(sub);
				ret = ret ? ret : err;
				continue;
			}
			err = remove_contents(sd, dev);
			closedir(sd);
			ret = ret ? ret : err;
			if (unlinkat(fd, e->d_name, AT_REMOVEDIR))
				ret = ret ? ret : -errno;
		} else if (S_ISDIR(st.st_mode)) {
			ret = ret ? ret : -EXDEV;
		} else if (unlinkat(fd, e->d_name, 0)) {
			ret = ret ? ret : -errno;
		}
	}
	return ret;
}

static void workdir_remove(const char *path)
{
	struct stat st;
	DIR *d;
	int fd, ret;

	fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return;
	d = fdopendir(fd);
	if (!d) {
		close(fd);
		return;
	}
	if (fstat(fd, &st)) {
		closedir(d);
		return;
	}
	ret = remove_contents(d, st.st_dev);
	closedir(d);
	if (!ret && rmdir(path))
		ret = -errno;
	if (ret)
		pr_warn("job: cannot remove %s: %s", path, strerror(-ret));
}

static int workdir_make(const struct job_run_spec *spec, char *path,
			size_t cap)
{
	int fd;

	if (mkdir(spec->dir, 0711) && errno != EEXIST)
		return -errno;
	if (strsprintf(path, cap, "%s/job-XXXXXX", spec->dir) < 0)
		return -ENAMETOOLONG;
	if (!mkdtemp(path))
		return -errno;
	/* Act on the directory mkdtemp made, not on its name again. */
	fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0 || fchown(fd, spec->uid, spec->gid) || fchmod(fd, 0700)) {
		int err = -errno;

		if (fd >= 0)
			close(fd);
		rmdir(path);
		return err;
	}
	close(fd);
	return 0;
}

static void drop_capabilities(void)
{
	struct __user_cap_header_struct hdr = {
		.version = _LINUX_CAPABILITY_VERSION_3,
	};
	struct __user_cap_data_struct data[2] = {};
	int cap;

	for (cap = 0; cap <= CAP_LAST_CAP; cap++)
		prctl(PR_CAPBSET_DROP, cap, 0, 0, 0);
	syscall(SYS_capset, &hdr, data);
}

/*
 * The child between clone3 and execve. It does nothing but give up
 * privileges and set up descriptors, because until the exec it still
 * carries the runner's seal mark.
 */
/* Make from the descriptor to, which the program the child runs inherits. */
static int give_fd(int from, int to)
{
	if (from != to && dup3(from, to, O_CLOEXEC) < 0)
		return -1;
	return fcntl(to, F_SETFD, 0);
}

static void job_child(const struct job_run_spec *spec, const char *workdir,
		      int out_fd, int err_fd)
{
	char home[PATH_MAX + 8], tmp[PATH_MAX + 8];
	const char *const argv[] = { spec->host, "3", NULL };
	const char *const envp[] = { "PATH=" JOB_PATH, "LANG=C", home, tmp,
				     NULL };

	if (strsprintf(home, sizeof(home), "HOME=%s", workdir) < 0 ||
	    strsprintf(tmp, sizeof(tmp), "TMPDIR=%s", workdir) < 0)
		_exit(126);
	if (give_fd(out_fd, 1) || give_fd(err_fd, 2) ||
	    give_fd(spec->script_fd, 3))
		_exit(126);
	if (close_range(4, ~0U, 0))
		_exit(126);
	if (chdir(workdir) || setgroups(0, NULL) ||
	    setresgid(spec->gid, spec->gid, spec->gid) ||
	    setresuid(spec->uid, spec->uid, spec->uid))
		_exit(126);
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		_exit(126);
	drop_capabilities();
	umask(0077);
	execve(spec->host, (char *const *)argv, (char *const *)envp);
	_exit(127);
}

struct job_child {
	int	pidfd;
	pid_t	pid;
};

static int job_spawn(const struct job_run_spec *spec, const char *workdir,
		     const struct job_cgroup *cg, int out_fd, int err_fd,
		     struct job_child *child)
{
	struct clone_args args = {
		.flags		= CLONE_INTO_CGROUP | CLONE_PIDFD,
		.pidfd		= (__u64)(uintptr_t)&child->pidfd,
		.exit_signal	= SIGCHLD,
		.cgroup		= (__u64)cg->fd,
	};
	long pid = syscall(SYS_clone3, &args, sizeof(args));

	if (pid < 0)
		return -errno;
	if (!pid)
		job_child(spec, workdir, out_fd, err_fd);
	child->pid = (pid_t)pid;
	return 0;
}

static __u64 now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (__u64)ts.tv_sec * 1000 + (__u64)ts.tv_nsec / 1000000;
}

struct job_io {
	const struct job_run_spec	*spec;
	struct job_run_result		*res;
	bool				reaped;
};

static void deliver(struct job_io *io, enum job_stream stream,
		    const char *buf, size_t len)
{
	__u64 room = io->spec->output_max - io->res->kept;
	size_t keep = len < room ? len : (size_t)room;

	io->res->dropped += len - keep;
	if (!keep)
		return;
	io->res->kept += keep;
	if (io->spec->output(io->spec->ctx, stream, buf, keep))
		pr_warn("job: %s: output was not delivered", io->spec->name);
}

/* Read what is there; false at the end of the stream or on an error. */
static bool pipe_read(struct job_io *io, int fd, enum job_stream stream,
		      char *buf)
{
	ssize_t n = read(fd, buf, JOB_READ_MAX);

	if (n > 0) {
		deliver(io, stream, buf, (size_t)n);
		return true;
	}
	return n < 0 && (errno == EAGAIN || errno == EINTR);
}

/*
 * Reap the child and, unless the run already timed out, record how it
 * ended. With wait false it returns at once when the child still runs.
 */
static bool child_reap(struct job_io *io, int pidfd, bool wait)
{
	siginfo_t si = {};

	if (waitid(P_PIDFD, pidfd, &si, WEXITED | (wait ? 0 : WNOHANG)) ||
	    !si.si_pid)
		return false;
	if (io->res->end != JOB_TIMEOUT) {
		io->res->end = si.si_code == CLD_EXITED ? JOB_EXITED :
							  JOB_SIGNALED;
		io->res->code = si.si_status;
	}
	return true;
}

/*
 * Wait until the child has exited and both pipes are closed, or the
 * deadline passes; the kill that follows takes the rest.
 */
static void job_wait(struct job_io *io, const struct job_child *child,
		     int out_fd, int err_fd, __u64 deadline)
{
	char *buf = xmalloc(JOB_READ_MAX);
	struct pollfd fds[3];

	if (!buf)
		return;
	while (true) {
		__u64 now = now_ms();
		int timeout, ready;

		if (now >= deadline) {
			io->res->end = JOB_TIMEOUT;
			break;
		}
		timeout = deadline - now > INT_MAX ? INT_MAX :
			  (int)(deadline - now);
		fds[0] = (struct pollfd){ out_fd, POLLIN, 0 };
		fds[1] = (struct pollfd){ err_fd, POLLIN, 0 };
		fds[2] = (struct pollfd){ io->reaped ? -1 : child->pidfd, POLLIN, 0 };
		ready = poll(fds, 3, timeout);
		if (ready < 0 && errno != EINTR)
			break;
		if (ready <= 0)
			continue;
		if (fds[0].revents && !pipe_read(io, out_fd, JOB_STDOUT, buf))
			out_fd = -1;
		if (fds[1].revents && !pipe_read(io, err_fd, JOB_STDERR, buf))
			err_fd = -1;
		if (fds[2].revents)
			io->reaped = child_reap(io, child->pidfd, false);
		/*
		 * The job ends with its main process: a descendant that is
		 * left, and the pipes it holds open, go with the kill.
		 */
		if (io->reaped)
			break;
	}
	xfree(buf, JOB_READ_MAX);
}

static void drain(struct job_io *io, int fd, enum job_stream stream)
{
	char *buf = xmalloc(JOB_READ_MAX);

	if (!buf)
		return;
	while (pipe_read(io, fd, stream, buf) && errno != EAGAIN)
		;
	xfree(buf, JOB_READ_MAX);
}

/* Only the end the runner reads is non-blocking. */
static int make_pipe(int fds[2])
{
	if (pipe2(fds, O_CLOEXEC))
		return -errno;
	if (fcntl(fds[0], F_SETFL, O_NONBLOCK)) {
		int err = -errno;

		close(fds[0]);
		close(fds[1]);
		return err;
	}
	return 0;
}

int job_run(const struct job_run_spec *spec, struct job_run_result *res)
{
	char workdir[PATH_MAX];
	struct job_io io = { .spec = spec, .res = res };
	struct job_child child = { .pidfd = -1 };
	struct job_cgroup cg = { .fd = -1 };
	int out[2], err[2], ret;
	__u64 deadline;

	*res = (struct job_run_result){};
	ret = workdir_make(spec, workdir, sizeof(workdir));
	if (ret)
		return ret;
	ret = job_cgroup_make(spec, &cg);
	if (ret)
		goto remove_dir;
	ret = make_pipe(out);
	if (ret)
		goto remove_cgroup;
	ret = make_pipe(err);
	if (ret)
		goto close_out;
	/* The child needs blocking ends of its own, which dup2 makes. */
	deadline = now_ms() + (__u64)spec->timeout_s * 1000;
	ret = job_spawn(spec, workdir, &cg, out[1], err[1], &child);
	close(out[1]);
	close(err[1]);
	if (ret)
		goto close_err;
	job_wait(&io, &child, out[0], err[0], deadline);
	job_cgroup_remove(&cg);
	cg.fd = -1;
	drain(&io, out[0], JOB_STDOUT);
	drain(&io, err[0], JOB_STDERR);
	if (!io.reaped)
		io.reaped = child_reap(&io, child.pidfd, true);
	close(child.pidfd);
close_err:
	close(err[0]);
close_out:
	close(out[0]);
remove_cgroup:
	if (cg.fd >= 0)
		job_cgroup_remove(&cg);
remove_dir:
	workdir_remove(workdir);
	return ret;
}
