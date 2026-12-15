/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* cgroup_escape CGROUP: clone3(CLONE_INTO_CGROUP) a child directly into
 * CGROUP (it never runs a cgroup.procs write), print "up" and exit 0; the
 * child sleeps. For TestSharedNodeClassChangeCgroupEscapeAttached. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	if (argc != 2)
		return 2;
	int fd = open(argv[1], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return perror("open"), 1;
	struct clone_args a = { .flags = CLONE_INTO_CGROUP,
				.exit_signal = SIGCHLD,
				.cgroup = (uint64_t)fd };
	long pid = syscall(SYS_clone3, &a, sizeof(a));
	if (pid < 0)
		return perror("clone3"), 1;
	if (!pid) {
		sleep(600);
		_exit(0);
	}
	puts("up");
	return 0;
}
