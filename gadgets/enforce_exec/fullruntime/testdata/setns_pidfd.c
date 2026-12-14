/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* setns_pidfd PID CMD [ARG...]: join PID's mount namespace through a pidfd
 * (setns(pidfd, CLONE_NEWNS), as util-linux >= 2.40 nsenter --target does),
 * then exec CMD. For TestSharedNodeClassChangeEntryAttached. */
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	if (argc < 3)
		return 2;
	int pidfd = (int)syscall(SYS_pidfd_open, atoi(argv[1]), 0);
	if (pidfd < 0 || setns(pidfd, CLONE_NEWNS))
		return perror("setns pidfd"), 1;
	execv(argv[2], argv + 2);
	return perror("exec"), 1;
}
