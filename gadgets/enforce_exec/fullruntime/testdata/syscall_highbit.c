/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* syscall_highbit HI OP -- CMD: issue one root-barrier syscall, then exec
 * CMD. HI=1 ORs bit 32 into the syscall number; the x86_64 kernel dispatches
 * on the low 32 bits, so the call still runs, and the barrier must judge it
 * the same as HI=0. OP is "unshare" (unshare CLONE_NEWNS) or "setns-host"
 * (join the host's mount namespace, nstype CLONE_NEWNS). Prints the call's
 * errno and whether this task's mount namespace changed. For the product
 * K3 high-bit tests; x86_64 only. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static unsigned long mnt_ino(void)
{
	struct stat s;
	return stat("/proc/self/ns/mnt", &s) ? 0 : s.st_ino;
}

int main(int argc, char **argv)
{
	if (argc < 5 || strcmp(argv[3], "--"))
		return 2;
	long hi = atoi(argv[1]) ? 1L << 32 : 0;
	unsigned long before = mnt_ino();
	errno = 0;
	if (!strcmp(argv[2], "unshare")) {
		syscall(SYS_unshare | hi, CLONE_NEWNS);
	} else if (!strcmp(argv[2], "setns-host")) {
		int fd = open("/proc/1/ns/mnt", O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			return perror("open host mnt"), 1;
		syscall(SYS_setns | hi, fd, CLONE_NEWNS);
	} else {
		return 2;
	}
	printf("errno=%d mnt_changed=%d\n", errno, mnt_ino() != before);
	fflush(stdout); /* execv does not flush the stdio buffer of a pipe */
	execv(argv[4], argv + 4);
	return perror("exec"), 1;
}
