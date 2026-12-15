/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* empty_mntns OP: one call, then print its errno and whether this task's mount
 * namespace changed. The calls that create a mount namespace: "unshare"
 * (CLONE_NEWNS), "unshare-empty" (UNSHARE_EMPTY_MNTNS), "unshare-empty-uts"
 * (with CLONE_NEWUTS) and "clone3-empty" (CLONE_EMPTY_MNTNS, in the child).
 * "clone-settid" is clone(CLONE_PARENT_SETTID), the value of
 * UNSHARE_EMPTY_MNTNS: it creates none. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define UNSHARE_EMPTY 0x00100000UL
#define CLONE3_EMPTY (1ULL << 37)

/* proc: the new namespace has no /proc, but this descriptor still works. */
static unsigned long mnt_ino(int proc)
{
	struct stat s;
	return fstatat(proc, "thread-self/ns/mnt", &s, 0) ? 0 : s.st_ino;
}

int main(int argc, char **argv)
{
	uint64_t args[8] = { [0] = CLONE3_EMPTY, [4] = SIGCHLD };
	int proc = open("/proc", O_PATH), tid;
	unsigned long before = mnt_ino(proc);
	long r;

	if (argc != 2 || proc < 0 || !before)
		return 2;
	errno = 0;
	if (!strcmp(argv[1], "unshare"))
		r = syscall(SYS_unshare, CLONE_NEWNS);
	else if (!strcmp(argv[1], "unshare-empty"))
		r = syscall(SYS_unshare, UNSHARE_EMPTY);
	else if (!strcmp(argv[1], "unshare-empty-uts"))
		r = syscall(SYS_unshare, UNSHARE_EMPTY | CLONE_NEWUTS);
	else if (!strcmp(argv[1], "clone3-empty"))
		r = syscall(SYS_clone3, args, sizeof(args));
	else if (!strcmp(argv[1], "clone-settid"))
		r = syscall(SYS_clone, CLONE_PARENT_SETTID | SIGCHLD, 0, &tid,
			    0, 0);
	else
		return 2;
	if (!strncmp(argv[1], "clone", 5) && !r)
		_exit(0);
	int e = r < 0 ? errno : 0;
	if (r > 0)
		waitpid(r, 0, 0);
	printf("errno=%d mnt_changed=%d\n", e, mnt_ino(proc) != before);
	return 0;
}
