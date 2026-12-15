/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* setns_seq OP... -- CMD [ARG...]: open every OP's file first (a mount
 * namespace changes the paths), make the setns calls in order, then exec
 * CMD. OP is [c][p]NSTYPE:PATH[!ERRNO]:
 *   NSTYPE  setns's second argument (0x20000 is CLONE_NEWNS);
 *   p       PATH is a pid, joined through its pidfd;
 *   c       a compat (i386) call, int $0x80 from this 64-bit task;
 *   !ERRNO  the call must fail with ERRNO; without it, it must succeed.
 * Any other result exits 1. For the K3 setns tests. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int compat_setns(int fd, int nstype)
{
#ifdef __x86_64__
	long ret;
	__asm__ volatile("int $0x80"
			 : "=a"(ret)
			 : "a"(346L), "b"((long)fd), "c"((long)nstype)
			 : "memory", "r8", "r9", "r10", "r11");
	if ((int)ret < 0)
		return errno = -(int)ret, -1;
	return 0;
#else
	(void)fd, (void)nstype;
	return errno = ENOSYS, -1;
#endif
}

int main(int argc, char **argv)
{
	struct {
		int fd, nstype, compat, want;
	} op[16];
	int n = 0, i = 1;
	for (; i < argc && strcmp(argv[i], "--") && n < 16; i++, n++) {
		char *s = argv[i];
		int pid = 0;
		op[n].compat = *s == 'c' && s++;
		pid = *s == 'p' && s++;
		op[n].nstype = (int)strtoul(s, &s, 0);
		if (*s++ != ':')
			return 2;
		char *bang = strchr(s, '!');
		op[n].want = bang ? atoi(bang + 1) : 0;
		if (bang)
			*bang = 0;
		op[n].fd = pid ? (int)syscall(SYS_pidfd_open, atoi(s), 0) :
				 open(s, O_RDONLY | O_CLOEXEC);
		if (op[n].fd < 0)
			return perror(s), 1;
	}
	if (i + 1 >= argc)
		return 2;
	for (int k = 0; k < n; k++) {
		errno = 0;
		(void)(op[k].compat ? compat_setns(op[k].fd, op[k].nstype) :
				      setns(op[k].fd, op[k].nstype));
		if (errno != op[k].want)
			return fprintf(stderr, "setns %d: %s, want errno %d\n",
				       k, strerror(errno), op[k].want),
			       1;
	}
	execv(argv[i + 1], argv + i + 1);
	return perror("exec"), 1;
}
