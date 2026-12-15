/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* The fd-table race of an untracked setns (review round 2 of #83), for
 * TestSharedNodeClassChangeEntrySetnsRaceAttached: setns_race HOST OWN N NSTYPE.
 * Each round puts the HOST mount namespace file at fd 5 and calls
 * setns(5, NSTYPE), while a sibling sharing the fd table and memory
 * (CLONE_FILES | CLONE_VM, not CLONE_FS) waits for the call to start,
 * replaces fd 5 with the OWN namespace file and unshares its fd table, so
 * the caller's table is unshared again. A judge that reads fd 5 at the
 * capability check can see OWN while setns installs HOST. After each round
 * the caller reads the namespace it joined; when it joined HOST it counts
 * one and goes back to OWN. Prints "rounds=N host=H". */
#define _GNU_SOURCE
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>

static atomic_int go;
static int own_fd;
static unsigned delay;

static int sibling(void *arg)
{
	(void)arg;
	while (!atomic_load(&go))
		;
	for (volatile unsigned i = 0; i < delay; i++)
		;
	dup2(own_fd, 5);
	unshare(CLONE_FILES);
	return 0;
}

static ino_t mnt_ino(void)
{
	struct stat st;
	return stat("/proc/self/ns/mnt", &st) ? 0 : st.st_ino;
}

int main(int argc, char **argv)
{
	if (argc != 5)
		return 2;
	int host_fd = open(argv[1], O_RDONLY | O_CLOEXEC);
	own_fd = open(argv[2], O_RDONLY | O_CLOEXEC);
	long rounds = atol(argv[3]);
	int nstype = (int)strtoul(argv[4], 0, 0);
	struct stat host;
	if (host_fd < 0 || own_fd < 0 || fstat(host_fd, &host) ||
	    setns(own_fd, CLONE_NEWNS))
		return perror("setup"), 1;
	static char stack[64 * 1024];
	long joined_host = 0;
	for (long r = 0; r < rounds; r++) {
		if (dup2(host_fd, 5) != 5)
			return perror("dup2"), 1;
		atomic_store(&go, 0);
		delay = (unsigned)(r % 4096);
		pid_t pid = clone(sibling, stack + sizeof(stack),
				  CLONE_FILES | CLONE_VM | SIGCHLD, 0);
		if (pid < 0)
			return perror("clone"), 1;
		atomic_store(&go, 1);
		(void)setns(5, nstype);
		waitpid(pid, 0, 0);
		if (mnt_ino() == host.st_ino) {
			joined_host++;
			if (setns(own_fd, CLONE_NEWNS))
				return perror("back"), 1;
		}
	}
	printf("rounds=%ld host=%ld\n", rounds, joined_host);
	return 0;
}
