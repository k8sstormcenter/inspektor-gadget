/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* setns_once NSFILE|-: setns(open(NSFILE), CLONE_NEWNS) and exit 0; "-"
 * does nothing and exits 0. The two differ only by the setns (no exec,
 * no fork), for TestSharedNodeClassChangeEntryTokenAttached. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
	if (argc != 2)
		return 2;
	if (strcmp(argv[1], "-") == 0)
		return 0;
	int fd = open(argv[1], O_RDONLY | O_CLOEXEC);
	if (fd < 0 || setns(fd, CLONE_NEWNS))
		return perror("setns"), 1;
	return 0;
}
