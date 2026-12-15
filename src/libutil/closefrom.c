/************************************************************\
 * Copyright 2026 Lawrence Livermore National Security, LLC
 * (c.f. AUTHORS, NOTICE.LLNS, COPYING)
 *
 * This file is part of the Flux resource manager framework.
 * For details, see https://github.com/flux-framework.
 *
 * SPDX-License-Identifier: LGPL-3.0
\************************************************************/

#if HAVE_CONFIG_H
#  include <config.h>
#endif /* HAVE_CONFIG_H */

#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <dirent.h>
#include <limits.h>

#include "closefrom.h"

/*  Close each descriptor >= lowfd listed in /proc/self/fd, skipping the
 *  descriptor used to read the directory itself.
 */
int fd_closefrom_procfs (int lowfd)
{
    DIR *dir;
    struct dirent *d;
    int dfd;
    int saved_errno;

    if (lowfd < 0) {
        errno = EINVAL;
        return -1;
    }
    if (!(dir = opendir ("/proc/self/fd")))
        return -1;
    dfd = dirfd (dir);
    for (;;) {
        char *endptr;
        long fd;

        errno = 0;
        if (!(d = readdir (dir)))
            break;
        fd = strtol (d->d_name, &endptr, 10);
        if (endptr == d->d_name
            || *endptr != '\0'
            || fd < lowfd
            || fd > INT_MAX
            || fd == dfd)
            continue;
        (void) close ((int) fd);
    }
    saved_errno = errno;
    closedir (dir);
    if (saved_errno != 0) {
        errno = saved_errno;
        return -1;
    }
    return 0;
}

int fd_closefrom (int lowfd)
{
    if (lowfd < 0) {
        errno = EINVAL;
        return -1;
    }
#if HAVE_CLOSE_RANGE
    /*  close_range(2) may fail with ENOSYS on kernels older than 5.9,
     *  or with EPERM under a seccomp policy that predates it. Fall back
     *  to /proc/self/fd in that case.
     */
    if (close_range ((unsigned int) lowfd, ~0U, 0) == 0)
        return 0;
    return fd_closefrom_procfs (lowfd);
#else
    return fd_closefrom_procfs (lowfd);
#endif
}

/* vi: ts=4 sw=4 expandtab
 */
