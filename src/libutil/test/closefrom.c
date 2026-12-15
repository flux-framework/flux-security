/************************************************************\
 * Copyright 2026 Lawrence Livermore National Security, LLC
 * (c.f. AUTHORS, NOTICE.LLNS, COPYING)
 *
 * This file is part of the Flux resource manager framework.
 * For details, see https://github.com/flux-framework.
 *
 * SPDX-License-Identifier: LGPL-3.0
\************************************************************/

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <unistd.h>

#include "closefrom.h"
#include "src/libtap/tap.h"

static bool fd_is_open (int fd)
{
    return fcntl (fd, F_GETFD) >= 0;
}

typedef int (*closefrom_f) (int lowfd);

static void test_closefrom (closefrom_f fn, const char *name)
{
    int fds[] = { 10, 11, 20, 100 };
    int nfds = sizeof (fds) / sizeof (fds[0]);
    bool closed;

    errno = 0;
    ok (fn (-1) < 0 && errno == EINVAL,
        "%s (-1) fails with EINVAL",
        name);

    for (int i = 0; i < nfds; i++) {
        int fd = open ("/dev/null", O_RDONLY);
        if (fd < 0 || dup2 (fd, fds[i]) < 0)
            BAIL_OUT ("failed to open fd %d", fds[i]);
        close (fd);
    }

    ok (fn (11) == 0,
        "%s (11) works",
        name);
    ok (fd_is_open (10),
        "fd 10 is still open");
    closed = true;
    for (int i = 1; i < nfds; i++) {
        if (fd_is_open (fds[i])) {
            diag ("fd %d is still open", fds[i]);
            closed = false;
        }
    }
    ok (closed,
        "fds 11, 20, and 100 were closed");
    ok (fd_is_open (STDIN_FILENO)
        && fd_is_open (STDOUT_FILENO)
        && fd_is_open (STDERR_FILENO),
        "stdin, stdout, and stderr are still open");

    ok (fn (3) == 0,
        "%s (3) works",
        name);
    ok (!fd_is_open (10),
        "fd 10 was closed");
    ok (fn (3) == 0,
        "%s (3) works with no fds to close",
        name);
}

int main (void)
{
    plan (NO_PLAN);

    test_closefrom (fd_closefrom, "fd_closefrom");

    /*  Also test the /proc/self/fd fallback, which fd_closefrom() only
     *   uses when close_range(2) is unavailable or fails.
     */
    test_closefrom (fd_closefrom_procfs, "fd_closefrom_procfs");

    done_testing ();
}

/* vi: ts=4 sw=4 expandtab
 */
