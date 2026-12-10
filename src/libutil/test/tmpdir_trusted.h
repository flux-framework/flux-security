/************************************************************\
 * Copyright 2026 Lawrence Livermore National Security, LLC
 * (c.f. AUTHORS, NOTICE.LLNS, COPYING)
 *
 * This file is part of the Flux resource manager framework.
 * For details, see https://github.com/flux-framework.
 *
 * SPDX-License-Identifier: LGPL-3.0
\************************************************************/

#ifndef _UTIL_TEST_TMPDIR_TRUSTED_H
#define _UTIL_TEST_TMPDIR_TRUSTED_H

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>

/*  Return true if every directory in the path to 'dir' is owned by root or
 *   the current user, and is not writable by others unless the sticky bit
 *   is set. Path security tests cannot pass otherwise, since every
 *   directory in the path of a test file is checked.
 *
 *  Do not use path_is_secure() here, so that a bug in it cannot cause the
 *   tests to be skipped.
 */
static inline bool tmpdir_is_trusted (const char *dir)
{
    char path[PATH_MAX];
    char *p;
    struct stat st;

    if (!realpath (dir ? dir : "/tmp", path))
        return false;
    for (;;) {
        if (lstat (path, &st) < 0
            || !S_ISDIR (st.st_mode)
            || (st.st_uid != 0 && st.st_uid != geteuid ())
            || ((st.st_mode & (S_IWGRP | S_IWOTH))
                && !(st.st_mode & S_ISVTX)))
            return false;
        if (strcmp (path, "/") == 0)
            return true;
        p = strrchr (path, '/');
        *(p == path ? p + 1 : p) = '\0';
    }
}

#endif /* !_UTIL_TEST_TMPDIR_TRUSTED_H */

/*
 * vi:tabstop=4 shiftwidth=4 expandtab
 */
