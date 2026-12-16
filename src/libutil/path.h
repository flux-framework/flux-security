/************************************************************\
 * Copyright 2021 Lawrence Livermore National Security, LLC
 * (c.f. AUTHORS, NOTICE.LLNS, COPYING)
 *
 * This file is part of the Flux resource manager framework.
 * For details, see https://github.com/flux-framework.
 *
 * SPDX-License-Identifier: LGPL-3.0
\************************************************************/

#ifndef _UTIL_PATH_H
#define _UTIL_PATH_H

#include <stdbool.h>
#include <limits.h>

/*  The error text may include a directory path.
 */
struct path_error {
    char text [PATH_MAX + 128];
};

/*  Return true if file at `path` and every directory above it have
 *   secure ownership and permissions. The file and directories must be
 *   owned by root or the effective user, and must not be writable by
 *   other users. A directory may be writable if the sticky bit is set.
 *   A symlink in a directory is followed only if it is owned by root or
 *   the effective user. The file itself must not be a symlink.
 *
 *  If false, error->text will be filled in with a textual reason the
 *   file is not secure.
 */
bool path_is_secure (const char *path, struct path_error *error);

#endif /* !_UTIL_PATH_H */

/*
 * vi:tabstop=4 shiftwidth=4 expandtab
 */
