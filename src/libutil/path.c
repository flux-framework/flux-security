/************************************************************\
 * Copyright 2021 Lawrence Livermore National Security, LLC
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
#include <stdio.h>
#include <libgen.h>
#include <stdarg.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>

#include "path.h"
#include "strlcpy.h"
#include "macros.h"

static void __attribute__ ((format (printf, 2, 3)))
errprintf (struct path_error *error, const char *fmt, ...)
{
    va_list ap;
    int saved_errno = errno;

    if (error) {
        memset (error, 0, sizeof (*error));
        va_start (ap, fmt);
        (void)vsnprintf (error->text, sizeof (error->text), fmt, ap);
        va_end (ap);
    }
    errno = saved_errno;
}

/*  Return true if the effective group of this process can be trusted
 *   with write access to a secure path.
 *
 *  The effective group is not trusted when running setuid, because the
 *   caller could set it with newgrp(1) or a setgid wrapper.
 */
static bool egid_is_trusted (void)
{
    return (geteuid () == getuid ());
}

/*  Return true if a file or directory owned by 'uid' can be trusted.
 */
static bool uid_is_trusted (uid_t uid)
{
    return uid == 0 || uid == geteuid ();
}

/*  Return true if group write permission for group 'gid' is allowed.
 */
static bool group_write_ok (gid_t gid)
{
    return gid == getegid () && egid_is_trusted ();
}

/*  Check that directory 'st' is owned by root or the effective user, and
 *   is not writable by other users unless the sticky bit is set.
 *   'dir' is the path of the directory, for error messages.
 */
static bool dir_is_secure (const struct stat *st,
                           const char *dir,
                           struct path_error *error)
{
    if (!uid_is_trusted (st->st_uid)) {
        errprintf (error, "insecure directory ownership: %s", dir);
        errno = EINVAL;
        return false;
    }
    if ((st->st_mode & S_IWGRP)
        && !(st->st_mode & S_ISVTX)
        && !group_write_ok (st->st_gid)) {
        errprintf (error,
                   "directory is group-writable without sticky bit: %s",
                   dir);
        errno = EINVAL;
        return false;
    }
    if ((st->st_mode & S_IWOTH) && !(st->st_mode & S_ISVTX)) {
        errprintf (error,
                   "directory is world-writable without sticky bit: %s",
                   dir);
        errno = EINVAL;
        return false;
    }
    return true;
}

/*  Open directory 'name' relative to 'dirfd' without following a symlink,
 *   and fstat it into 'st'.
 */
static int dir_open (int dirfd, const char *name, struct stat *st)
{
    int fd;

    if ((fd = openat (dirfd,
                      name,
                      O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) < 0)
        return -1;
    if (fstat (fd, st) < 0) {
        ERRNO_SAFE_WRAP (close, fd);
        return -1;
    }
    return fd;
}

/*  Check the final file in its parent directory 'dirfd', then open it
 *   with 'flags' and check it again by file descriptor.
 */
static int file_open (int dirfd,
                      const char *name,
                      int flags,
                      struct path_error *error)
{
    struct stat st;
    int fd;

    /*  Check the file type before open, so that open has no side effects
     *   on a FIFO or device.
     */
    if (fstatat (dirfd, name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
        errprintf (error, "%s", strerror (errno));
        return -1;
    }
    if (S_ISLNK (st.st_mode)) {
        errno = EINVAL;
        errprintf (error, "symbolic link");
        return -1;
    }
    if (!S_ISREG (st.st_mode)) {
        errno = EINVAL;
        errprintf (error, "File is not a regular file");
        return -1;
    }
    flags |= O_NOFOLLOW | O_NOCTTY | O_NONBLOCK | O_CLOEXEC;
    if ((fd = openat (dirfd, name, flags)) < 0
        || fstat (fd, &st) < 0) {
        errprintf (error, "%s", strerror (errno));
        goto error;
    }
    if (!S_ISREG (st.st_mode)) {
        errprintf (error, "File is not a regular file");
        goto inval;
    }
    if (!uid_is_trusted (st.st_uid)) {
        errprintf (error, "insecure file ownership");
        goto inval;
    }
    if ((st.st_mode & S_IWOTH)
        || ((st.st_mode & S_IWGRP) && !group_write_ok (st.st_gid))) {
        errprintf (error,
                   "bad file permissions (%04o)",
                   (st.st_mode & ~S_IFMT));
        goto inval;
    }
    return fd;
inval:
    errno = EINVAL;
error:
    if (fd >= 0)
        ERRNO_SAFE_WRAP (close, fd);
    return -1;
}

bool path_is_secure (const char *path, struct path_error *error)
{
    char dbuf[PATH_MAX];
    char fbuf[PATH_MAX];
    char *dir;
    char *name;
    struct stat st;
    int dirfd;
    int fd;

    if (path == NULL || *path == '\0') {
        errno = EINVAL;
        errprintf (error, "Filename not defined");
        return false;
    }
    if (strlcpy (dbuf, path, sizeof (dbuf)) >= sizeof (dbuf)
        || strlcpy (fbuf, path, sizeof (fbuf)) >= sizeof (fbuf)) {
        errno = ENAMETOOLONG;
        errprintf (error, "%s", strerror (errno));
        return false;
    }
    /*  A trailing slash means the path names a directory */
    if (path[strlen (path) - 1] == '/') {
        errno = EINVAL;
        errprintf (error, "File is not a regular file");
        return false;
    }
    dir = dirname (dbuf);
    name = basename (fbuf);
    if ((dirfd = dir_open (AT_FDCWD, dir, &st)) < 0) {
        errprintf (error, "%s: %s", dir, strerror (errno));
        return false;
    }
    if (!dir_is_secure (&st, dir, error)
        || (fd = file_open (dirfd, name, O_PATH, error)) < 0) {
        ERRNO_SAFE_WRAP (close, dirfd);
        return false;
    }
    close (fd);
    close (dirfd);
    return true;
}

/* vi: ts=4 sw=4 expandtab
 */
