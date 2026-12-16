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

/*  Maximum number of symlinks to follow in a path, as in the kernel.
 */
#define MAX_SYMLINKS 40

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

/*  Check that the parent directory of the file is not writable by other
 *   users, even with the sticky bit set. Otherwise, another user could
 *   add a file to the directory, such as a hard link to a root-owned file.
 */
static bool parent_is_secure (const struct stat *st,
                              const char *dir,
                              struct path_error *error)
{
    if ((st->st_mode & S_IWOTH)
        || ((st->st_mode & S_IWGRP) && !group_write_ok (st->st_gid))) {
        errno = EINVAL;
        errprintf (error, "parent directory is writable by others: %s", dir);
        return false;
    }
    return true;
}

/*  Update 'dir' after a move to directory 'name'.
 */
static int dir_update (char *dir, size_t size, const char *name)
{
    size_t len = strlen (dir);
    char *p;

    if (streq (name, "..")) {
        if ((p = strrchr (dir, '/')))
            *(p == dir ? p + 1 : p) = '\0';
        return 0;
    }
    if (snprintf (dir + len,
                  size - len,
                  "%s%s",
                  streq (dir, "/") ? "" : "/",
                  name) >= size - len)
        return -1;
    return 0;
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

/*  Open path component 'name' relative to 'dirfd' without following a
 *   symlink, and fstat it into 'st'. Open as a directory first, so that
 *   an automount is triggered. If it is not a directory, open it again
 *   to check for a symlink. open(2) documents ELOOP for O_NOFOLLOW on
 *   a symlink, so treat it like ENOTDIR.
 */
static int component_open (int dirfd, const char *name, struct stat *st)
{
    int fd;

    if ((fd = dir_open (dirfd, name, st)) >= 0
        || (errno != ENOTDIR && errno != ELOOP))
        return fd;
    if ((fd = openat (dirfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC)) < 0)
        return -1;
    if (fstat (fd, st) < 0) {
        ERRNO_SAFE_WRAP (close, fd);
        return -1;
    }
    return fd;
}

/*  Open the root directory and check it. Return its status in 'st'.
 */
static int root_open (char *dir,
                      size_t size,
                      struct stat *st,
                      struct path_error *error)
{
    int fd;

    strlcpy (dir, "/", size);
    if ((fd = dir_open (AT_FDCWD, "/", st)) < 0) {
        errprintf (error, "/: %s", strerror (errno));
        return -1;
    }
    if (!dir_is_secure (st, dir, error)) {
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
    if (!(flags & O_PATH)) {
        int fl;

        if ((fl = fcntl (fd, F_GETFL)) < 0
            || fcntl (fd, F_SETFL, fl & ~O_NONBLOCK) < 0) {
            errprintf (error, "%s", strerror (errno));
            goto error;
        }
    }
    return fd;
inval:
    errno = EINVAL;
error:
    if (fd >= 0)
        ERRNO_SAFE_WRAP (close, fd);
    return -1;
}

/*  Replace symlink 'linkfd' at the start of the unresolved path 'buf',
 *   where 'p' points to the rest of the path after the symlink.
 */
static int symlink_expand (int linkfd,
                           char *buf,
                           size_t size,
                           const char *p,
                           struct path_error *error)
{
    char tmp[PATH_MAX];
    ssize_t n;

    if ((n = readlinkat (linkfd, "", tmp, sizeof (tmp))) <= 0) {
        if (n == 0)
            errno = ENOENT;
        errprintf (error, "%s", strerror (errno));
        return -1;
    }
    if (snprintf (tmp + n, sizeof (tmp) - n, "/%s", p) >= sizeof (tmp) - n
        || strlcpy (buf, tmp, size) >= size) {
        errno = ENAMETOOLONG;
        errprintf (error, "%s", strerror (errno));
        return -1;
    }
    return 0;
}

/*  State of a walk down a path, one component at a time.
 */
struct walk {
    char buf[PATH_MAX];         /* path to walk */
    char *p;                    /* part of buf not yet walked */
    char name[NAME_MAX + 1];    /* current path component */
    int dirfd;                  /* checked directory that contains name */
    struct stat dirst;          /* status of dirfd */
    char dir[PATH_MAX];         /* path of dirfd, for error messages */
    int nlinks;                 /* number of symlinks followed */
};

/*  Set errno to 'errnum' and use its description as the error text.
 */
static void errprintf_errno (struct path_error *error, int errnum)
{
    errno = errnum;
    errprintf (error, "%s", strerror (errno));
}

/*  Start a walk of 'path' at the root directory. Make a relative path
 *   absolute with the current working directory.
 */
static int walk_init (struct walk *w,
                      const char *path,
                      struct path_error *error)
{
    w->p = w->buf;
    w->nlinks = 0;
    if (path[0] == '/') {
        if (strlcpy (w->buf, path, sizeof (w->buf)) >= sizeof (w->buf))
            goto toolong;
    }
    else {
        if (!getcwd (w->dir, sizeof (w->dir))) {
            errprintf (error, "getcwd: %s", strerror (errno));
            return -1;
        }
        if (snprintf (w->buf, sizeof (w->buf), "%s/%s", w->dir, path)
            >= sizeof (w->buf))
            goto toolong;
    }
    if ((w->dirfd = root_open (w->dir,
                               sizeof (w->dir),
                               &w->dirst,
                               error)) < 0)
        return -1;
    return 0;
toolong:
    errprintf_errno (error, ENAMETOOLONG);
    return -1;
}

/*  Copy the next component of the path to w->name. Return 1 if more
 *   components follow, 0 if w->name is the last component, or -1 on error.
 */
static int walk_next (struct walk *w, struct path_error *error)
{
    size_t len;

    while (*w->p == '/')
        w->p++;
    if ((len = strcspn (w->p, "/")) > NAME_MAX) {
        errprintf_errno (error, ENAMETOOLONG);
        return -1;
    }
    memcpy (w->name, w->p, len);
    w->name[len] = '\0';
    w->p += len;
    if (*w->p == '\0')
        return 0;
    while (*w->p == '/')
        w->p++;
    /*  A trailing slash means the path names a directory */
    if (*w->p == '\0') {
        errno = EINVAL;
        errprintf (error, "File is not a regular file");
        return -1;
    }
    return 1;
}

/*  Follow symlink 'linkfd' found at w->name. Replace it with its target
 *   in the part of the path not yet walked. If the target is absolute,
 *   restart at the root directory.
 */
static int walk_symlink (struct walk *w,
                         int linkfd,
                         const struct stat *st,
                         struct path_error *error)
{
    if (!uid_is_trusted (st->st_uid)) {
        errno = EINVAL;
        errprintf (error,
                   "insecure symlink ownership: %s%s%s",
                   w->dir,
                   streq (w->dir, "/") ? "" : "/",
                   w->name);
        return -1;
    }
    if (++w->nlinks > MAX_SYMLINKS) {
        errprintf_errno (error, ELOOP);
        return -1;
    }
    if (symlink_expand (linkfd, w->buf, sizeof (w->buf), w->p, error) < 0)
        return -1;
    w->p = w->buf;
    if (w->buf[0] == '/') {
        close (w->dirfd);
        if ((w->dirfd = root_open (w->dir,
                                   sizeof (w->dir),
                                   &w->dirst,
                                   error)) < 0)
            return -1;
    }
    return 0;
}

/*  Move to directory w->name and check it.
 */
static int walk_step (struct walk *w, struct path_error *error)
{
    struct stat st;
    int fd;
    int rc;

    if (streq (w->name, "."))
        return 0;
    if ((fd = component_open (w->dirfd, w->name, &st)) < 0) {
        errprintf (error, "%s: %s", w->name, strerror (errno));
        return -1;
    }
    if (S_ISLNK (st.st_mode)) {
        rc = walk_symlink (w, fd, &st, error);
        ERRNO_SAFE_WRAP (close, fd);
        return rc;
    }
    close (w->dirfd);
    w->dirfd = fd;
    w->dirst = st;
    if (!S_ISDIR (st.st_mode)) {
        errno = ENOTDIR;
        errprintf (error, "%s: %s", w->name, strerror (errno));
        return -1;
    }
    if (dir_update (w->dir, sizeof (w->dir), w->name) < 0) {
        errprintf_errno (error, ENAMETOOLONG);
        return -1;
    }
    if (!dir_is_secure (&st, w->dir, error))
        return -1;
    return 0;
}

/*  Open 'path' with 'flags' after checking every directory from the root
 *   down, and the file itself. Resolve each path component relative to
 *   the file descriptor of a checked directory, so that no part of the
 *   path can change after it is checked.
 *
 *  A symlink in a directory is followed only if it is owned by root or
 *   the effective user. A symlink as the final component is an error.
 */
int path_open_secure (const char *path,
                      int flags,
                      struct path_error *error)
{
    struct walk w = { .dirfd = -1 };
    int fd = -1;
    int rc;

    if (path == NULL || *path == '\0') {
        errno = EINVAL;
        errprintf (error, "Filename not defined");
        return -1;
    }
    /*  The file is checked after it is opened, so do not allow flags that
     *   could modify the file on open.
     */
    if (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) {
        errno = EINVAL;
        errprintf (error, "invalid open flags");
        return -1;
    }
    if (walk_init (&w, path, error) < 0)
        goto done;
    while ((rc = walk_next (&w, error)) > 0) {
        if (walk_step (&w, error) < 0)
            goto done;
    }
    if (rc < 0)
        goto done;
    if (w.name[0] == '\0' || streq (w.name, ".") || streq (w.name, "..")) {
        errno = EINVAL;
        errprintf (error, "File is not a regular file");
        goto done;
    }
    if (parent_is_secure (&w.dirst, w.dir, error))
        fd = file_open (w.dirfd, w.name, flags, error);
done:
    if (w.dirfd >= 0)
        ERRNO_SAFE_WRAP (close, w.dirfd);
    return fd;
}

bool path_is_secure (const char *path, struct path_error *error)
{
    int fd;

    if ((fd = path_open_secure (path, O_PATH, error)) < 0)
        return false;
    close (fd);
    return true;
}

/* vi: ts=4 sw=4 expandtab
 */
