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
#include "config.h"
#endif
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdbool.h>


#include "src/libtap/tap.h"
#include "path.h"
#include "tmpdir_trusted.h"

/*  Simulate running setuid: make the real uid differ from the effective uid.
 */
static bool mock_setuid = false;

uid_t getuid (void)
{
    return mock_setuid ? geteuid () + 1 : geteuid ();
}

static void
create_test_dir (const char *dir, char *prefix, char *path, size_t pathlen)
{
    snprintf (path, pathlen, "%s/%s.XXXXXX", dir ? dir : "/tmp", prefix);
    if (!mkdtemp (path))
        BAIL_OUT ("mkdtemp: %s: %s", path, strerror (errno));
}

static void
create_test_file (const char *dir, char *prefix, char *path, size_t pathlen,
                  const char *contents)
{
    int fd;
    snprintf (path, pathlen, "%s/%s.XXXXXX.toml", dir ? dir : "/tmp", prefix);
    fd = mkstemps (path, 5);
    if (fd < 0)
        BAIL_OUT ("mkstemp %s: %s", path, strerror (errno));
    if (write (fd, contents, strlen (contents)) != strlen (contents))
        BAIL_OUT ("write %s: %s", path, strerror (errno));
    if (close (fd) < 0)
        BAIL_OUT ("close %s: %s", path, strerror (errno));
}

void test_path_is_secure (void)
{
    char dir[PATH_MAX + 1];
    char path[PATH_MAX + 1 + 10];  /* padding for "/bad1.toml" */
    char spath[PATH_MAX + 1];
    struct path_error error;

    create_test_dir (getenv ("TMPDIR"), "cf-test", dir, sizeof (dir));
    snprintf (path, sizeof (path), "%s/bad1.toml", dir);

    memset (&error, 0, sizeof (error));

    /*  Test non-regular file */
    if (mknod (path, S_IFIFO|0700, 0) < 0)
        BAIL_OUT ("mknod: %s: %s", path, strerror (errno));
    errno = 0;
    ok (!path_is_secure (path, &error)
        && errno == EINVAL
        && strstr (error.text, "not a regular file"),
        "path_is_secure fails on non-regular file: %s",
        error.text);
    if (unlink (path) < 0)
        BAIL_OUT ("unlink %s: %s", path, strerror (errno));

    /*  Test symlink */
    memset (&error, 0, sizeof (error));
    create_test_file (getenv ("TMPDIR"), "linky", spath, sizeof (spath), "foo");

    if (symlink (spath, path) < 0)
        BAIL_OUT ("link %s %s: %s", spath, path, strerror (errno));
    errno = 0;
    ok (!path_is_secure (path, &error)
        && errno == EINVAL
        && strstr (error.text, "symbolic link"),
        "path_is_secure fails on symlink: %s",
        error.text);
    if (unlink (path) < 0)
        BAIL_OUT ("unlink %s: %s", path, strerror (errno));
    if (unlink (spath) < 0)
        BAIL_OUT ("unlink %s: %s", path, strerror (errno));

    /*  Test ok permissions */
    memset (&error, 0, sizeof (error));
    create_test_file (dir, "good", path, sizeof (path), "bar");
    if (chmod (path, 0600) < 0)
        BAIL_OUT ("chmod %s: %s", path, strerror (errno));
    ok (path_is_secure (path, &error),
        "path_is_secure works on file with perms 0600");

    /*  Test bad permissions */
    memset (&error, 0, sizeof (error));
    if (chmod (path, 0646) < 0)
        BAIL_OUT ("chmod %s: %s", path, strerror (errno));
    errno = 0;
    ok (!path_is_secure (path, &error)
        && errno == EINVAL
        && strstr (error.text, "bad file permissions"),
        "path_is_secure fails on world writable file: %s",
        error.text);

    if (unlink (path) < 0)
        BAIL_OUT ("unlink %s: %s", path, strerror (errno));
    if (rmdir (dir) < 0)
        BAIL_OUT ("rmdir %s: %s", path, strerror (errno));
}

/*  Files and directories are owned by the current user and group.  Group
 *   write by that group is trusted unless running setuid, where the caller
 *   controls the effective group.
 */
void test_path_is_secure_setuid (void)
{
    struct {
        mode_t file;
        mode_t dir;
        bool setuid;
        bool secure;
        const char *desc;
    } tests[] = {
        { 0660, 0700, false, true,  "group-writable file" },
        { 0660, 0700, true,  false, "setuid: group-writable file" },
        { 0600, 0770, false, true,  "group-writable dir" },
        { 0600, 0770, true,  false, "setuid: group-writable dir" },
        { 0640, 0750, true,  true,  "setuid: no group write" },
    };
    char dir[PATH_MAX + 1];
    char path[PATH_MAX + 1 + 32];
    struct path_error error;

    create_test_dir (getenv ("TMPDIR"), "cf-test", dir, sizeof (dir));
    create_test_file (dir, "group", path, sizeof (path), "bar");
    if (chown (dir, -1, getegid ()) < 0 || chown (path, -1, getegid ()) < 0)
        BAIL_OUT ("chown %s: %s", path, strerror (errno));

    for (int i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
        if (chmod (path, tests[i].file) < 0 || chmod (dir, tests[i].dir) < 0)
            BAIL_OUT ("chmod %s: %s", path, strerror (errno));
        memset (&error, 0, sizeof (error));
        mock_setuid = tests[i].setuid;
        ok (path_is_secure (path, &error) == tests[i].secure,
            "%s: path_is_secure %s: %s",
            tests[i].desc,
            tests[i].secure ? "works" : "fails",
            error.text);
        mock_setuid = false;
    }
    if (unlink (path) < 0)
        BAIL_OUT ("unlink %s: %s", path, strerror (errno));
    if (rmdir (dir) < 0)
        BAIL_OUT ("rmdir %s: %s", dir, strerror (errno));
}

/*  All directories in the path are checked, not only the parent.
 */
void test_path_is_secure_ancestors (void)
{
    char top[PATH_MAX - 64];
    char sub[PATH_MAX - 32];
    char path[PATH_MAX + 1];
    char link[PATH_MAX + 1];
    char rel[PATH_MAX + 2];
    char cwd[PATH_MAX + 1];
    struct path_error error;
    int fd;

    /*  top/sub/file.toml */
    create_test_dir (getenv ("TMPDIR"), "cf-test", top, sizeof (top));
    snprintf (sub, sizeof (sub), "%s/sub", top);
    if (mkdir (sub, 0755) < 0)
        BAIL_OUT ("mkdir %s: %s", sub, strerror (errno));
    snprintf (path, sizeof (path), "%s/file.toml", sub);
    if ((fd = open (path, O_CREAT | O_WRONLY, 0644)) < 0 || close (fd) < 0)
        BAIL_OUT ("create %s: %s", path, strerror (errno));
    if (chmod (top, 0755) < 0)
        BAIL_OUT ("chmod %s: %s", top, strerror (errno));

    ok (path_is_secure (path, &error),
        "path_is_secure works with secure ancestors");

    /*  World writable ancestor */
    if (chmod (top, 0777) < 0)
        BAIL_OUT ("chmod %s: %s", top, strerror (errno));
    errno = 0;
    ok (!path_is_secure (path, &error)
        && errno == EINVAL
        && strstr (error.text, "world-writable"),
        "path_is_secure fails with world writable ancestor: %s",
        error.text);
    ok (strstr (error.text, top) != NULL,
        "error names the insecure directory");

    /*  Sticky world writable ancestor */
    if (chmod (top, 01777) < 0)
        BAIL_OUT ("chmod %s: %s", top, strerror (errno));
    ok (path_is_secure (path, &error),
        "path_is_secure works with sticky world writable ancestor");

    /*  Group writable ancestor in setuid program */
    if (chown (top, -1, getegid ()) < 0 || chmod (top, 0775) < 0)
        BAIL_OUT ("chmod %s: %s", top, strerror (errno));
    mock_setuid = true;
    errno = 0;
    ok (!path_is_secure (path, &error)
        && errno == EINVAL
        && strstr (error.text, "group-writable"),
        "setuid: path_is_secure fails with group writable ancestor: %s",
        error.text);
    mock_setuid = false;
    if (chmod (top, 0755) < 0)
        BAIL_OUT ("chmod %s: %s", top, strerror (errno));

    /*  Symlink to a directory in a secure directory */
    snprintf (link, sizeof (link), "%s/link", top);
    if (symlink ("sub", link) < 0)
        BAIL_OUT ("symlink %s: %s", link, strerror (errno));
    snprintf (rel, sizeof (rel), "%s/link/file.toml", top);
    ok (path_is_secure (rel, &error),
        "path_is_secure follows symlink in secure directory");

    /*  Symlink target is checked */
    if (chmod (sub, 0777) < 0)
        BAIL_OUT ("chmod %s: %s", sub, strerror (errno));
    errno = 0;
    ok (!path_is_secure (rel, &error)
        && errno == EINVAL
        && strstr (error.text, sub),
        "path_is_secure checks symlink target directory: %s",
        error.text);
    if (chmod (sub, 0755) < 0)
        BAIL_OUT ("chmod %s: %s", sub, strerror (errno));

    /*  Symlink in an insecure directory */
    if (chmod (top, 0777) < 0)
        BAIL_OUT ("chmod %s: %s", top, strerror (errno));
    errno = 0;
    ok (!path_is_secure (rel, &error)
        && errno == EINVAL
        && strstr (error.text, "world-writable"),
        "path_is_secure fails on symlink in insecure directory: %s",
        error.text);
    if (chmod (top, 0755) < 0)
        BAIL_OUT ("chmod %s: %s", top, strerror (errno));

    /*  Symlink loop */
    if (unlink (link) < 0 || symlink ("link", link) < 0)
        BAIL_OUT ("symlink %s: %s", link, strerror (errno));
    errno = 0;
    ok (!path_is_secure (rel, &error) && errno == ELOOP,
        "path_is_secure fails on symlink loop: %s",
        error.text);
    if (unlink (link) < 0)
        BAIL_OUT ("unlink %s: %s", link, strerror (errno));

    /*  ".." is resolved and checked */
    snprintf (rel, sizeof (rel), "%s/sub/../sub/file.toml", top);
    ok (path_is_secure (rel, &error),
        "path_is_secure works with .. in path");
    if (chmod (top, 0777) < 0)
        BAIL_OUT ("chmod %s: %s", top, strerror (errno));
    errno = 0;
    ok (!path_is_secure (rel, &error)
        && errno == EINVAL
        && strstr (error.text, "world-writable"),
        "path_is_secure checks directory reached by ..: %s",
        error.text);
    if (chmod (top, 0755) < 0)
        BAIL_OUT ("chmod %s: %s", top, strerror (errno));

    /*  Directory as final component */
    errno = 0;
    ok (!path_is_secure (sub, &error)
        && errno == EINVAL
        && strstr (error.text, "not a regular file"),
        "path_is_secure fails on directory: %s",
        error.text);
    snprintf (rel, sizeof (rel), "%s/", path);
    errno = 0;
    ok (!path_is_secure (rel, &error)
        && errno == EINVAL
        && strstr (error.text, "not a regular file"),
        "path_is_secure fails on path with trailing slash: %s",
        error.text);

    /*  Relative path */
    if (!getcwd (cwd, sizeof (cwd)))
        BAIL_OUT ("getcwd: %s", strerror (errno));
    if (chdir (top) < 0)
        BAIL_OUT ("chdir %s: %s", top, strerror (errno));
    ok (path_is_secure ("sub/file.toml", &error),
        "path_is_secure works with relative path");
    if (chdir (cwd) < 0)
        BAIL_OUT ("chdir %s: %s", cwd, strerror (errno));

    if (unlink (path) < 0)
        BAIL_OUT ("unlink %s: %s", path, strerror (errno));
    if (rmdir (sub) < 0 || rmdir (top) < 0)
        BAIL_OUT ("rmdir %s: %s", top, strerror (errno));
}

/*  path_open_secure() returns a file descriptor for the checked file.
 */
void test_path_open_secure (void)
{
    char dir[PATH_MAX + 1];
    char path[PATH_MAX + 1 + 32];
    struct path_error error;
    char buf[16];
    ssize_t n;
    int fd;

    create_test_dir (getenv ("TMPDIR"), "cf-test", dir, sizeof (dir));
    create_test_file (dir, "open", path, sizeof (path), "bar");

    fd = path_open_secure (path, O_RDONLY, &error);
    ok (fd >= 0,
        "path_open_secure works on secure file");
    n = read (fd, buf, sizeof (buf));
    ok (n == 3 && memcmp (buf, "bar", 3) == 0,
        "file descriptor can be read");
    ok (fcntl (fd, F_GETFD) & FD_CLOEXEC,
        "file descriptor has close-on-exec set");
    ok (!(fcntl (fd, F_GETFL) & O_NONBLOCK),
        "file descriptor is not non-blocking");
    close (fd);

    if (chmod (path, 0666) < 0)
        BAIL_OUT ("chmod %s: %s", path, strerror (errno));
    errno = 0;
    ok (path_open_secure (path, O_RDONLY, &error) < 0
        && errno == EINVAL
        && strstr (error.text, "bad file permissions"),
        "path_open_secure fails on world writable file: %s",
        error.text);

    errno = 0;
    ok (path_open_secure (NULL, O_RDONLY, &error) < 0 && errno == EINVAL,
        "path_open_secure fails on NULL path");

    if (unlink (path) < 0)
        BAIL_OUT ("unlink %s: %s", path, strerror (errno));
    if (rmdir (dir) < 0)
        BAIL_OUT ("rmdir %s: %s", dir, strerror (errno));
}

/*  Count open file descriptors, to check for leaks.
 */
static int count_fds (void)
{
    int count = 0;

    for (int fd = 0; fd < 1024; fd++)
        if (fcntl (fd, F_GETFD) >= 0)
            count++;
    return count;
}

/*  Corner cases of path_is_secure() and path_open_secure().
 */
void test_path_corner_cases (void)
{
    char top[PATH_MAX - 64];
    char sub[PATH_MAX - 32];
    char path[PATH_MAX + 1];
    char link[PATH_MAX + 1];
    char rel[PATH_MAX + 64];
    char longpath[PATH_MAX + 64];
    struct path_error error;
    int nfds;
    int fd;

    create_test_dir (getenv ("TMPDIR"), "cf-test", top, sizeof (top));
    if (chmod (top, 0755) < 0)
        BAIL_OUT ("chmod %s: %s", top, strerror (errno));
    snprintf (sub, sizeof (sub), "%s/sub", top);
    if (mkdir (sub, 0755) < 0)
        BAIL_OUT ("mkdir %s: %s", sub, strerror (errno));
    snprintf (path, sizeof (path), "%s/file.toml", sub);
    if ((fd = open (path, O_CREAT | O_WRONLY, 0644)) < 0 || close (fd) < 0)
        BAIL_OUT ("create %s: %s", path, strerror (errno));
    snprintf (link, sizeof (link), "%s/link", top);

    nfds = count_fds ();

    /*  Parent directory writable by others, with sticky bit */
    if (chmod (sub, 01777) < 0)
        BAIL_OUT ("chmod %s: %s", sub, strerror (errno));
    errno = 0;
    ok (!path_is_secure (path, &error)
        && errno == EINVAL
        && strstr (error.text, "parent directory is writable by others"),
        "path_is_secure fails with sticky world writable parent: %s",
        error.text);
    if (chown (sub, -1, getegid ()) < 0 || chmod (sub, 01775) < 0)
        BAIL_OUT ("chmod %s: %s", sub, strerror (errno));
    mock_setuid = true;
    errno = 0;
    ok (!path_is_secure (path, &error)
        && errno == EINVAL
        && strstr (error.text, "parent directory is writable by others"),
        "setuid: path_is_secure fails with sticky group writable parent: %s",
        error.text);
    mock_setuid = false;
    if (chmod (sub, 0755) < 0)
        BAIL_OUT ("chmod %s: %s", sub, strerror (errno));

    /*  Absolute symlink */
    if (symlink (sub, link) < 0)
        BAIL_OUT ("symlink %s: %s", link, strerror (errno));
    snprintf (rel, sizeof (rel), "%s/file.toml", link);
    ok (path_is_secure (rel, &error),
        "path_is_secure follows absolute symlink");

    if (unlink (link) < 0)
        BAIL_OUT ("unlink %s: %s", link, strerror (errno));

    /*  Relative symlink with .. */
    if (symlink ("sub/../sub", link) < 0)
        BAIL_OUT ("symlink %s: %s", link, strerror (errno));
    ok (path_is_secure (rel, &error),
        "path_is_secure follows relative symlink with ..");
    if (unlink (link) < 0)
        BAIL_OUT ("unlink %s: %s", link, strerror (errno));

    /*  File used as a directory */
    snprintf (rel, sizeof (rel), "%s/x", path);
    errno = 0;
    ok (!path_is_secure (rel, &error) && errno == ENOTDIR,
        "path_is_secure fails with ENOTDIR on file as directory: %s",
        error.text);

    /*  Missing directory */
    snprintf (rel, sizeof (rel), "%s/noexist/file.toml", top);
    errno = 0;
    ok (!path_is_secure (rel, &error) && errno == ENOENT,
        "path_is_secure fails with ENOENT on missing directory: %s",
        error.text);

    /*  Special paths */
    errno = 0;
    ok (!path_is_secure ("/", &error) && errno == EINVAL,
        "path_is_secure fails on /: %s",
        error.text);
    snprintf (rel, sizeof (rel), "%s/..", sub);
    errno = 0;
    ok (!path_is_secure (rel, &error) && errno == EINVAL,
        "path_is_secure fails on path ending in ..: %s",
        error.text);
    snprintf (rel, sizeof (rel), "/../../%s", path);
    ok (path_is_secure (rel, &error),
        "path_is_secure works with .. at /");

    /*  Long names */
    memset (longpath, 0, sizeof (longpath));
    longpath[0] = '/';
    memset (longpath + 1, 'x', NAME_MAX + 1);
    errno = 0;
    ok (!path_is_secure (longpath, &error) && errno == ENAMETOOLONG,
        "path_is_secure fails with ENAMETOOLONG on long name");
    memset (longpath, 'x', sizeof (longpath) - 1);
    for (int i = 0; i < sizeof (longpath) - 1; i += 64)
        longpath[i] = '/';
    errno = 0;
    ok (!path_is_secure (longpath, &error) && errno == ENAMETOOLONG,
        "path_is_secure fails with ENAMETOOLONG on long path");

    /*  Open flags that modify the file */
    errno = 0;
    ok (path_open_secure (path, O_RDWR, &error) < 0 && errno == EINVAL,
        "path_open_secure fails with O_RDWR: %s",
        error.text);
    errno = 0;
    ok (path_open_secure (path, O_RDONLY | O_TRUNC, &error) < 0
        && errno == EINVAL,
        "path_open_secure fails with O_TRUNC: %s",
        error.text);

    ok (count_fds () == nfds,
        "no file descriptors leaked");

    if (unlink (path) < 0)
        BAIL_OUT ("unlink %s: %s", path, strerror (errno));
    if (rmdir (sub) < 0 || rmdir (top) < 0)
        BAIL_OUT ("rmdir %s: %s", top, strerror (errno));
}

static void test_bad_params ()
{
    ok (!path_is_secure (NULL, NULL),
        "path_is_secure() fails on NULL path");
    ok (!path_is_secure ("", NULL),
        "path_is_secure() fails on empty path");
    ok (!path_is_secure ("/noexist", NULL),
        "path_is_secure() fails on nonexistent path");
}

int main (int argc, char *argv[])
{
    if (!tmpdir_is_trusted (getenv ("TMPDIR"))) {
        plan (SKIP_ALL, "a directory in the path to TMPDIR is not trusted");
        return 0;
    }
    plan (NO_PLAN);

    test_bad_params ();
    test_path_is_secure ();
    test_path_is_secure_setuid ();
    test_path_is_secure_ancestors ();
    test_path_open_secure ();
    test_path_corner_cases ();

    done_testing ();
}

/*
 * vi: ts=4 sw=4 expandtab
 */
