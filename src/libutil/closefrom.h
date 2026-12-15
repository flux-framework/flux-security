/************************************************************\
 * Copyright 2026 Lawrence Livermore National Security, LLC
 * (c.f. AUTHORS, NOTICE.LLNS, COPYING)
 *
 * This file is part of the Flux resource manager framework.
 * For details, see https://github.com/flux-framework.
 *
 * SPDX-License-Identifier: LGPL-3.0
\************************************************************/

#ifndef HAVE_LIBUTIL_CLOSEFROM_H
#define HAVE_LIBUTIL_CLOSEFROM_H 1

/*  Close all file descriptors greater than or equal to lowfd.
 *
 *  Uses close_range(2) where available, otherwise
 *   closes each descriptor listed in /proc/self/fd.
 *
 *  Errors from closing an individual descriptor are ignored, as with
 *   close_range(2): the descriptor is released even if close(2) fails.
 *
 *  Returns 0 on success, or -1 with errno set if descriptors could not
 *   be enumerated, in which case some may remain open.
 */
int fd_closefrom (int lowfd);

/*  Same as fd_closefrom(), but always use the /proc/self/fd fallback.
 *   Exposed for testing.
 */
int fd_closefrom_procfs (int lowfd);

#endif /* !HAVE_LIBUTIL_CLOSEFROM_H */
