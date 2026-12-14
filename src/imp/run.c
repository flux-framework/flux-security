/************************************************************\
 * Copyright 2021 Lawrence Livermore National Security, LLC
 * (c.f. AUTHORS, NOTICE.LLNS, COPYING)
 *
 * This file is part of the Flux resource manager framework.
 * For details, see https://github.com/flux-framework.
 *
 * SPDX-License-Identifier: LGPL-3.0
\************************************************************/

/* flux-imp run
 *
 * PURPOSE:
 *
 *  Allow a non-privileged Flux instance to execute a configured
 *   named executable in the [run] section (e.g. "prolog" or "epilog")
 *
 * OPERATION
 *
 *  Unprivileged child reads "command" requested to execute on command line,
 *   and any allowed environment variables and sends kv struct to parent
 *
 *  Lookup configuration for "command"
 *    - ensure calling user is allowed to execute "command"
 *    - set absolute path for command
 *    - capture allowed environment variables based on allowed-environment
 *
 *  Environment variables set by IMP:
 *  - FLUX_OWNER_USERID - uid of the user running the IMP
 *  - PATH - "/usr/sbin:/usr/bin:/sbin:/bin"
 *  - HOME
 *  - USER
 *
 *  Environment variables passed through by default, in addition to any
 *   matched by allowed-environment:
 *  - FLUX_JOB_ID
 *  - FLUX_JOB_USERID
 *  - FLUX_JOB_RANKS
 *
 *  - switch to uid and gid 0 with no supplementary groups, and add
 *    022 to the umask
 *
 *  - wait for child to terminate successfully
 *
 *  - execute command
 */

#if HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <pwd.h>
#include <grp.h>
#include <signal.h>

#include "src/libutil/kv.h"
#include "src/libutil/path.h"
#include "src/libutil/sd_notify.h"
#include "src/libutil/closefrom.h"

#include "imp_log.h"
#include "imp_state.h"
#include "impcmd.h"
#include "privsep.h"
#include "signals.h"

extern char **environ;

#if CODE_COVERAGE_ENABLED
void __gcov_dump (void);
void __gcov_reset (void);
#endif

static const cf_t *imp_run_lookup (struct imp_state *imp,
                                   const char *name)
{
    struct path_error error;
    const char *path;
    const cf_t *cf;
    const cf_t *run = cf_get_in (imp->conf, "run");

    /*  Check for [run.name] configuration table:
     */
    if (!run || !(cf = cf_get_in (run, name)))
        imp_die (1, "run: %s: no configuration found", name);

    /*  Check for required members of [run.name]:
     *   - 'path' must exist and be an absolute path
     */
    if (!(path = cf_string (cf_get_in (cf, "path")))
        || path[0] == '\0'
        || path[0] != '/')
        imp_die (1, "run: %s: path is missing or invalid", name);

    if (!path_is_secure (path, &error))
        imp_die (1, "run: %s: %s", path, error.text);

    return cf;
}

static bool run_user_allowed (const cf_t *cf_run)
{
    struct passwd *pwd;

    if (!(pwd = getpwuid (getuid ())) || !pwd->pw_name)
        imp_die (1, "Unable to lookup user");

    return cf_array_contains (cf_get_in (cf_run, "allowed-users"),
                              pwd->pw_name);
}

static bool run_env_var_allowed (const cf_t *allowed_env,
                                 const char *name)
{
    if (strcmp (name, "FLUX_JOB_ID") == 0
        || strcmp (name, "FLUX_JOB_USERID") == 0
        || strcmp (name, "FLUX_JOB_RANKS") == 0)
        return true;
    return cf_array_contains_match (allowed_env, name);
}

static bool run_env_var_keep (const char *name, void *arg)
{
    return run_env_var_allowed (arg, name);
}

/*  Return a kv structure with the environment for this run command.
 */
static struct kv *get_run_env (struct kv *kv, const cf_t *allowed_env)
{
    struct kv *kv_env;

    if (!(kv_env = kv_split (kv, "IMP_RUN_ENV_")))
        return NULL;

    if (kv_filter (kv_env, run_env_var_keep, (void *) allowed_env) < 0) {
        kv_destroy (kv_env);
        return NULL;
    }

    /*  Capture uid that ran the imp as the "owner" */
    if (kv_put (kv_env,
                "FLUX_OWNER_USERID",
                KV_INT64,
                (int64_t) getuid()) < 0)
        imp_die (1, "run: failed to put FLUX_OWNER_USERID in environment");

    return kv_env;
}

static void __attribute__((noreturn))
imp_run (struct imp_state *imp,
         const char *name,
         const cf_t *run_cf,
         struct kv *kv_env)
{
    const char *path;
    struct passwd *pwd;
    char **env;
    const char *args[2];
    int exit_code;
    int status;
    pid_t child;

    if (!(path = cf_string (cf_get_in (run_cf, "path")))
        || path[0] != '/')
        imp_die (1, "run: %s: invalid path", name);

    if (path[0] != '/')
        imp_die (1, "run %s: relative path not allowed", name);

    /*  Get passwd entry for current user to set HOME and USER */
    if (!(pwd = getpwuid (geteuid ())))
        imp_die (1, "run: failed to find target user");

    /*  Set HOME and USER */
    if (kv_put (kv_env, "HOME", KV_STRING, pwd->pw_dir) < 0
        || kv_put (kv_env, "USER", KV_STRING, pwd->pw_name) < 0)
        imp_die (1, "run: failed to set HOME and USER in environment");

    /*  Set PATH to a sane default */
    if (kv_put (kv_env,
                "PATH",
                KV_STRING,
                "/usr/sbin:/usr/bin:/sbin:/bin") < 0)
        imp_die (1, "run: failed to put default PATH in environment");

    if (kv_expand_environ (kv_env, &env) < 0)
        imp_die (1, "Unable to set %s environment", name);

    if (chdir ("/") < 0)
        imp_die (1, "run: failed to chdir to /");

    /* Block signals so parent isn't terminated
     */
    imp_sigblock_all ();

    if ((child = fork ()) < 0)
        imp_die (1, "run: fork: %s", strerror (errno));

    imp_set_signal_child (-child);

    if (child == 0) {
        /* unblock all signals */
        imp_sigunblock_all ();

        /* Place child in its own process group, so that parent IMP
         * can signal the pgrp as a whole
         */
        if (setpgrp () < 0)
            imp_die (1, "setpgrp: %s", strerror (errno));

        /* Run the command as root with root's group and no supplementary
         * groups, not the instance owner's. Skip this in unprivileged
         * test mode (imp->ps == NULL), where it would fail.
         */
        if (imp->ps) {
            if (setgroups (0, NULL) < 0)
                imp_die (1, "run: setgroups: %s", strerror (errno));
            if (setresgid (0, 0, 0) < 0)
                imp_die (1, "run: setresgid: %s", strerror (errno));
            if (setresuid (0, 0, 0) < 0)
                imp_die (1, "run: setresuid: %s", strerror (errno));
        }
        /* Do not let the caller's umask make files created by the
         * command group or world writable. A stricter umask is kept.
         */
        umask (umask (0) | 022);

        /*  Close descriptors inherited from the IMP caller so they are
         *   not passed to a command running as root.
         */
        if (fd_closefrom (STDERR_FILENO + 1) < 0)
            imp_die (1,
                     "run: failed to close file descriptors: %s",
                     strerror (errno));

        args[0] = path;
        args[1] = NULL;
#if CODE_COVERAGE_ENABLED
        __gcov_dump ();
        __gcov_reset ();
#endif
        execve (path, (char **) args, env);

        if (errno == EPERM || errno == EACCES)
            exit_code = 126;
        else
            exit_code = 127;
        imp_die (exit_code, "%s: %s", path, strerror (errno));
    }

    /* Parent:
     */
    int rc = sd_notify (0, "READY=1");
    if (rc < 0)
        imp_warn ("sd_notify READY=1 failed: %s", strerror (-rc));
    sd_notify (0, "STATUS=IMP is monitoring child and forwarding signals");

    imp_setup_signal_forwarding (imp);

    /* Parent: wait for child to exit */
    if (imp_waitpid (child, &status) != child)
        imp_die (1, "waitpid: %s", strerror (errno));

    rc = sd_notify (0, "STOPPING=1");
    if (rc < 0)
        imp_warn ("sd_notify STOPPING=1 failed: %s", strerror (-rc));
    if (WIFEXITED (status)) {
        sd_notifyf (0,
                    "STATUS=IMP child exited (%d), waiting for cgroup",
                    WEXITSTATUS (status));
    }
    else if (WIFSIGNALED (status)) {
        sd_notifyf (0,
                    "STATUS=IMP child %s, waiting for cgroup",
                    strsignal (WTERMSIG (status)));
    }
    else {
        sd_notifyf (0,
                    "STATUS=IMP child wait returned status=%d,"
                    " waiting for cgroup",
                    status);
    }

    if (cgroup_wait_for_empty (imp->cgroup) < 0)
        imp_warn ("error waiting for processes in cgroup");

    sd_notify (0, "STATUS=cgroup is now empty, exiting");

    /* Exit with status of the child process */
    if (WIFEXITED (status))
        exit (WEXITSTATUS (status));
    else if (WIFSIGNALED (status))
        imp_raise (WTERMSIG (status));
    else
        exit (1);
}


/*
 *  Read command to run from privsep pipe
 *  Check if user is allowed to run command
 */
int imp_run_privileged (struct imp_state *imp,
                        struct kv *kv)
{
    struct kv *kv_env;
    const char *name;
    const cf_t *cf_run;
    const char *notify_socket;

    /*  Retain NOTIFY_SOCKET so the privileged imp run process can call
     *   sd_notify(3).  As a reminder, the environment created by the
     *   unprivileged imp run process is only passed through to the child.
     */
    notify_socket = getenv ("NOTIFY_SOCKET");

    /*  Nullify environment. The environment for the target command
     *   will be set explicitly in get_run_env() from variables passed
     *   by the unprivileged child in struct kv.
     */
    environ = NULL;


    if (privsep_wait (imp->ps) < 0)
        imp_die (1, "run: unprivileged process exited abnormally");

    /*  Get command to run as sent by child
     */
    if (kv_get (kv, "command", KV_STRING, &name) < 0
        || name[0] == '\0')
        imp_die (1, "run: command required");

    /*  Ensure requesting user is allowed to run this command
     */
    cf_run = imp_run_lookup (imp, name);
    if (!run_user_allowed (cf_run))
        imp_die (1, "run: permission denied");

    kv_env = get_run_env (kv, cf_get_in (cf_run, "allowed-environment"));
    if (!kv_env)
        imp_die (1, "run: error processing command environment");

    if (notify_socket) {
        if (setenv ("NOTIFY_SOCKET", notify_socket, 0) < 0)
            imp_warn ("setenv NOTIFY_SOCKET failed");
    }

    imp_run (imp, name, cf_run, kv_env);

    return 0;
}

/*  Put the default environment variables and any that match an entry
 *   in allowed_env (which may be NULL) into `kv` as `IMP_RUN_ENV_${name}`
 *   for later inclusion in final environment of run command by privileged
 *   parent process.
 */
static void imp_run_kv_putenv (struct kv *kv, const cf_t *allowed_env)
{
    char **env = environ;
    char *p;
    char name[129];

    while (*env != NULL) {
        if ((p = strchr (*env, '='))) {
            size_t namelen = p - *env;

            /*  Skip environment variables with excessively long names
             */
            if (namelen < sizeof (name)) {

                /*  We know env var name will fit into name[] since length
                 *   has already been checked. Use memcpy() and explicit
                 *   NUL termination:
                 */
                memcpy (name, *env, namelen);
                name[namelen] = '\0';

                /*  If environment variable is allowed, create new 'name'
                 *   with IMP_RUN_ENV_ prepended so the environment variable
                 *   list can be split out by parent with kv_split()
                 */
                if (run_env_var_allowed (allowed_env, name)) {
                    /*  We know name is <= 128 characters, add length
                     *   of string "IMP_RUN_ENV_" to `var` to ensure there
                     *   is space for the prepended kv key. Then it is
                     *   safe to use sprintf(3).
                     */
                    char key[129 + 12];
                    sprintf (key, "IMP_RUN_ENV_%s", name);
                    kv_put (kv, key, KV_STRING, p+1);
                }
            }
        }
        env++;
    }
}

static void imp_run_put_kv (const char *name,
                            const cf_t *cf_run,
                            struct kv *kv)
{
    /*  Send command to parent
     */
    if (kv_put (kv, "command", KV_STRING, name) < 0)
        imp_die (1, "run: failed to send command to parent");

    /*  Pass allowed current environment as IMP_RUN_ENV_*. Do this even
     *   when allowed-environment is unset, since the default FLUX_JOB_*
     *   variables are always allowed.
     */
    imp_run_kv_putenv (kv, cf_get_in (cf_run, "allowed-environment"));
}

int imp_run_unprivileged (struct imp_state *imp, struct kv *kv)
{
    const char *name;
    const cf_t *cf_run;
    struct kv *kv_env;

   /*  Ensure a command name to run was given on command line
     */
   if (imp->argc < 3
        || !(name = imp->argv[2])
        || name[0] == '\0')
        imp_die (1, "run: nothing to run");

    cf_run = imp_run_lookup (imp, imp->argv[2]);

    imp_run_put_kv (name, cf_run, kv);

    if (imp->ps) {
        if (privsep_write_kv (imp->ps, kv) < 0)
            imp_die (1, "run: failed to communicate with privsep parent");
        exit (0);
    }

    /*  Unprivileged imp run for testing
     */

    /*  Ensure user is allowed for parity with privileged `flux-imp run`:
     */
    if (!run_user_allowed (cf_run))
        imp_die (1, "run: permission denied");

    kv_env = get_run_env (kv, cf_get_in (cf_run, "allowed-environment"));
    if (!kv_env)
        imp_die (1, "run: error processing command environment");
    imp_run (imp, imp->argv[2], cf_run, kv_env);

    return 0;
}

/* vi: ts=4 sw=4 expandtab
 */
