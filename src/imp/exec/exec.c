/************************************************************\
 * Copyright 2020 Lawrence Livermore National Security, LLC
 * (c.f. AUTHORS, NOTICE.LLNS, COPYING)
 *
 * This file is part of the Flux resource manager framework.
 * For details, see https://github.com/flux-framework.
 *
 * SPDX-License-Identifier: LGPL-3.0
\************************************************************/

/* exec - given valid signed 'J', execute a job shell as user
 *
 * Usage: flux-imp exec /path/to/job/shell arg
 *
 * Input:
 *
 * Signed J as key "J" in JSON object on stdin, path to requested
 *  job shell and single argument on cmdline.
 *
 * If FLUX_IMP_EXEC_HELPER is set, then execute the value of this
 *  variable and read input from there.
 *
 * The environment of the job shell is not inherited. It is built from
 *  a default PATH plus an allowlist: a minimal set required by the job
 *  shell, extended by the exec.allowed-environment configuration key.
 *  PATH may be overridden by naming it in allowed-environment.
 *
 * Environment variables set by IMP:
 *  - FLUX_IMP_EXEC_USERID - uid of the user running the IMP, i.e. the
 *    owner of the enclosing instance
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
#include <assert.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <linux/keyctl.h>
#include <jansson.h>

#include "src/libutil/macros.h"
#include "src/libutil/kv.h"
#include "src/libutil/sd_notify.h"
#include "src/lib/context.h"
#include "src/lib/sign.h"

#include "imp_log.h"
#include "imp_state.h"
#include "impcmd.h"
#include "privsep.h"
#include "passwd.h"
#include "user.h"
#include "safe_popen.h"
#include "signals.h"
#include "device.h"
#include "cgroup_device.h"

#if HAVE_PAM
#include "pam.h"
#endif

struct imp_exec {
    struct passwd *imp_pwd;
    struct imp_state *imp;
    flux_security_t *sec;
    const cf_t *conf;

    struct passwd *user_pwd;
    json_t *input;

    const char *J;
    const char *shell;
    struct kv *args;
    const void *spec;
    int specsz;
    struct device_allow *da;
};

extern char **environ;

extern const char *imp_get_security_config_pattern (void);
extern int imp_get_security_flags (void);

static flux_security_t *sec_init (void)
{
    flux_security_t *sec = flux_security_create (imp_get_security_flags ());
    const char *conf_pattern = imp_get_security_config_pattern ();

    if (!sec || flux_security_configure (sec, conf_pattern) < 0) {
        imp_die (1, "exec: Error loading security context: %s",
                    sec ? flux_security_last_error (sec) : strerror (errno));
    }
    return sec;
}

static bool imp_exec_user_allowed (struct imp_exec *exec)
{
    return cf_array_contains (cf_get_in (exec->conf, "allowed-users"),
                              exec->imp_pwd->pw_name);
}

static bool imp_exec_shell_allowed (struct imp_exec *exec)
{
    return cf_array_contains (cf_get_in (exec->conf, "allowed-shells"),
                              exec->shell);
}

static bool imp_exec_unprivileged_allowed (struct imp_exec *exec)
{
    return cf_bool (cf_get_in (exec->conf, "allow-unprivileged-exec"));
}


/* Check for PAM support, but default to not using PAM for now.
 */
static bool imp_supports_pam (struct imp_exec *exec) {
    return cf_bool (cf_get_in (exec->conf, "pam-support"));
}

static void imp_exec_destroy (struct imp_exec *exec)
{
    if (exec) {
        flux_security_destroy (exec->sec);
        json_decref (exec->input);
        passwd_destroy (exec->user_pwd);
        passwd_destroy (exec->imp_pwd);
        kv_destroy (exec->args);
        device_allow_destroy (exec->da);
        free (exec);
    }
}

static struct imp_exec *imp_exec_create (struct imp_state *imp)
{
    struct imp_exec *exec = calloc (1, sizeof (*exec));
    if (exec) {
        exec->imp = imp;
        exec->sec = sec_init ();
        exec->conf = cf_get_in (imp->conf, "exec");

        if (!(exec->imp_pwd = passwd_from_uid (getuid ())))
            imp_die (1, "exec: failed to find IMP user");
    }
    return exec;
}

static void imp_exec_unwrap (struct imp_exec *exec, const char *J)
{
    int64_t userid;

    if (flux_sign_unwrap (exec->sec,
                          J,
                          &exec->spec,
                          &exec->specsz,
                          &userid,
                          0) < 0)
        imp_die (1, "exec: signature validation failed: %s",
                 flux_security_last_error (exec->sec));

    if (!(exec->user_pwd = passwd_from_uid (userid))) {
        char hostname[1024] = "unknown";
        (void)gethostname (hostname, sizeof (hostname));
        imp_die (1,
                 "exec: userid %d is invalid on %s",
                 (int)userid,
                 hostname);
    }
}

static void imp_exec_init_kv (struct imp_exec *exec, struct kv *kv)
{
    assert (exec != NULL && kv != NULL);

    if (kv_get (kv, "J", KV_STRING, &exec->J) < 0)
        imp_die (1, "exec: Error decoding J");
    if (kv_get (kv, "shell_path", KV_STRING, &exec->shell) < 0)
        imp_die (1, "exec: Failed to get job shell path");

    /*  Split shell argv from struct kv */
    if (!(exec->args = kv_split (kv, "args")))
        imp_die (1, "exec: Failed to get job shell arguments");

    /* Optional device containment — absent means no containment */
    if (device_allow_decode (kv, &exec->da) < 0)
        imp_die (1,
                 "exec: failed to decode device containment policy: %s",
                 strerror (errno));

    imp_exec_unwrap (exec, exec->J);
}

static void imp_exec_init_stream (struct imp_exec *exec, FILE *fp)
{
    struct imp_state *imp;
    json_error_t err;
    json_t *options = NULL;

    assert (exec != NULL && exec->imp != NULL && fp != NULL);

    imp = exec->imp;

    /* shell path and `arg` come from imp->argv */
    if (imp->argc < 4)
        imp_die (1, "exec: missing arguments to exec subcommand");

    exec->shell = imp->argv[2];

    if (!(exec->args = kv_encode_argv ((const char **) &imp->argv[2])))
        imp_die (1, "exec: failed to encode shell arguments");

    /* Get input from JSON on stdin */
    if (!(exec->input = json_loadf (fp, 0, &err))
        || json_unpack_ex (exec->input,
                           &err,
                           0,
                           "{s:s s?o}",
                           "J", &exec->J,
                           "options", &options) < 0)
        imp_die (1, "exec: invalid json input: %s", err.text);

    imp_exec_unwrap (exec, exec->J);

    if (device_allow_from_options (options, &exec->da) < 0)
        imp_die (1,
                 "exec: failed to parse device containment policy: %s",
                 strerror (errno));
}

/*  Environment variables always passed through to the job shell.
 *
 *  These are required by the job shell itself: it exits with an error
 *   without FLUX_URI and FLUX_KVS_NAMESPACE, and reads
 *   FLUX_EXEC_CONSTRAINED_RESOURCES to learn whether the enclosing
 *   instance applied resource constraints.
 *
 *  N.B. these values come from the unprivileged instance, so they are
 *   not trustworthy, merely required. The allowlist bounds what the
 *   instance owner can place in the environment of a shell running as
 *   another user; it does not make these particular values trusted.
 */
static const char *exec_env_default[] = {
    "FLUX_URI",
    "FLUX_KVS_NAMESPACE",
    "FLUX_EXEC_CONSTRAINED_RESOURCES",
};

static bool exec_env_var_allowed (const cf_t *allowed_env, const char *name)
{
    for (size_t i = 0; i < ARRAY_SIZE (exec_env_default); i++) {
        if (strcmp (name, exec_env_default[i]) == 0)
            return true;
    }
    return cf_array_contains_match (allowed_env, name);
}

/*  Replace the inherited environment with one built from the allowlist.
 *
 *  The IMP inherits its environment from the unprivileged instance owner
 *   and passes it to a job shell that runs as a different user. Variables
 *   such as FLUX_CONNECTOR_PATH, which is used as the search path for a
 *   dlopen(3) in the shell, would otherwise let the instance owner run
 *   arbitrary code as the job user.
 */
static void imp_exec_setup_environment (struct imp_exec *exec)
{
    const cf_t *allowed_env = cf_get_in (exec->conf, "allowed-environment");
    struct kv *kv_env;
    char **env;
    char **envp;

    if (!(kv_env = kv_create ()))
        imp_die (1, "exec: failed to create environment");

    /*  Set a default PATH, which is also the search path used by
     *   execvp(3) below. This is set before the allowlist is applied so
     *   that a site may override it, e.g. for a side installation, by
     *   naming PATH in allowed-environment.
     *
     *  N.B. flux-imp run deliberately does not allow this: the command
     *   it executes runs as root, while the job shell started here runs
     *   as the job user.
     */
    if (kv_put (kv_env,
                "PATH",
                KV_STRING,
                "/usr/sbin:/usr/bin:/sbin:/bin") < 0)
        imp_die (1, "exec: failed to put default PATH in environment");

    for (envp = environ; *envp != NULL; envp++) {
        char name[129];
        char *p;
        size_t namelen;

        if (!(p = strchr (*envp, '=')))
            continue;

        /*  Skip environment variables with excessively long names
         */
        if ((namelen = p - *envp) >= sizeof (name))
            continue;
        memcpy (name, *envp, namelen);
        name[namelen] = '\0';

        if (exec_env_var_allowed (allowed_env, name)
            && kv_put (kv_env, name, KV_STRING, p+1) < 0)
            imp_die (1, "exec: failed to set %s in environment", name);
    }

    if (kv_expand_environ (kv_env, &env) < 0)
        imp_die (1, "exec: failed to expand environment");

    environ = env;
    kv_destroy (kv_env);
}

static void __attribute__((noreturn)) imp_exec (struct imp_exec *exec)
{
    char **argv;
    char buf[16];
    int exit_code;

    /* Setup minimal environment */
    imp_exec_setup_environment (exec);

    /*  Tell the job shell the uid that invoked the IMP, i.e. the owner of
     *   the enclosing instance. The shell cannot trust the instance for
     *   this, since the instance may be running as a different user, but
     *   this value is taken from getuid() in the privileged IMP process
     *   and the unprivileged process has no way to influence it.
     *
     *  N.B. this is set after imp_exec_setup_environment() so that it is
     *   not dropped by the rebuild, and with overwrite=1 so that a value
     *   named in allowed-environment cannot mask it.
     */
    if (snprintf (buf,
                  sizeof (buf),
                  "%ju",
                  (uintmax_t) exec->imp_pwd->pw_uid) >= (int) sizeof (buf))
        imp_die (1, "exec: FLUX_IMP_EXEC_USERID too large");
    if (setenv ("FLUX_IMP_EXEC_USERID", buf, 1) < 0)
        imp_die (1, "exec: failed to set FLUX_IMP_EXEC_USERID");

    /* Move to "safe" path (XXX: user's home directory?) */
    if (chdir ("/") < 0)
        imp_die (1, "exec: failed to chdir to /");

    if (kv_expand_argv (exec->args, &argv) < 0)
        imp_die (1, "exec: failed to expand argv");

    execvp (exec->shell, argv);

    if (errno == EPERM || errno == EACCES)
        exit_code = 126;
    else
        exit_code = 127;
    imp_die (exit_code, "%s: %s", exec->shell, strerror (errno));
}

/*  glibc does not provide a keyctl() wrapper. Call the system call
 *   directly rather than linking libkeyutils, as Linux-PAM's pam_keyinit
 *   and systemd also do. This is the only place in the IMP that calls
 *   SYS_keyctl.
 */
static long imp_keyctl (int cmd, unsigned long arg2, unsigned long arg3)
{
    return syscall (SYS_keyctl, cmd, arg2, arg3, 0UL, 0UL);
}

/*  Return the id of the session keyring without creating one, or -1.
 *   Without a session keyring, this is the user session keyring of the
 *   real uid, so only compare ids obtained with the same real uid.
 */
static long session_keyring_id (void)
{
    return imp_keyctl (KEYCTL_GET_KEYRING_ID,
                       (unsigned long) KEY_SPEC_SESSION_KEYRING,
                       0);
}

/*  Create and join a new anonymous session keyring, so the job shell
 *   does not share the session keyring of the IMP caller, which is
 *   inherited across fork(2) and execve(2) (see session-keyring(7)).
 *
 *  ENOSYS means the kernel has no keyring support. EPERM means keyctl(2)
 *   is blocked by a seccomp policy, which the job shell inherits, so it
 *   cannot use keyctl, add_key, or request_key either. Any other error
 *   is fatal.
 */
static void join_new_session_keyring (void)
{
    long id;

    if ((id = imp_keyctl (KEYCTL_JOIN_SESSION_KEYRING, 0, 0)) < 0) {
        if (errno != ENOSYS
            && errno != EPERM)
            imp_die (1,
                     "exec: failed to join session keyring: %s",
                     strerror (errno));
        imp_debug ("exec: join session keyring: %s", strerror (errno));
        return;
    }
    imp_debug ("exec: joined new session keyring %ld", id);
}

int imp_exec_privileged (struct imp_state *imp, struct kv *kv)
{
    int status;
    pid_t child;
    long keyring_id;
    struct imp_exec *exec = imp_exec_create (imp);
    if (!exec)
        imp_die (1, "exec: failed to initialize state");

    if (!imp_exec_user_allowed (exec))
        imp_die (1, "exec: user %s not in allowed-users list",
                    exec->imp_pwd->pw_name);

    /* Init IMP input from kv object */
    imp_exec_init_kv (exec, kv);

    /* Paranoia checks
     */
    if (exec->user_pwd->pw_uid == 0)
        imp_die (1, "exec: switching to user root not supported");
    if (!imp_exec_shell_allowed (exec))
        imp_die (1, "exec: shell not in allowed-shells list");

    /* Ensure child exited with nonzero status */
    if (privsep_wait (imp->ps) < 0)
        exit (1);

    /* Record the session keyring inherited from the IMP caller, so the
     * child can tell whether the PAM stack replaced it.
     */
    keyring_id = session_keyring_id ();

    /* Call privileged IMP plugins/containment */
    if (imp_supports_pam (exec)) {
#if HAVE_PAM
        if (pam_setup (exec->user_pwd->pw_name) < 0)
            imp_die (1, "exec: PAM stack failure");
#else
        imp_die (1,
                 "exec: pam-support=true, but IMP was built without "
                 "--enable-pam");
#endif /* HAVE_PAM */
    }

    /* Apply BPF device containment policy to job cgroup */
    if (cgroup_device_apply (imp->cgroup, exec->da) < 0)
        imp_die (1,
                 "exec: failed to apply device containment policy: %s",
                 strerror (errno));

    /* Block signals so parent IMP isn't unduly terminated */
    imp_sigblock_all ();

    if ((child = fork ()) < 0)
        imp_die (1, "exec: fork: %s", strerror (errno));

    imp_set_signal_child (child);

    if (child == 0) {
        long id;
        bool keep_keyring;

        /* unblock all signals */
        imp_sigunblock_all ();

        /* Keep the session keyring if the PAM stack replaced it, e.g.
         * with pam_keyinit(8). Check before the uid switch, since the
         * id may depend on the real uid.
         */
        id = session_keyring_id ();
        keep_keyring = keyring_id >= 0
                       && id >= 0
                       && id != keyring_id;

        /* Irreversibly switch to user */
        imp_switch_user (exec->user_pwd->pw_uid);

        /* Join a new session keyring after the uid switch, so that it
         * is owned by the job user.
         */
        if (keep_keyring)
            imp_debug ("exec: keeping session keyring from PAM");
        else
            join_new_session_keyring ();

        /* execute shell (NORETURN) */
        imp_exec (exec);
    }

    int rc = sd_notify (0, "READY=1");
    if (rc < 0)
        imp_warn ("sd_notify READY=1 failed: %s", strerror (-rc));
    sd_notify (0, "STATUS=IMP is monitoring child and forwarding signals");

    /* Ensure common signals received by this IMP are forwarded to
     *  the child process
     */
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

    if (cgroup_wait_for_empty (exec->imp->cgroup) < 0)
        imp_warn ("error waiting for processes in job cgroup");

    sd_notify (0, "STATUS=cgroup is now empty, exiting");

#if HAVE_PAM
    /* Call privileged IMP plugins/containment finalization. Helpers run
     * by PAM inherit the signal mask, so unblock forwarded signals first.
     */
    if (imp_supports_pam (exec)) {
        imp_sigunblock_forwarded ();
        pam_finish ();
    }
#endif /* HAVE_PAM */

    /* Exit with status of the child process */
    if (WIFEXITED (status))
        exit (WEXITSTATUS (status));
    else if (WIFSIGNALED (status))
        imp_raise (WTERMSIG (status));
    else
        exit (1);

    return (-1);
}

/* Put all data from imp_exec into kv struct `kv`
 */
static void imp_exec_put_kv (struct imp_exec *exec,
                                   struct kv *kv)
{
    if (kv_put (kv, "J", KV_STRING, exec->J) < 0)
        imp_die (1, "exec: Error decoding J");
    if (kv_put (kv, "shell_path", KV_STRING, exec->shell) < 0)
        imp_die (1, "exec: Failed to get job shell path");
    if (kv_join (kv, exec->args, "args") < 0)
        imp_die (1, "exec: Failed to set job shell arguments");
    if (exec->da && device_allow_encode (exec->da, kv) < 0)
        imp_die (1,
                 "exec: failed to encode device policy: %s",
                 strerror (errno));
}

/*  Read IMP input using a helper process
 */
static void imp_exec_init_helper (struct imp_exec *exec,
                                  char *helper)
{
        int status;
        struct safe_popen *sp;

        if (!(sp = safe_popen (helper)))
            imp_die (1, "exec: failed to invoke helper: %s", helper);

        imp_exec_init_stream (exec, safe_popen_fp (sp));

        if (safe_popen_wait (sp, &status) < 0
            || status != 0)
            imp_die (1, "exec: helper %s failed with status=0x%04x",
                     helper,
                     status);

        safe_popen_destroy (sp);
}

int imp_exec_unprivileged (struct imp_state *imp, struct kv *kv)
{
    char *helper;
    struct imp_exec *exec = imp_exec_create (imp);
    if (!exec)
        imp_die (1, "exec: initialization failure");

    if (!imp_exec_user_allowed (exec))
        imp_die (1, "exec: user %s not in allowed-users list",
                    exec->imp_pwd->pw_name);

    if ((helper = getenv ("FLUX_IMP_EXEC_HELPER"))) {
        if (strlen (helper) == 0)
            imp_die (1, "exec: FLUX_IMP_EXEC_HELPER is empty");
        /* Read input from helper command */
        imp_exec_init_helper (exec, helper);
    }
    else {
        /* Read input from stdin, cmdline: */
        imp_exec_init_stream (exec, stdin);
    }

    /* XXX; Parse jobspec if necessary, disabled for now: */
    //if (!(jobspec = json_loads (spec, 0, &err)))
    //   imp_die (1, "exec: failed to parse jobspec: %s", err.text);

    if (imp->ps) {
        if (!imp_exec_shell_allowed (exec))
            imp_die (1, "exec: shell not in allowed-shells");

        /* In privsep mode, write kv to privileged parent and exit */
        imp_exec_put_kv (exec, kv);

        if (privsep_write_kv (imp->ps, kv) < 0)
            imp_die (1, "exec: failed to communicate with privsep parent");
        imp_exec_destroy (exec);
        exit (0);
    }

    if (!imp_exec_unprivileged_allowed (exec))
        imp_die (1, "exec: IMP not installed setuid, operation disabled.");

    /* Unprivileged exec allowed. Issue warning and process input for
     *  testing purposes.
     */
    imp_warn ("Running without privilege, userid switching not available");

    imp_exec (exec);

    /* imp_exec() does not return */
    return -1;
}

/* vi: ts=4 sw=4 expandtab
 */
