===========================
flux-config-security-imp(5)
===========================


DESCRIPTION
===========

The Flux Independent Minister of Privilege (IMP or :man8:`flux-imp`) is
a setuid helper used by multi-user Flux instances to launch, monitor,
and control processes running as users other than the instance owner.
By default, the IMP is installed in a safe mode where it does not implement
any of this functionality. In order to enable a multi-user system instance,
the IMP requires some basic configuration.

At startup, the IMP reads its configuration from a compiled in
:linux:man7:`glob` pattern ``${sysconfdir}/flux/imp/conf.d/*.toml``.
The configuration files in this directory are security sensitive. On
startup, the IMP checks each file and every directory in its path, from
``/`` down, and emits an error if it finds any of these issues:

- The file or a directory is not owned by ``root``.

- The file is writable by group or other users.

- A directory is writable by group or other users, and does not have the
  sticky bit set.

- The directory that contains the file is writable by group or other
  users, even with the sticky bit set.

- The file is a symbolic link.

- A symbolic link to a directory is not owned by ``root``.

When the IMP is installed setuid, group write is not allowed, even for
group ``root``. When the IMP runs under :linux:man8:`sudo` (see
``allow-sudo``), the configuration is read before the IMP simulates a
setuid installation, so write by group ``root`` is allowed.

For basic IMP functionality, at least one user must be allowed to use
the ``flux-imp exec`` command (see ``exec.allowed-users``), and the
IMP has to be configured with at least one allowed job shell (see
``exec.allowed-shells``).

The full list of supported tables and keys in the IMP configuration are
detailed below.

KEYS
====

The following are keys in the ``[exec]`` table, required for configuring
``flux-imp exec`` support:

exec.allowed-users
   An array of users allowed to utilize the IMP ``exec`` functionality.
   This is required for multi-user Flux instance support.

exec.allowed-shells
   An array of absolute paths to job shells which the IMP will execute on
   behalf of an instance owner as the guest user in a multi-user instance.
   Typically, only the system-installed job shell should be listed here,
   but multiple shells are supported in the event that an experimental
   job shell or multiple Flux versions need to be supported.

exec.allow-unprivileged-exec
   A boolean value which, if true, tells the IMP to fall back to
   execution of the job shell as the instance owner when the IMP is not
   installed setuid. This is disabled by default and should only be used
   for testing.  If set in a real system instance, this would allow users
   to execute arbitrary commands as the Flux system instance owner userid
   (e.g. ``flux``)

exec.allowed-environment
   An array of environment variables or :linux:man7:`glob` patterns of
   environment variables which will be passed through to the job shell,
   in addition to the defaults described below.

   The job shell does not inherit the environment of the IMP. Instead,
   the environment is built from an allowlist consisting of ``PATH``,
   set to ``/usr/sbin:/usr/bin:/sbin:/bin``, and the variables required
   by the job shell itself: ``FLUX_URI``, ``FLUX_KVS_NAMESPACE``, and
   ``FLUX_EXEC_CONSTRAINED_RESOURCES``.

   These defaults are sufficient for the job shell provided with Flux,
   so this key should normally be left unset. Set it only when a site
   shell plugin requires an additional variable, and name that variable
   explicitly.

   ``PATH`` is set before the allowlist is applied, so a site that needs
   a different search path, for example a side installation of Flux, may
   override the default by naming ``PATH`` here.  Note that a pattern
   broad enough to match ``PATH`` has the same effect.

   .. warning::
      The IMP inherits its environment from the unprivileged instance
      owner and passes it to a job shell that runs as a different user.
      Avoid glob patterns.  A pattern such as ``FLUX_*`` would restore
      variables such as :envvar:`FLUX_CONNECTOR_PATH`, which is used as
      the search path for a :linux:man3:`dlopen` in the job shell, and
      the ``FLUX_*_PREPEND`` variables, which alter where
      :core:man1:`flux` finds commands and modules.  Either lets the
      instance owner run arbitrary code as the job user.  Patterns are
      matched with :linux:man3:`fnmatch` with no flags, so ``*`` also
      matches characters such as ``/`` and ``=``.

exec.pam-support
   A boolean value which, if true, enables PAM support for the IMP exec
   subcommand, allowing a ``flux`` PAM stack to be executed for multi
   user jobs. If enabled, the ``flux`` PAM stack must exist and have
   at least one ``auth`` and one ``session`` module configured, e.g.::

     auth    required pam_localuser.so
     session required pam_limits.so

   This option requires that the flux-security project was built with
   ``--enable-pam``.

The following keys in the ``[run]`` table configure ``flux-imp run``
support, which is used to configure the ``flux-imp run`` command, which
is used to allow the Flux system instance user to execute a prolog,
epilog or other script with elevated privileges:

[run]
   The run table consists of a dictionary of tables, each of which
   configures a new ``flux-imp run`` command. In the common case the
   sub-tables might be ``[run.prolog]`` and ``[run.epilog]``, but arbitrary
   commands can also be placed here, for example if a node health check
   script or other command needs to be run with privileges.

Each sub-table under ``[run]`` further supports the following keys:

run.<name>.path
   The absolute executable path to invoke for ``flux-imp run <name>``.
   The file and the directories in its path must pass the same checks as
   the configuration files in a setuid installation.

run.<name>.allowed-users
   An array of users allowed to invoke command ``<name>``.

run.<name>.allowed-environment
   An array of environment variables or :linux:man7:`glob` patterns of
   environment variables which will be passed through to the executed
   command. By default, only ``FLUX_JOB_ID``, ``FLUX_JOB_USERID``, and
   ``FLUX_JOB_RANKS`` will be passed to the executed command.

   The defaults are sufficient for the prolog, epilog, and housekeeping
   commands provided with Flux, so this key should normally be left unset.
   Set it only when a site command requires an additional variable, and
   name that variable explicitly.

   .. warning::
      Every variable allowed here is supplied by an unprivileged process
      and is placed in the environment of a command that runs as root.
      Avoid glob patterns.  A pattern such as ``FLUX_*`` matches variables
      that alter the behavior of :core:man1:`flux` itself, such as
      :envvar:`FLUX_URI` and :envvar:`FLUX_EXEC_PATH_PREPEND`, and allows
      an unprivileged instance owner to redirect what the root command
      runs.  Patterns are matched with :linux:man3:`fnmatch` with no
      flags, so ``*`` also matches characters such as ``/`` and ``=``.

The following top-level keys are also supported:

allow-sudo
   Set to true if the IMP should simulate a setuid installation when run
   under :linux:man8:`sudo`. This option is only useful for testing.

log-level
   Set the logging verbosity to ``warning``, ``info`` (default), or
   ``debug``. Setting ``debug`` enables diagnostic messages useful for
   testing and troubleshooting. This option should not be set in
   production.

EXAMPLE
=======

::

   [exec]
   allowed-users = [ "flux" ]
   allowed-shells = [ "/usr/libexec/flux/flux-shell" ]

   [run.prolog]
   allowed-users = [ "flux" ]
   path = "/etc/flux/system/prolog"

   [run.epilog]
   allowed-users = [ "flux" ]
   path = "/etc/flux/system/epilog"


RESOURCES
=========

Flux: http://flux-framework.org

RFC 15: Independent Minister of Privilege for Flux: The Security IMP: https://flux-framework.readthedocs.io/projects/flux-rfc/en/latest/spec_15.html


SEE ALSO
========

:man5:`flux-config-security`, :core:man5:`flux-config`, :man8:`flux-imp`
