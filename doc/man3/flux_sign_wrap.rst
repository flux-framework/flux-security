=================
flux_sign_wrap(3)
=================


SYNOPSIS
========

::

   #include <flux/security/sign.h>

   const char *flux_sign_wrap (flux_security_t *ctx,
                               const void *buf,
                               int len,
                               const char *mech_type,
                               int flags);

   const char *flux_sign_wrap_as (flux_security_t *ctx,
                                  int64_t userid,
                                  const void *buf,
                                  int len,
                                  const char *mech_type,
                                  int flags);


DESCRIPTION
===========

``flux_sign_wrap()`` wraps a payload defined by *buf* and *len* in a credential
suitable for unwrapping with :man3:`flux_sign_unwrap`.  The signing user is
taken to be the userid returned by :linux:man2:`getuid`.  *ctx* is a Flux
security context from :man3:`flux_security_create`.  *mech_type* selects the
signing mechanism, and may be set to NULL to select the default defined
by :man5:`flux-config-security-sign`.  The function returns a NULL terminated
credential string that remains valid until ``flux_sign_wrap()`` is called
again.  The caller should not attempt to free the credential.

*flags* selects the RFC 39 signature class.  It may be zero to create a
*jobspec* class signature, or one of the following values:

FLUX_SIGN_CLASS_MESSAGE
   Create a *message* class signature, for signing messages of the Flux
   message protocol (RFC 53).  It must be verified by
   :man3:`flux_sign_unwrap` with the same flag.  With the ``munge``
   mechanism, its lifetime is the MUNGE default credential time-to-live, and
   MUNGE rejects a second verification on the same host while munged is
   running.  The ``curve`` mechanism does not support this class.  The
   ``none`` mechanism supports it, but provides none of its properties.

FLUX_SIGN_CLASS_BROADCAST
   Create a *broadcast* class signature, for data that many receivers verify.
   It must be verified by :man3:`flux_sign_unwrap` with the same flag.  With
   the ``munge`` mechanism, its lifetime is the MUNGE default credential
   time-to-live, and it may be verified more than once on the same host.  The
   ``curve`` mechanism does not support this class.  The ``none`` mechanism
   supports it, but provides none of its properties.

A jobspec class signature is encoded so that versions of
:man3:`flux_sign_unwrap` that predate signature classes can verify it.

``flux_sign_wrap_as()`` is identical to ``flux_sign_wrap()``, except the
signing user may be explicitly specified with the *userid* parameter.


RETURN VALUE
============

``flux_sign_wrap()`` and ``flux_sign_wrap_as()`` return a NULL terminated
credential on success, or NULL on failure with errno set.  In addition, a human
readable error string may be retrieved using :man3:`flux_security_last_error`.


ERRORS
======

EINVAL
   Some arguments were invalid.

ENOMEM
   Out of memory.


RESOURCES
=========

Flux: http://flux-framework.org

RFC 15: Independent Minister of Privilege for Flux: The Security IMP: https://flux-framework.readthedocs.io/projects/flux-rfc/en/latest/spec_15.html

RFC 39: Flux Security Signature: https://flux-framework.readthedocs.io/projects/flux-rfc/en/latest/spec_39.html


SEE ALSO
========

:man3:`flux_security_create`, :man3:`flux_security_unwrap`,
:man3:`flux_security_last_error`, :man5:`flux-config-security-sign`
