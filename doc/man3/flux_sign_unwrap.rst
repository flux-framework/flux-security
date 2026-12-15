===================
flux_sign_unwrap(3)
===================


SYNOPSIS
========

::

   #include <flux/security/sign.h>

   enum {
       FLUX_SIGN_NOVERIFY = 1,
       FLUX_SIGN_CLASS_MESSAGE = 2,
       FLUX_SIGN_CLASS_BROADCAST = 4,
   };


   int flux_sign_unwrap (flux_security_t *ctx,
                         const char *input,
                         const void **buf,
                         int *len,
                         int64_t *userid,
                         int flags);

   int flux_sign_unwrap_anymech (flux_security_t *ctx,
                                 const char *input,
                                 const void **buf,
                                 int *len,
                                 const char **mech_type,
                                 int64_t *userid,
                                 int flags);


DESCRIPTION
===========

``flux_sign_unwrap()`` verifies the signature of a credential *input*, which
was produced by :man3:`flux_sign_wrap`.  If successful, the payload is
assigned to *buf*, the payload length is assigned to *len*, the signing user
is assigned to *userid*, and the signing mechanism is assigned to *mech_type*.
*flags* may be zero or a bitmask of the following values:

FLUX_SIGN_NOVERIFY
   Allow the function to return success and assign output parameters even if
   the signature verification fails.

FLUX_SIGN_CLASS_MESSAGE
   Expect a *message* class signature instead of a *jobspec* class
   signature.

FLUX_SIGN_CLASS_BROADCAST
   Expect a *broadcast* class signature instead of a *jobspec* class
   signature.

The RFC 39 class of *input* must match the expected class, even if
FLUX_SIGN_NOVERIFY is set.  A *jobspec* class signature is expected unless
FLUX_SIGN_CLASS_MESSAGE or FLUX_SIGN_CLASS_BROADCAST is set.  At most one
class flag may be set.  When verifying a *message* class signature, the
``munge`` mechanism rejects an expired or replayed credential and does not
apply the configured ``max-ttl``, so the lifetime of the signature is that of
the MUNGE credential, and MUNGE rejects a second verification on the same
host while munged is running.  When verifying a *broadcast* class signature,
the ``munge`` mechanism rejects an expired credential, accepts a replayed
credential, and does not apply the configured ``max-ttl``.  The ``curve``
mechanism rejects *message* and *broadcast* class signatures.

Assignment of any of the output parameters may be suppressed by passing in
a NULL value.

``flux_sign_unwrap_anymech()`` is identical to ``flux_sign_unwrap()``, except
that signature verification can succeed even if the mechanism is not one of
the allowed types defined by :man5:`flux-config-security-sign`.


RETURN VALUE
============

``flux_sign_unwrap()`` and ``flux_sign_unwrap_anymech()`` return 0 on success,
or -1 on failure with errno set.  In addition, a human readable error string
may be retrieved using :man3:`flux_security_last_error`.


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

:man3:`flux_security_create`, :man3:`flux_security_wrap`,
:man3:`flux_security_last_error`, :man5:`flux-config-security-sign`
