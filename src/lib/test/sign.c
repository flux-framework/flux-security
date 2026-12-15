/************************************************************\
 * Copyright 2017 Lawrence Livermore National Security, LLC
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
#include <errno.h>
#include <string.h>
#include <sys/param.h>
#include <sodium.h>

#include "src/libtap/tap.h"
#include "src/libutil/kv.h"
#include "src/libutil/macros.h"

#include "src/lib/sign.h"

const char *conf = \
"[sign]\n" \
"max-ttl = 30\n" \
"default-type = \"none\"\n" \
"allowed-types = [ \"none\" ]\n";

const char *badconf_neg_ttl = \
"[sign]\n" \
"max-ttl = -1\n" \
"default-type = \"none\"\n" \
"allowed-types = [ \"none\" ]\n";

const char *badconf_missing_sign = "";

const char *badconf_missing_default_type = \
"[sign]\n" \
"max-ttl = 31\n" \
"allowed-types = [ \"none\" ]\n";

const char *badconf_unknown_default_type = \
"[sign]\n" \
"max-ttl = 32\n" \
"default-type = \"foo\"\n" \
"allowed-types = [ \"none\" ]\n";

const char *badconf_missing_allowed_types = \
"[sign]\n" \
"max-ttl = 30\n" \
"default-type = \"none\"\n";

const char *badconf_empty_allowed_types = \
"[sign]\n" \
"max-ttl = 30\n" \
"default-type = \"none\"\n" \
"allowed-types = [ ]\n";

const char *badconf_unknown_allowed_types = \
"[sign]\n" \
"max-ttl = 30\n" \
"default-type = \"none\"\n" \
"allowed-types = [ \"foo\" ]\n";

const char *badconf_nonstring_allowed_types = \
"[sign]\n" \
"max-ttl = 30\n" \
"default-type = \"none\"\n" \
"allowed-types = [ 1 ]\n";


static char tmpdir[PATH_MAX + 1];
static char cfpath[PATH_MAX + 1];

void cfpath_init (void)
{
    const char *t = getenv ("TMPDIR");
    int n;

    n = sizeof (tmpdir);
    if (snprintf (tmpdir, n, "%s/sign-XXXXXX", t ? t : "/tmp") >= n)
        BAIL_OUT ("tmpdir buffer overflow");
    if (!mkdtemp (tmpdir))
        BAIL_OUT ("mkdtemp: %s", strerror (errno));
    n = sizeof (cfpath);
    if (snprintf (cfpath, n, "%s/conf.toml", tmpdir) >= n)
        BAIL_OUT ("cfpath buffer overflow");
}

void cfpath_fini (void)
{
    (void)unlink (cfpath);
    if (rmdir (tmpdir) < 0)
        BAIL_OUT ("rmdir %s: %s", tmpdir, strerror (errno));
}

flux_security_t *context_init (const char *config_buf)
{
    FILE *f;
    int n;
    char pattern[PATH_MAX + 1];
    flux_security_t *ctx;
    size_t len = strlen (config_buf);

    if (!(f = fopen (cfpath, "w")))
        BAIL_OUT ("fopen %s: %s", cfpath, strerror (errno));
    if (fwrite (config_buf, 1, len, f) != len)
        BAIL_OUT ("fwrite failed");
    if (fclose (f) != 0)
        BAIL_OUT ("fclose failed");

    if (!(ctx = flux_security_create (0)))
        BAIL_OUT ("flux_security_create failed");
    n = sizeof (pattern);
    if (snprintf (pattern, n, "%s/*.toml", tmpdir) >= n)
        BAIL_OUT ("pattern buffer overflow");
    if (flux_security_configure (ctx, pattern) < 0)
        BAIL_OUT ("config error: %s", flux_security_last_error (ctx));

    return ctx;
}

void test_config (void)
{
    flux_security_t *ctx;

    if (!(ctx = context_init (badconf_neg_ttl)))
        BAIL_OUT ("failed to set up test config");
    errno = 0;
    ok (flux_sign_wrap (ctx, "foo", 3, NULL, 0) == NULL && errno == EINVAL,
        "flux_sign_wrap with neg max-ttl config fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    flux_security_destroy (ctx);

    if (!(ctx = context_init (badconf_missing_sign)))
        BAIL_OUT ("failed to set up test config");
    errno = 0;
    ok (flux_sign_wrap (ctx, "foo", 3, NULL, 0) == NULL && errno == ENOENT,
        "flux_sign_wrap with missing [sign] config fails with ENOENT");
    diag ("%s", flux_security_last_error (ctx));
    flux_security_destroy (ctx);

    if (!(ctx = context_init (badconf_missing_default_type)))
        BAIL_OUT ("failed to set up test config");
    errno = 0;
    ok (flux_sign_wrap (ctx, "foo", 3, NULL, 0) == NULL && errno == EINVAL,
        "flux_sign_wrap with missing default-type config fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    flux_security_destroy (ctx);

    if (!(ctx = context_init (badconf_unknown_default_type)))
        BAIL_OUT ("failed to set up test config");
    errno = 0;
    ok (flux_sign_wrap (ctx, "foo", 3, NULL, 0) == NULL && errno == EINVAL,
        "flux_sign_wrap with unknown default-type config fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    flux_security_destroy (ctx);

    if (!(ctx = context_init (badconf_missing_allowed_types)))
        BAIL_OUT ("failed to set up test config");
    errno = 0;
    ok (flux_sign_wrap (ctx, "foo", 3, NULL, 0) == NULL && errno == EINVAL,
        "flux_sign_wrap with missing allowed-types config fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    flux_security_destroy (ctx);

    if (!(ctx = context_init (badconf_empty_allowed_types)))
        BAIL_OUT ("failed to set up test config");
    errno = 0;
    ok (flux_sign_wrap (ctx, "foo", 3, NULL, 0) == NULL && errno == EINVAL,
        "flux_sign_wrap with empty allowed-types config fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    flux_security_destroy (ctx);

    if (!(ctx = context_init (badconf_unknown_allowed_types)))
        BAIL_OUT ("failed to set up test config");
    errno = 0;
    ok (flux_sign_wrap (ctx, "foo", 3, NULL, 0) == NULL && errno == EINVAL,
        "flux_sign_wrap with unknown allowed-types config fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    flux_security_destroy (ctx);

    if (!(ctx = context_init (badconf_nonstring_allowed_types)))
        BAIL_OUT ("failed to set up test config");
    errno = 0;
    ok (flux_sign_wrap (ctx, "foo", 3, NULL, 0) == NULL && errno == EINVAL,
        "flux_sign_wrap with nonstring allowed-types config fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    flux_security_destroy (ctx);
}

void test_basic (flux_security_t *ctx)
{
    const char *inmsg = "hello world";
    int inmsgsz = sizeof (inmsg);
    const char *outmsg;
    int outmsgsz;
    const char *s;
    int64_t userid;

    /* Sign
     */
    s = flux_sign_wrap (ctx, inmsg, inmsgsz, NULL, 0);
    ok (s != NULL,
        "flux_sign_wrap works");
    diag ("%s", s);

    /* Unwrap + verify
     */
    outmsgsz = 0;
    outmsg = NULL;
    ok (flux_sign_unwrap (ctx, s, (const void **)&outmsg,
                                                 &outmsgsz, &userid, 0) == 0,
        "flux_sign_unwrap works");
    ok (outmsgsz == inmsgsz,
        "unwrapped size matches wrapped size");
    ok (outmsg != NULL && memcmp (outmsg, inmsg, inmsgsz) == 0,
        "unwrapped message matches wrapped message");

    /* Unwrap without verify
     */
    outmsgsz = 0;
    outmsg = NULL;
    ok (flux_sign_unwrap (ctx, s, (const void **)&outmsg,
                                   &outmsgsz, &userid, FLUX_SIGN_NOVERIFY) == 0,
        "flux_sign_unwrap NOVERIFY works");
    ok (outmsgsz == inmsgsz,
        "unwrapped size matches wrapped size");
    ok (outmsg != NULL && memcmp (outmsg, inmsg, inmsgsz) == 0,
        "unwrapped message matches wrapped message");

    /* Sign/verify zero-length payload
     */
    s = flux_sign_wrap (ctx, NULL, 0, NULL, 0);
    ok (s != NULL,
        "flux_sign_wrap payload=NULL works");
    diag ("%s", s);
    ok (flux_sign_unwrap (ctx, s, (const void **)&outmsg,
                                   &outmsgsz, NULL, 0) == 0,
        "flux_sign_unwrap works on empty payload");
    ok (outmsg == NULL,
        "returned payload=NULL");
    ok (outmsgsz == 0,
        "returned payloadsz=NULL");

    /* Sign-as
     */
    s = flux_sign_wrap_as (ctx, 42, inmsg, inmsgsz, NULL, 0);
    ok (s != NULL,
        "flux_sign_wrap_as works");
    diag ("%s", s);

    /* Unwrap no verify
     */
    outmsgsz = 0;
    outmsg = NULL;
    ok (flux_sign_unwrap (ctx, s, (const void **)&outmsg,
                          &outmsgsz, &userid, FLUX_SIGN_NOVERIFY) == 0,
        "flux_sign_unwrap NOVERIFY works with flux_sign_wrap_as()");
    ok (outmsgsz == inmsgsz,
        "unwrapped size matches wrapped size");
    ok (outmsg != NULL && memcmp (outmsg, inmsg, inmsgsz) == 0,
        "unwrapped message matches wrapped message");
    ok (userid == 42,
        "userid matches argument to flux_sign_wrap_as()");

    ok (flux_sign_unwrap (ctx, s, (const void **)&outmsg,
                          &outmsgsz, &userid, 0) < 0,
        "flux_sign_unwrap VERIFY fails with flux_sign_wrap_as()");
    diag ("%s", flux_security_last_error (ctx));
}

void test_mechselect (flux_security_t *ctx)
{
    const char *inmsg = "hello world";
    int inmsgsz = sizeof (inmsg);
    const char *outmsg;
    int outmsgsz;
    const char *s;
    int64_t userid;
    const char *mech;

    /* Sign with "none" mech
     */
    s = flux_sign_wrap (ctx, inmsg, inmsgsz, "none", 0);
    ok (s != NULL,
        "flux_sign_wrap mech=none works");
    diag ("%s", s);

    /* Unwrap + verify
     */
    outmsgsz = 0;
    outmsg = NULL;
    mech = NULL;
    ok (flux_sign_unwrap_anymech (ctx, s, (const void **)&outmsg,
                                  &outmsgsz, &mech, &userid, 0) == 0,
        "flux_sign_unwrap_anymech works");
    ok (outmsgsz == inmsgsz,
        "unwrapped size matches wrapped size");
    ok (outmsg != NULL && memcmp (outmsg, inmsg, inmsgsz) == 0,
        "unwrapped message matches wrapped message");
    ok (mech != NULL && !strcmp (mech, "none"),
        "mech=none");

    /* Sign with unknown mech
     */
    errno = EINVAL;
    s = flux_sign_wrap (ctx, inmsg, inmsgsz, "unknown", 0);
    ok (s == NULL && errno == EINVAL,
        "flux_sign_wrap mech=unknown fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
}

/* Construct a HEADER for testing
 */
char *make_header (int64_t version, const char *mechanism, int64_t userid)
{
    struct kv *header;
    const char *src;
    int srclen;
    char *dst;
    int dstlen;

    if (!(header = kv_create ()))
        BAIL_OUT ("kv_create: %s", strerror (errno));
    if (version != -1) {
        if (kv_put (header, "version", KV_INT64, version) < 0)
            BAIL_OUT ("kv_put version: %s", strerror (errno));
    }
    if (userid != -1) {
        if (kv_put (header, "userid", KV_INT64, userid) < 0)
            BAIL_OUT ("kv_put userid: %s", strerror (errno));
    }
    if (mechanism) {
        if (kv_put (header, "mechanism", KV_STRING, mechanism) < 0)
            BAIL_OUT ("kv_put mechanism: %s", strerror (errno));
    }
    if (kv_encode (header, &src, &srclen) < 0)
       BAIL_OUT ("kv_encode: %s", strerror (errno));

    dstlen = sodium_base64_ENCODED_LEN (srclen,
                                        sodium_base64_VARIANT_ORIGINAL);
    if (!(dst = malloc (dstlen)))
        BAIL_OUT ("malloc failed");
    sodium_bin2base64 (dst, dstlen, (const unsigned char *)src, srclen,
                       sodium_base64_VARIANT_ORIGINAL);
    kv_destroy (header);
    return dst;
}

/* N.B. "aGk=" is base64 for "hi" */

void test_badheader (flux_security_t *ctx)
{
    char *header;
    char input[2048];

    errno = 0;
    ok (flux_sign_unwrap (ctx, "&&.aGkK.none", NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap fails on not-base64 HEADER with EINVAL");
    diag ("%s", flux_security_last_error (ctx));

    errno = 0;
    ok (flux_sign_unwrap (ctx, ".aGkK.none", NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap fails on empty HEADER with EINVAL");
    diag ("%s", flux_security_last_error (ctx));

    errno = 0;
    ok (flux_sign_unwrap (ctx, "aGkK.none", NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap fails on missing HEADER delim with EINVAL");
    diag ("%s", flux_security_last_error (ctx));

    errno = 0;
    ok (flux_sign_unwrap (ctx, "aGkK.none", NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap fails on missing HEADER delim with EINVAL");
    diag ("%s", flux_security_last_error (ctx));

    /* Test that we can make a working header
     */
    header = make_header (1, "none", getuid ());
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) == 0,
        "flux_sign_unwrap works on test-constructed header");
    free (header);

    header = make_header (-1, "none", getuid ());
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap version=missing fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    free (header);

    header = make_header (42, "none", getuid ());
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap version=wrong fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    free (header);

    header = make_header (1, NULL, getuid ());
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap mech=missing fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    free (header);

    header = make_header (1, "foo", getuid ());
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap mech=unknown fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    free (header);

    header = make_header (1, "none", -1);
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap userid=missing fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    free (header);

    header = make_header (1, "none", getuid () + 1);
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap userid=real+1 fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    free (header);
}

void test_badpayload (flux_security_t *ctx)
{
    char *header;
    char input[2048];

    header = make_header (1, "none", getuid ()); // good

    snprintf (input, sizeof (input), "%s.&&.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap fails on not-base64 PAYLOAD with EINVAL");
    diag ("%s", flux_security_last_error (ctx));

    snprintf (input, sizeof (input), "%s", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap fails on no delims with EINVAL");
    diag ("%s", flux_security_last_error (ctx));

    snprintf (input, sizeof (input), "%s.", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap fails on missing PAYLOAD.SIG with EINVAL");
    diag ("%s", flux_security_last_error (ctx));

    /* Test empty payload section (double dots) - regression test for
     * fuzzer-found bug where empty base64 section caused NULL pointer
     * to be passed to sodium_base642bin()
     */
    snprintf (input, sizeof (input), "%s..none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) == 0,
        "flux_sign_unwrap succeeds on empty PAYLOAD section (..none)");
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, FLUX_SIGN_NOVERIFY) == 0,
        "flux_sign_unwrap NOVERIFY succeeds on empty PAYLOAD section");

    free (header);
}

void test_badsignature (flux_security_t *ctx)
{
    char *header;
    char input[2048];

    header = make_header (1, "none", getuid ()); // good

    snprintf (input, sizeof (input), "%s.aGkK", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap fails on missing SIGNATURE delim with EINVAL");
    diag ("%s", flux_security_last_error (ctx));

    snprintf (input, sizeof (input), "%s.aGkK.", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap fails on missing SIGNATURE with EINVAL");
    diag ("%s", flux_security_last_error (ctx));

    snprintf (input, sizeof (input), "%s.aGkK.foo", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap fails on incorrect SIGNATURE with EINVAL");
    diag ("%s", flux_security_last_error (ctx));

    free (header);
}

void test_corner (flux_security_t *ctx)
{
    const char *s;
    char *cpy;

    /* Sign something and strdup - to be used as valid input
     */
    if (!(s = flux_sign_wrap (ctx, "foo", 3, NULL, 0)))
        BAIL_OUT ("flux_sign_wrap: %s", flux_security_last_error (ctx));
    if (!(cpy = strdup (s)))
        BAIL_OUT ("strdup failed");

    errno = 0;
    ok (flux_sign_wrap (NULL, "foo", 3, NULL, 0) == NULL && errno == EINVAL,
        "flux_sign_wrap ctx=NULL fails with EINVAL");
    errno = 0;
    ok (flux_sign_wrap (ctx, "foo", 3, NULL, 0xff) == NULL && errno == EINVAL,
        "flux_sign_wrap flags=0xff fails with EINVAL");
    errno = 0;
    ok (flux_sign_wrap (ctx, NULL, 3, NULL, 0) == NULL && errno == EINVAL,
        "flux_sign_wrap pay=NULL paysz > 0 fails with EINVAL");

    errno = 0;
    ok (flux_sign_unwrap (NULL, cpy, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap ctx=NULL fails with EINVAL");
    errno = 0;
    ok (flux_sign_unwrap (ctx, NULL, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap input=NULL fails with EINVAL");
    errno = 0;
    ok (flux_sign_unwrap (ctx, cpy, NULL, NULL, NULL, 0xff) < 0
        && errno == EINVAL,
        "flux_sign_unwrap flags=0xff fails with EINVAL");

    errno = 0;
    ok (flux_sign_wrap_as (ctx, -1, "foo", 3, NULL, 0) == NULL
        && errno == EINVAL,
        "flux_sign_unwrap_as userid=-1 fails with EINVAL");

    free (cpy);
}

/* Like make_header() but always adds a class key.  If 'class' is NULL,
 * the class key is added with an integer value instead of a string.
 */
char *make_class_header (int64_t version, const char *class)
{
    struct kv *header;
    const char *src;
    int srclen;
    char *dst;
    int dstlen;
    int rc;

    if (!(header = kv_create ()))
        BAIL_OUT ("kv_create: %s", strerror (errno));
    if (class)
        rc = kv_put (header, "class", KV_STRING, class);
    else
        rc = kv_put (header, "class", KV_INT64, (int64_t)42);
    if (rc < 0
        || kv_put (header, "version", KV_INT64, version) < 0
        || kv_put (header, "userid", KV_INT64, (int64_t)getuid ()) < 0
        || kv_put (header, "mechanism", KV_STRING, "none") < 0)
        BAIL_OUT ("kv_put: %s", strerror (errno));
    if (kv_encode (header, &src, &srclen) < 0)
       BAIL_OUT ("kv_encode: %s", strerror (errno));
    dstlen = sodium_base64_ENCODED_LEN (srclen,
                                        sodium_base64_VARIANT_ORIGINAL);
    if (!(dst = malloc (dstlen)))
        BAIL_OUT ("malloc failed");
    sodium_bin2base64 (dst, dstlen, (const unsigned char *)src, srclen,
                       sodium_base64_VARIANT_ORIGINAL);
    kv_destroy (header);
    return dst;
}

/* Build a header consisting of a valid version 2 message class header
 * followed by a second copy of 'key' with string value 'val' or, if 'val'
 * is NULL, int64 value 'ival'.  kv_put() replaces an existing key, so the
 * duplicate is created by concatenating two encoded kv buffers.
 */
char *make_dup_header (const char *key, const char *val, int64_t ival)
{
    struct kv *h1;
    struct kv *h2;
    const char *src1, *src2;
    int len1, len2;
    char buf[1024];
    char *dst;
    int dstlen;
    int rc;

    if (!(h1 = kv_create ()) || !(h2 = kv_create ()))
        BAIL_OUT ("kv_create: %s", strerror (errno));
    if (kv_put (h1, "version", KV_INT64, (int64_t)2) < 0
        || kv_put (h1, "class", KV_STRING, "message") < 0
        || kv_put (h1, "userid", KV_INT64, (int64_t)getuid ()) < 0
        || kv_put (h1, "mechanism", KV_STRING, "none") < 0)
        BAIL_OUT ("kv_put: %s", strerror (errno));
    if (val)
        rc = kv_put (h2, key, KV_STRING, val);
    else
        rc = kv_put (h2, key, KV_INT64, ival);
    if (rc < 0)
        BAIL_OUT ("kv_put: %s", strerror (errno));
    if (kv_encode (h1, &src1, &len1) < 0 || kv_encode (h2, &src2, &len2) < 0)
        BAIL_OUT ("kv_encode: %s", strerror (errno));
    if (len1 + len2 > (int)sizeof (buf))
        BAIL_OUT ("header buffer overflow");
    memcpy (buf, src1, len1);
    memcpy (buf + len1, src2, len2);
    dstlen = sodium_base64_ENCODED_LEN (len1 + len2,
                                        sodium_base64_VARIANT_ORIGINAL);
    if (!(dst = malloc (dstlen)))
        BAIL_OUT ("malloc failed");
    sodium_bin2base64 (dst, dstlen, (const unsigned char *)buf, len1 + len2,
                       sodium_base64_VARIANT_ORIGINAL);
    kv_destroy (h1);
    kv_destroy (h2);
    return dst;
}

/* Build a valid version 1 header with 'count' entries in total, by adding
 * junk keys with empty string values to the required keys.
 */
char *make_big_header (int count)
{
    struct kv *header;
    const char *src;
    int srclen;
    char *dst;
    int dstlen;
    char key[32];
    int i;

    if (!(header = kv_create ()))
        BAIL_OUT ("kv_create: %s", strerror (errno));
    if (kv_put (header, "version", KV_INT64, (int64_t)1) < 0
        || kv_put (header, "userid", KV_INT64, (int64_t)getuid ()) < 0
        || kv_put (header, "mechanism", KV_STRING, "none") < 0)
        BAIL_OUT ("kv_put: %s", strerror (errno));
    for (i = 3; i < count; i++) {
        snprintf (key, sizeof (key), "k%d", i);
        if (kv_put (header, key, KV_STRING, "") < 0)
            BAIL_OUT ("kv_put: %s", strerror (errno));
    }
    if (kv_encode (header, &src, &srclen) < 0)
        BAIL_OUT ("kv_encode: %s", strerror (errno));
    dstlen = sodium_base64_ENCODED_LEN (srclen,
                                        sodium_base64_VARIANT_ORIGINAL);
    if (!(dst = malloc (dstlen)))
        BAIL_OUT ("malloc failed");
    sodium_bin2base64 (dst,
                       dstlen,
                       (const unsigned char *)src,
                       srclen,
                       sodium_base64_VARIANT_ORIGINAL);
    kv_destroy (header);
    return dst;
}

/* Return header of signature 's' decoded as a kv object.
 */
struct kv *get_header (const char *s)
{
    const char *p;
    char buf[1024];
    size_t len;
    struct kv *header;

    if (!(p = strchr (s, '.')))
        BAIL_OUT ("signature has no header delimiter");
    if (sodium_base642bin ((unsigned char *)buf, sizeof (buf), s, p - s,
                           NULL, &len, NULL,
                           sodium_base64_VARIANT_ORIGINAL) < 0)
        BAIL_OUT ("header base64 decode failed");
    if (!(header = kv_decode (buf, len)))
        BAIL_OUT ("kv_decode: %s", strerror (errno));
    return header;
}

void test_class (flux_security_t *ctx)
{
    const char *s;
    char *jobspec;
    char *message;
    char *header;
    char input[2048];
    struct kv *kv;
    int64_t version;
    const char *class;
    const char *outmsg;
    int outmsgsz;

    /* Jobspec class (default) is unchanged: version 1, no class key.
     */
    if (!(s = flux_sign_wrap (ctx, "foo", 3, NULL, 0)))
        BAIL_OUT ("flux_sign_wrap: %s", flux_security_last_error (ctx));
    if (!(jobspec = strdup (s)))
        BAIL_OUT ("strdup failed");
    kv = get_header (jobspec);
    ok (kv_get (kv, "version", KV_INT64, &version) == 0 && version == 1,
        "jobspec class signature has version=1");
    ok (kv_get (kv, "class", KV_STRING, &class) < 0,
        "jobspec class signature has no class key");
    kv_destroy (kv);

    /* Message class: version 2, class=message.
     */
    s = flux_sign_wrap (ctx, "foo", 3, NULL, FLUX_SIGN_CLASS_MESSAGE);
    ok (s != NULL,
        "flux_sign_wrap FLUX_SIGN_CLASS_MESSAGE works");
    if (!s)
        BAIL_OUT ("flux_sign_wrap: %s", flux_security_last_error (ctx));
    if (!(message = strdup (s)))
        BAIL_OUT ("strdup failed");
    kv = get_header (message);
    ok (kv_get (kv, "version", KV_INT64, &version) == 0 && version == 2,
        "message class signature has version=2");
    ok (kv_get (kv, "class", KV_STRING, &class) == 0
        && streq (class, "message"),
        "message class signature has class=message");
    kv_destroy (kv);

    outmsg = NULL;
    outmsgsz = 0;
    ok (flux_sign_unwrap (ctx, message, (const void **)&outmsg, &outmsgsz,
                          NULL, FLUX_SIGN_CLASS_MESSAGE) == 0
        && outmsgsz == 3 && outmsg && !memcmp (outmsg, "foo", 3),
        "flux_sign_unwrap FLUX_SIGN_CLASS_MESSAGE works on message class");
    ok (flux_sign_unwrap (ctx, message, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_MESSAGE | FLUX_SIGN_NOVERIFY) == 0,
        "flux_sign_unwrap FLUX_SIGN_CLASS_MESSAGE|NOVERIFY works");

    /* Class mismatch in both directions.
     */
    errno = 0;
    ok (flux_sign_unwrap (ctx, message, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap of message class as jobspec fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    errno = 0;
    ok (flux_sign_unwrap (ctx, message, NULL, NULL, NULL,
                          FLUX_SIGN_NOVERIFY) < 0
        && errno == EINVAL,
        "the class is checked even with FLUX_SIGN_NOVERIFY");
    errno = 0;
    ok (flux_sign_unwrap (ctx, jobspec, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_MESSAGE) < 0
        && errno == EINVAL,
        "flux_sign_unwrap of jobspec class as message fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));

    /* Hand-constructed headers.
     */
    header = make_class_header (2, "jobspec");
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) == 0,
        "flux_sign_unwrap accepts version=2 class=jobspec as jobspec");
    free (header);

    header = make_class_header (2, "foo");
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap version=2 class=unknown fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    free (header);

    header = make_header (2, "none", getuid ());
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_MESSAGE) < 0
        && errno == EINVAL,
        "flux_sign_unwrap version=2 class=missing fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    free (header);

    header = make_class_header (1, "message");
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_MESSAGE) < 0
        && errno == EINVAL,
        "flux_sign_unwrap version=1 with class key fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    free (header);

    header = make_class_header (3, "message");
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_MESSAGE) < 0
        && errno == EINVAL,
        "flux_sign_unwrap version=3 fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    free (header);

    /* A class key of the wrong type is still a class key.
     */
    header = make_class_header (1, NULL);
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap version=1 with non-string class fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    free (header);

    header = make_class_header (2, NULL);
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_MESSAGE) < 0
        && errno == EINVAL,
        "flux_sign_unwrap version=2 with non-string class fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    ok (strstr (flux_security_last_error (ctx), "class is not a string")
            != NULL,
        "and the error says the class is not a string");
    free (header);

    /* Duplicate keys are rejected, so the header cannot be read
     * differently by an implementation that takes the last match.
     */
    header = make_dup_header ("class", "jobspec", 0);
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_MESSAGE) < 0
        && errno == EINVAL,
        "flux_sign_unwrap with duplicate class key fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    ok (strstr (flux_security_last_error (ctx), "duplicate") != NULL,
        "and the error mentions duplicate keys");
    free (header);

    header = make_dup_header ("version", NULL, 1);
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_MESSAGE) < 0
        && errno == EINVAL,
        "flux_sign_unwrap with duplicate version key fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    free (header);

    header = make_dup_header ("class", "message", 0);
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_MESSAGE | FLUX_SIGN_NOVERIFY) < 0
        && errno == EINVAL,
        "duplicate keys are rejected even if values agree and NOVERIFY");
    diag ("%s", flux_security_last_error (ctx));
    free (header);

    free (jobspec);
    free (message);
}

void test_class_api (flux_security_t *ctx)
{
    const char *s;
    const char *mech_type;
    int64_t userid;

    /* flux_sign_wrap_as() with message class.  The none mechanism checks
     * the real userid, so a signature made as another user fails to verify,
     * but the class is still checked first, even with NOVERIFY.
     */
    s = flux_sign_wrap_as (ctx, 42, "foo", 3, NULL, FLUX_SIGN_CLASS_MESSAGE);
    ok (s != NULL,
        "flux_sign_wrap_as FLUX_SIGN_CLASS_MESSAGE works");
    if (!s)
        BAIL_OUT ("flux_sign_wrap_as: %s", flux_security_last_error (ctx));
    userid = 0;
    ok (flux_sign_unwrap (ctx, s, NULL, NULL, &userid,
                          FLUX_SIGN_CLASS_MESSAGE | FLUX_SIGN_NOVERIFY) == 0
        && userid == 42,
        "flux_sign_unwrap NOVERIFY returns userid of message class signature");
    errno = 0;
    ok (flux_sign_unwrap (ctx, s, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_MESSAGE) < 0
        && errno == EINVAL,
        "message class none signature with wrong userid fails to verify");
    diag ("%s", flux_security_last_error (ctx));
    errno = 0;
    ok (flux_sign_unwrap (ctx, s, NULL, NULL, NULL, FLUX_SIGN_NOVERIFY) < 0
        && errno == EINVAL,
        "message class signature fails as jobspec even with NOVERIFY");

    /* flux_sign_unwrap_anymech() also checks the class.
     */
    s = flux_sign_wrap (ctx, "foo", 3, NULL, FLUX_SIGN_CLASS_MESSAGE);
    if (!s)
        BAIL_OUT ("flux_sign_wrap: %s", flux_security_last_error (ctx));
    mech_type = NULL;
    ok (flux_sign_unwrap_anymech (ctx, s, NULL, NULL, &mech_type, NULL,
                                  FLUX_SIGN_CLASS_MESSAGE) == 0
        && mech_type != NULL
        && streq (mech_type, "none"),
        "flux_sign_unwrap_anymech FLUX_SIGN_CLASS_MESSAGE works");
    errno = 0;
    ok (flux_sign_unwrap_anymech (ctx, s, NULL, NULL, NULL, NULL, 0) < 0
        && errno == EINVAL,
        "flux_sign_unwrap_anymech of message class as jobspec fails");
    diag ("%s", flux_security_last_error (ctx));

    /* Flag validation.
     */
    errno = 0;
    ok (flux_sign_wrap (ctx, "foo", 3, NULL,
                        FLUX_SIGN_CLASS_MESSAGE | FLUX_SIGN_NOVERIFY) == NULL
        && errno == EINVAL,
        "flux_sign_wrap FLUX_SIGN_NOVERIFY fails with EINVAL");
    errno = 0;
    ok (flux_sign_wrap (ctx, "foo", 3, NULL, 8) == NULL && errno == EINVAL,
        "flux_sign_wrap undefined flag fails with EINVAL");
    errno = 0;
    ok (flux_sign_unwrap (ctx, s, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_MESSAGE | 8) < 0
        && errno == EINVAL,
        "flux_sign_unwrap undefined flag fails with EINVAL");
}

void test_header_limit (flux_security_t *ctx)
{
    char *header;
    char *input;
    size_t size;
    const void *outbuf;
    int outsz;

    /* A header at the entry limit is accepted.
     */
    header = make_big_header (256);
    size = strlen (header) + 16;
    if (!(input = malloc (size)))
        BAIL_OUT ("malloc failed");
    snprintf (input, size, "%s.aGkK.none", header);
    ok (flux_sign_unwrap (ctx, input, &outbuf, &outsz, NULL, 0) == 0
        && outsz == 3
        && !memcmp (outbuf, "hi\n", 3),
        "flux_sign_unwrap works with 256 header entries");
    free (input);
    free (header);

    /* A header over the limit is rejected, even with NOVERIFY.
     */
    header = make_big_header (257);
    size = strlen (header) + 16;
    if (!(input = malloc (size)))
        BAIL_OUT ("malloc failed");
    snprintf (input, size, "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx,
                          input,
                          NULL,
                          NULL,
                          NULL,
                          FLUX_SIGN_NOVERIFY) < 0
        && errno == EINVAL,
        "flux_sign_unwrap with 257 header entries fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    ok (strstr (flux_security_last_error (ctx), "entries") != NULL,
        "and the error mentions the entry limit");
    free (input);
    free (header);
}

void test_class_broadcast (flux_security_t *ctx)
{
    const char *s;
    char *broadcast;
    char *message;
    struct kv *kv;
    int64_t version;
    const char *class;
    const char *out;
    int outsz;
    char *header;
    char input[2048];

    /* Broadcast class: version 2, class=broadcast.
     */
    s = flux_sign_wrap (ctx, "foo", 3, NULL, FLUX_SIGN_CLASS_BROADCAST);
    ok (s != NULL,
        "flux_sign_wrap FLUX_SIGN_CLASS_BROADCAST works");
    if (!s)
        BAIL_OUT ("flux_sign_wrap: %s", flux_security_last_error (ctx));
    if (!(broadcast = strdup (s)))
        BAIL_OUT ("strdup failed");
    kv = get_header (broadcast);
    ok (kv_get (kv, "version", KV_INT64, &version) == 0 && version == 2,
        "broadcast class signature has version=2");
    ok (kv_get (kv, "class", KV_STRING, &class) == 0
        && streq (class, "broadcast"),
        "broadcast class signature has class=broadcast");
    kv_destroy (kv);

    out = NULL;
    outsz = 0;
    ok (flux_sign_unwrap (ctx, broadcast, (const void **)&out, &outsz,
                          NULL, FLUX_SIGN_CLASS_BROADCAST) == 0
        && outsz == 3 && out && !memcmp (out, "foo", 3),
        "flux_sign_unwrap FLUX_SIGN_CLASS_BROADCAST works");
    ok (flux_sign_unwrap (ctx, broadcast, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_BROADCAST | FLUX_SIGN_NOVERIFY) == 0,
        "flux_sign_unwrap FLUX_SIGN_CLASS_BROADCAST|NOVERIFY works");

    s = flux_sign_wrap (ctx, "foo", 3, NULL, FLUX_SIGN_CLASS_MESSAGE);
    if (!s || !(message = strdup (s)))
        BAIL_OUT ("flux_sign_wrap: %s", flux_security_last_error (ctx));

    /* Class mismatch with the other classes, even with NOVERIFY.
     */
    errno = 0;
    ok (flux_sign_unwrap (ctx, broadcast, NULL, NULL, NULL,
                          FLUX_SIGN_NOVERIFY) < 0
        && errno == EINVAL,
        "flux_sign_unwrap of broadcast class as jobspec fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    errno = 0;
    ok (flux_sign_unwrap (ctx, broadcast, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_MESSAGE | FLUX_SIGN_NOVERIFY) < 0
        && errno == EINVAL,
        "flux_sign_unwrap of broadcast class as message fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    errno = 0;
    ok (flux_sign_unwrap (ctx, message, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_BROADCAST | FLUX_SIGN_NOVERIFY) < 0
        && errno == EINVAL,
        "flux_sign_unwrap of message class as broadcast fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));

    header = make_class_header (2, "jobspec");
    snprintf (input, sizeof (input), "%s.aGkK.none", header);
    errno = 0;
    ok (flux_sign_unwrap (ctx, input, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_BROADCAST | FLUX_SIGN_NOVERIFY) < 0
        && errno == EINVAL,
        "flux_sign_unwrap of jobspec class as broadcast fails with EINVAL");
    diag ("%s", flux_security_last_error (ctx));
    free (header);

    /* The none mechanism checks the real userid.
     */
    s = flux_sign_wrap_as (ctx, 42, "foo", 3, NULL, FLUX_SIGN_CLASS_BROADCAST);
    ok (s != NULL,
        "flux_sign_wrap_as FLUX_SIGN_CLASS_BROADCAST works");
    errno = 0;
    ok (s != NULL
        && flux_sign_unwrap (ctx, s, NULL, NULL, NULL,
                             FLUX_SIGN_CLASS_BROADCAST) < 0
        && errno == EINVAL,
        "broadcast class none signature with wrong userid fails to verify");

    /* At most one class may be selected.
     */
    errno = 0;
    ok (flux_sign_wrap (ctx, "foo", 3, NULL,
                        FLUX_SIGN_CLASS_MESSAGE | FLUX_SIGN_CLASS_BROADCAST)
            == NULL
        && errno == EINVAL,
        "flux_sign_wrap with two classes fails with EINVAL");
    errno = 0;
    ok (flux_sign_unwrap (ctx, broadcast, NULL, NULL, NULL,
                          FLUX_SIGN_CLASS_MESSAGE | FLUX_SIGN_CLASS_BROADCAST)
            < 0
        && errno == EINVAL,
        "flux_sign_unwrap with two classes fails with EINVAL");

    free (broadcast);
    free (message);
}

int main (int argc, char *argv[])
{
    flux_security_t *ctx;

    plan (NO_PLAN);

    cfpath_init ();

    test_config ();

    ctx = context_init (conf);
    test_basic (ctx);
    test_mechselect (ctx);
    test_badheader (ctx);
    test_badpayload (ctx);
    test_badsignature (ctx);
    test_corner (ctx);
    test_class (ctx);
    test_class_api (ctx);
    test_header_limit (ctx);
    test_class_broadcast (ctx);
    flux_security_destroy (ctx);

    cfpath_fini ();

    done_testing ();
}

/*
 * vi: ts=4 sw=4 expandtab
 */
