#!/bin/sh
#

test_description='sign-munge tests

Start munge daemon if available and test basic functionality
of sign-munge mechanism.
'

# Append --logfile option if FLUX_TESTS_LOGFILE is set in environment:
test -n "$FLUX_TESTS_LOGFILE" && set -- "$@" --logfile
. `dirname $0`/sharness.sh

# If system munge is configured and running, use it.
# If not, attempt to start munged on the side using functions defined
# in sharness.d/03-munge.sh.  If that doesn't work, skip the whole test.
if munge </dev/null | unmunge >/dev/null; then
	echo "System munge works"
	export MUNGE_SOCKET=$(munged --help \
	                      | sed -n '/-S, --socket/s/.*\[\(.*\)\]$/\1/p')
elif munged --version && (munged --help | grep pid-file); then
	test_set_prereq SIDEMUNGE
	export MUNGED=munged  # needed by 03-munge.sh
	export MUNGE_SOCKET   # set by 03-munge.sh, used below and xsign_munge
else
	skip_all="Could not find working munge.  Skipping all tests"
	test_done
fi

sign=${SHARNESS_BUILD_DIRECTORY}/t/src/sign
xsign=${SHARNESS_BUILD_DIRECTORY}/t/src/xsign_munge
verify=${SHARNESS_BUILD_DIRECTORY}/t/src/verify
export FLUX_IMP_CONFIG_PATTERN=${SHARNESS_TRASH_DIRECTORY}/sign.toml


test_expect_success SIDEMUNGE 'start munged' '
	munged_start_daemon
'

test_expect_success 'munge works' '
	munge --socket ${MUNGE_SOCKET} </dev/null \
		| unmunge --socket ${MUNGE_SOCKET} >/dev/null
'

test_expect_success 'create sign.toml' '
	cat >sign.toml <<-EOT
	[sign]
	max-ttl = 60
	default-type = "munge"
	allowed-types = [ "munge" ]
	[sign.munge]
	socket-path = "${MUNGE_SOCKET}"
	EOT
'

test_expect_success 'sign/verify zero length payload' '
	cat /dev/null >zsign.in &&
	${sign} <zsign.in >zsign.out &&
	${verify} <zsign.out >zverify.out &&
	test_cmp zsign.in zverify.out
'

test_expect_success 'sign/verify a short message' '
	echo Hello >sign.in &&
	${sign} <sign.in >sign.out &&
	${verify} <sign.out >verify.out &&
	test_cmp sign.in verify.out
'

test_expect_success 'verify a hand-created test message' '
	${xsign} good </dev/null >good.out &&
	${verify} <good.out
'

test_expect_success 'message with wrong userid fails verify' '
	${xsign} xuser </dev/null >xuser.out &&
	test_must_fail ${verify} <xuser.out 2>xuser.err &&
	grep -q "uid mismatch" xuser.err
'

test_expect_success 'message with unknown hash type fails verify' '
	${xsign} xhashtype </dev/null >xhashtype.out &&
	test_must_fail ${verify} <xhashtype.out 2>xhashtype.err &&
	grep -q "unknown hash type" xhashtype.err
'

test_expect_success 'message with truncated hash fails verify' '
	${xsign} xhashtrunc </dev/null >xhashtrunc.out &&
	test_must_fail ${verify} <xhashtrunc.out 2>xhashtrunc.err &&
	grep -q "hash mismatch" xhashtrunc.err
'

test_expect_success 'message with altered hash fails verify' '
	${xsign} xhashchg </dev/null >xhashchg.out &&
	test_must_fail ${verify} <xhashchg.out 2>xhashchg.err &&
	grep -q "hash mismatch" xhashchg.err
'

test_expect_success 'message with altered payload fails verify' '
	${xsign} xpaychg </dev/null >xpaychg.out &&
	test_must_fail ${verify} <xpaychg.out 2>xpaychg.err &&
	grep -q "hash mismatch" xpaychg.err
'

test_expect_success 'message with altered munge cred fails verify' '
	${xsign} xcredchg </dev/null >xcredchg.out &&
	test_must_fail ${verify} <xcredchg.out 2>xcredchg.err &&
	grep -q "munge_decode" xcredchg.err
'

test_expect_success 'sign/verify a message class signature' '
	echo Hello >msign.in &&
	${sign} --message <msign.in >msign.out &&
	${verify} --message <msign.out >mverify.out &&
	test_cmp msign.in mverify.out
'

test_expect_success 'replayed message class signature fails verify' '
	test_must_fail ${verify} --message <msign.out 2>mreplay.err &&
	test_debug "cat mreplay.err" &&
	grep -qi "replayed" mreplay.err
'

test_expect_success 'verify a hand-created message class signature' '
	${xsign} msggood </dev/null >msggood.out &&
	${verify} --message <msggood.out
'

test_expect_success 'message class signature with wrong userid fails verify' '
	${xsign} msgxuser </dev/null >msgxuser.out &&
	test_must_fail ${verify} --message <msgxuser.out 2>msgxuser.err &&
	grep -q "uid mismatch" msgxuser.err
'

test_expect_success 'sign/verify a broadcast class signature' '
	${sign} --broadcast <msign.in >bsign.out &&
	${verify} --broadcast <bsign.out >bverify.out &&
	test_cmp msign.in bverify.out
'

test_expect_success 'replayed broadcast class signature verifies' '
	${verify} --broadcast <bsign.out >bverify2.out &&
	test_cmp msign.in bverify2.out
'

test_expect_success 'verify a hand-created broadcast class signature' '
	${xsign} bcgood </dev/null >bcgood.out &&
	${verify} --broadcast <bcgood.out
'

test_expect_success 'broadcast class signature with wrong userid fails verify' '
	${xsign} bcxuser </dev/null >bcxuser.out &&
	test_must_fail ${verify} --broadcast <bcxuser.out 2>bcxuser.err &&
	grep -q "uid mismatch" bcxuser.err
'

test_expect_success 'create credentials that expire after one second' '
	${xsign} msgexpired </dev/null >msgexpired.out &&
	${xsign} bcexpired </dev/null >bcexpired.out &&
	${xsign} expired </dev/null >expired.out &&
	sleep 2
'

test_expect_success 'expired message class signature fails verify' '
	test_must_fail ${verify} --message <msgexpired.out 2>msgexpired.err &&
	test_debug "cat msgexpired.err" &&
	grep -qi "expired" msgexpired.err
'

test_expect_success 'expired broadcast class signature fails verify' '
	test_must_fail ${verify} --broadcast <bcexpired.out 2>bcexpired.err &&
	test_debug "cat bcexpired.err" &&
	grep -qi "expired" bcexpired.err
'

test_expect_success 'expired jobspec class signature verifies within max-ttl' '
	${verify} <expired.out
'

test_expect_success 'replayed jobspec class signature verifies' '
	${sign} <msign.in >jsign.out &&
	${verify} <jsign.out >/dev/null &&
	${verify} <jsign.out >/dev/null
'

test_expect_success 'message class signature fails verify as jobspec' '
	${sign} --message <msign.in >mclass.out &&
	test_must_fail ${verify} <mclass.out 2>mclass.err &&
	grep -q "class=message, expected jobspec" mclass.err
'

test_expect_success 'jobspec class signature fails verify as message' '
	${sign} <msign.in >jclass.out &&
	test_must_fail ${verify} --message <jclass.out 2>jclass.err &&
	grep -q "class=jobspec, expected message" jclass.err
'

test_expect_success 'broadcast class signature fails verify as jobspec' '
	test_must_fail ${verify} <bsign.out 2>bclass.err &&
	grep -q "class=broadcast, expected jobspec" bclass.err
'

test_expect_success 'broadcast class signature fails verify as message' '
	test_must_fail ${verify} --message <bsign.out 2>bclass2.err &&
	grep -q "class=broadcast, expected message" bclass2.err
'

test_expect_success 'message class signature fails verify as broadcast' '
	test_must_fail ${verify} --broadcast <mclass.out 2>mclass2.err &&
	grep -q "class=message, expected broadcast" mclass2.err
'

# N.B. max-ttl = (exactly) -100 is allowed for testing
test_expect_success 'create sign.toml with max-ttl=-100' '
	cat >sign.toml <<-EOT
	[sign]
	max-ttl = -100
	default-type = "munge"
	allowed-types = [ "munge" ]
	[sign.munge]
	socket-path = "${MUNGE_SOCKET}"
	EOT
'

test_expect_success 'message with expired TTL fails verify' '
	cat /dev/null >zttl.in &&
	${sign} <zttl.in >zttl.out &&
	test_must_fail ${verify} <zttl.out 2>zttl.err &&
	grep -q ttl zttl.err
'

test_expect_success 'message class signature ignores max-ttl' '
	cat /dev/null >mttl.in &&
	${sign} --message <mttl.in >mttl.out &&
	${verify} --message <mttl.out
'

test_expect_success 'broadcast class signature ignores max-ttl' '
	${sign} --broadcast <mttl.in >bttl.out &&
	${verify} --broadcast <bttl.out
'

test_expect_success 'create sign.toml with bogus entry' '
	cat >sign.toml <<-EOT
	[sign]
	max-ttl = 60
	default-type = "munge"
	allowed-types = [ "munge" ]
	[sign.munge]
	socket-path = "${MUNGE_SOCKET}"
	bogus = 42
	EOT
'

test_expect_success 'init fails with bad [sign.munge] config' '
	test_must_fail ${sign} </dev/null 2>bogussign.err &&
	grep -q bogus bogussign.err
'

test_expect_success 'create sign.toml with none default-type' '
	cat >sign.toml <<-EOT
	[sign]
	max-ttl = 60
	default-type = "none"
	allowed-types = [ "munge" ]
	[sign.munge]
	socket-path = "${MUNGE_SOCKET}"
	EOT
'

test_expect_success 'message encoded with mechanism != munge fails' '
	cat /dev/null >sign_none.in &&
        ${sign} <sign_none.in >sign_none.out &&
	test_must_fail ${verify} <sign_none.out 2>sign_none.err &&
	test_debug cat sign_none.err &&
	grep -q "mechanism=none not allowed" sign_none.err
'

test_expect_success SIDEMUNGE 'stop munged' '
	munged_stop_daemon
'

# MUNGE replay detection is per munged, so a message class signature
# replayed to another munged sharing the same key verifies (RFC 39).
# Use a pair of side daemons with their own key and config.
if munged --help 2>/dev/null | grep -q pid-file; then
	test_set_prereq MUNGEDPAIR
fi
rsock=${TMPDIR:-/tmp}/munged.replay.$$

replay_conf() {
	mkdir -p replay$1 &&
	cat >replay$1/sign.toml <<-EOT
	[sign]
	max-ttl = 60
	default-type = "munge"
	allowed-types = [ "munge" ]
	[sign.munge]
	socket-path = "${rsock}.$1"
	EOT
}

test_expect_success MUNGEDPAIR 'start two munged sharing a key' '
	dd if=/dev/urandom of=replay.key bs=32 count=1 2>/dev/null &&
	chmod 400 replay.key &&
	for i in 1 2; do
		munged --socket=${rsock}.$i --key-file=$(pwd)/replay.key \
			--pid-file=$(pwd)/replay.pid.$i --syslog --force \
			|| return 1
		replay_conf $i || return 1
	done
'

test_expect_success MUNGEDPAIR 'message class signature verifies on first munged' '
	echo Hello >replay.in &&
	FLUX_IMP_CONFIG_PATTERN=replay1/sign.toml \
		${sign} --message <replay.in >replay.out &&
	FLUX_IMP_CONFIG_PATTERN=replay1/sign.toml \
		${verify} --message <replay.out
'

test_expect_success MUNGEDPAIR 'replay to first munged fails verify' '
	test_must_fail env FLUX_IMP_CONFIG_PATTERN=replay1/sign.toml \
		${verify} --message <replay.out 2>replay1.err &&
	grep -qi "replayed" replay1.err
'

test_expect_success MUNGEDPAIR 'replay to second munged verifies' '
	FLUX_IMP_CONFIG_PATTERN=replay2/sign.toml \
		${verify} --message <replay.out
'

test_expect_success MUNGEDPAIR 'stop two munged' '
	for i in 1 2; do
		kill $(cat replay.pid.$i) || return 1
	done
'

test_done
