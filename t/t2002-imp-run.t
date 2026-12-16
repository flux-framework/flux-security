#!/bin/sh
#

test_description='IMP run basic functionality test

Basic flux-imp run functionality and corner case handing tests
'

# Append --logfile option if FLUX_TESTS_LOGFILE is set in environment:
test -n "$FLUX_TESTS_LOGFILE" && set -- "$@" --logfile
. `dirname $0`/sharness.sh

test "$chain_lint" = "t" || test_set_prereq NO_CHAIN_LINT

flux_imp=${SHARNESS_BUILD_DIRECTORY}/src/imp/flux-imp
sign=${SHARNESS_BUILD_DIRECTORY}/t/src/sign

USER=$(id -un)

echo "# Using ${flux_imp}"

test_expect_success 'flux-imp run returns error when run with no args' '
	test_must_fail $flux_imp run
'
test_expect_success 'flux-imp run returns error when run with invalid cmd' '
	test_must_fail $flux_imp run foo
'
#  Use /tmp, not TMPDIR, since every directory in the path of a run
#   command must be owned by root when checked under sudo.
test_expect_success 'create configs for flux-imp exec and signer' '
	TESTDIR=$(mktemp -d -p /tmp \
                  t2002-imp-run-testdir.XXXXXXXXXX) &&
	cat <<-EOF >$TESTDIR/test.toml
	allow-sudo = true
	[sign]
	max-ttl = 30
	default-type = "none"
	allowed-types = [ "none" ]
	[run.test]
	allowed-users = [ "$(whoami)" ]
	allowed-environment = [ "TEST_*", "EXACT_MATCH" ]
	path = "$TESTDIR/test.sh"
	[run.noenv]
	allowed-users = [ "$(whoami)" ]
	path = "$TESTDIR/test.sh"
	[run.nopath]
	allowed-users = [ "$(whoami)" ]
	[run.noexec]
	allowed-users = [ "$(whoami)" ]
	path = "$TESTDIR/noexec.sh"
	[run.badpath]
	allowed-users = [ "$(whoami)" ]
	path = "test.sh"
	[run.notallowed]
	allowed-users = [ ]
	path = "$TESTDIR/test.sh"
	[run.allowednotset]
	path = "$TESTDIR/test.sh"
	[run.sleep]
	allowed-users = [ "$(whoami)" ]
	allowed-environment = [ "TEST_*", "EXACT_MATCH" ]
	path = "$TESTDIR/sleep.sh"
	[run.lsfd]
	allowed-users = [ "$(whoami)" ]
	path = "$TESTDIR/lsfd.sh"
	[run.subdir]
	allowed-users = [ "$(whoami)" ]
	path = "$TESTDIR/bin/test.sh"
	EOF
'
test_expect_success 'create test shell scripts' '
	cat <<-EOF >$TESTDIR/test.sh &&
	#!/bin/sh
	echo uid=\$(id -u)
	echo ruid=\$(id -r -u)
	echo gid=\$(id -g)
	echo rgid=\$(id -r -g)
	echo groups=\$(id -G)
	echo umask=\$(umask)
	env
	EOF
	chmod +x $TESTDIR/test.sh &&
	cat <<-EOF >$TESTDIR/sleep.sh &&
	#!/bin/sh
	echo \$PPID >$TESTDIR/sleep.pid
	sleep 30
	EOF
	cat $TESTDIR/sleep.sh &&
	chmod +x $TESTDIR/sleep.sh &&
	cat <<-EOF >$TESTDIR/lsfd.sh &&
	#!/bin/sh
	exec ls /proc/self/fd
	EOF
	chmod +x $TESTDIR/lsfd.sh &&
	touch $TESTDIR/noexec.sh &&
	chmod 600 $TESTDIR/noexec.sh
'
test_expect_success SUDO 'set appropriate permissions for sudo based tests' '
	$SUDO chown root.root $TESTDIR $TESTDIR/* &&
	$SUDO chmod 755 $TESTDIR $TESTDIR/test.sh &&
	$SUDO chmod 755 $TESTDIR $TESTDIR/sleep.sh &&
	$SUDO chmod 755 $TESTDIR/lsfd.sh &&
	$SUDO chmod 644 $TESTDIR/test.toml
'

cat <<EOF >failure-tests.txt
nopath:run path not set:path is missing or invalid
noexec:path not executable:Permission denied
badpath:path is missing or invalid
notallowed:user not allowed:permission denied
allowednotset:allowed-users not set:permission denied
nocommand:no such command:no configuration found
EOF
export FLUX_IMP_CONFIG_PATTERN=${TESTDIR}/test.toml
while read line; do
    name=$(echo $line | awk -F: '{print $1}')
    desc=$(echo $line | awk -F: '{print $2}')
    err=$(echo $line  | awk -F: '{print $3}')
    test_expect_success "flux-imp run must fail: $desc" '
	test_must_fail $flux_imp run $name 2> $name.err &&
	test_debug "cat $name.err" &&
	grep "$err" $name.err
    '
done <failure-tests.txt

#  Now run same set of tests under sudo if available:
while read line; do
    name=$(echo $line | awk -F: '{print $1}')
    desc=$(echo $line | awk -F: '{print $2}')
    err=$(echo $line  | awk -F: '{print $3}')
    test_expect_success SUDO "flux-imp run must fail: $desc" '
	test_must_fail $SUDO FLUX_IMP_CONFIG_PATTERN=$TESTDIR/test.toml \
	    $flux_imp run $name 2> $name-sudo.err &&
	test_debug "cat $name.err" &&
	grep "$err" $name-sudo.err
    '
done <failure-tests.txt

test_expect_success 'flux-imp run bails out with no configuration' '
	(
	export FLUX_IMP_CONFIG_PATTERN= &&
	test_must_fail $flux_imp run test
	)
'
test_expect_success SUDO 'flux-imp run: works under sudo' '
	export SUDO="$SUDO --preserve-env=FLUX_IMP_CONFIG_PATTERN" &&
	$SUDO --preserve-env=FLUX_IMP_CONFIG_PATTERN \
	    $flux_imp run test >sudo-run.out 2>&1 &&
	test_debug "cat sudo-run.out" &&
	grep ^FLUX_OWNER_USERID=$(id -u) sudo-run.out &&
	grep ^uid=0 sudo-run.out &&
	grep ^gid=0 sudo-run.out &&
	grep ^ruid=0 sudo-run.out &&
	grep ^rgid=0 sudo-run.out &&
	grep ^USER=root sudo-run.out
'
#  sudo(8) resets the groups and egid, and never makes the umask looser
#  than 022, so run flux-imp from a root shell that sets umask 000 and
#  the caller's egid and groups, to simulate a setuid (but not setgid)
#  IMP invoked by the instance owner. Check that setpriv(1) supports
#  the needed options, since some versions (e.g. BusyBox) do not.
test_have_prereq SUDO \
	&& $SUDO setpriv --regid=$(id -g) --groups=$(id -g) true \
	    >/dev/null 2>&1 \
	&& test_set_prereq SETPRIV
test_expect_success SUDO,SETPRIV 'flux-imp run: command runs with root creds' '
	$SUDO --preserve-env=FLUX_IMP_CONFIG_PATTERN sh -c "umask 000 && \
	    exec setpriv --regid=$(id -g) --groups=$(id -G | tr " " ,) \
	    $flux_imp run test" >sudo-run-creds.out 2>&1 &&
	test_debug "cat sudo-run-creds.out" &&
	grep ^uid=0\$ sudo-run-creds.out &&
	grep ^ruid=0\$ sudo-run-creds.out &&
	grep ^gid=0\$ sudo-run-creds.out &&
	grep ^rgid=0\$ sudo-run-creds.out &&
	grep "^groups=0\$" sudo-run-creds.out &&
	grep ^umask=0022\$ sudo-run-creds.out
'
test_expect_success 'flux-imp run adds 022 to umask when unprivileged' '
	(umask 000 && $flux_imp run test >run-umask.out 2>&1) &&
	test_debug "cat run-umask.out" &&
	grep ^umask=0022\$ run-umask.out
'
test_expect_success 'flux-imp run keeps a stricter umask' '
	(umask 077 && $flux_imp run test >run-umask077.out 2>&1) &&
	test_debug "cat run-umask077.out" &&
	grep ^umask=0077\$ run-umask077.out
'
test_expect_success 'flux-imp run sets FLUX_OWNER_USERID' '
	$flux_imp run test >run-test.out 2>&1 &&
	test_debug "cat run-test.out" &&
	grep ^FLUX_OWNER_USERID=$(id -u) run-test.out
'
test_expect_success 'flux-imp run filters environment' '
	TEST_VAR=foo \
	TEST_VAR_BAR=xxx \
	EXACT_MATCH=yes \
	EXACT_MATCH_BAD=xxx \
	FOO=bar \
	    $flux_imp run test >run-test-env.out &&
	grep ^TEST_VAR=foo run-test-env.out &&
	grep ^TEST_VAR_BAR run-test-env.out &&
	grep ^EXACT_MATCH=yes run-test-env.out &&
	test_expect_code 1 grep ^FOO=bar run-test-env.out &&
	test_expect_code 1 grep ^EXACT_MATCH_BAD run-test-env.out
'
test_expect_success 'flux-imp run allows default job environment' '
	FLUX_JOB_ID=1234 \
	FLUX_JOB_USERID=$(id -u) \
	FLUX_JOB_RANKS=0-3 \
	    $flux_imp run test >run-test-uid-jobid.out &&
	grep ^FLUX_JOB_ID=1234 run-test-uid-jobid.out &&
	grep ^FLUX_JOB_USERID=$(id -u) run-test-uid-jobid.out &&
	grep ^FLUX_JOB_RANKS=0-3 run-test-uid-jobid.out
'
test_expect_success 'flux-imp run allows default job environment by default' '
	FLUX_JOB_ID=1234 \
	FLUX_JOB_USERID=$(id -u) \
	FLUX_JOB_RANKS=0-3 \
	TEST_VAR=foo \
	    $flux_imp run noenv >run-noenv.out &&
	grep ^FLUX_JOB_ID=1234 run-noenv.out &&
	grep ^FLUX_JOB_USERID=$(id -u) run-noenv.out &&
	grep ^FLUX_JOB_RANKS=0-3 run-noenv.out &&
	test_expect_code 1 grep ^TEST_VAR run-noenv.out
'
test_expect_success SUDO 'flux-imp run filters environment under sudo' '
	$SUDO -E TEST_VAR=foo -E FOO=bar \
	    $flux_imp run test >sudo-run-test-env.out &&
	grep ^TEST_VAR=foo sudo-run-test-env.out &&
	test_expect_code 1 grep ^FOO=bar sudo-run-test-env.out
'
test_expect_success SUDO 'flux-imp run allows default job environment' '
	$SUDO -E FLUX_JOB_ID=1234 -E FLUX_JOB_USERID=$(id -u) \
	      -E FLUX_JOB_RANKS=0-3 \
	    $flux_imp run test >sudo-run-test-uid-jobid.out &&
	grep ^FLUX_JOB_ID=1234 sudo-run-test-uid-jobid.out &&
	grep ^FLUX_JOB_USERID=$(id -u) sudo-run-test-uid-jobid.out &&
	grep ^FLUX_JOB_RANKS=0-3 sudo-run-test-uid-jobid.out
'
test_expect_success SUDO 'flux-imp run allows default job environment by default under sudo' '
	$SUDO -E FLUX_JOB_ID=1234 -E FLUX_JOB_USERID=$(id -u) \
	      -E FLUX_JOB_RANKS=0-3 -E TEST_VAR=foo \
	    $flux_imp run noenv >sudo-run-noenv.out &&
	grep ^FLUX_JOB_ID=1234 sudo-run-noenv.out &&
	grep ^FLUX_JOB_USERID=$(id -u) sudo-run-noenv.out &&
	grep ^FLUX_JOB_RANKS=0-3 sudo-run-noenv.out &&
	test_expect_code 1 grep ^TEST_VAR sudo-run-noenv.out
'
#  The command runs as root, so it must not inherit descriptors other
#  than stdin, stdout, and stderr from the IMP caller. Check that fd 7 is
#  open in the caller too, so the test is not vacuous.
test_expect_success 'flux-imp run closes inherited file descriptors' '
	(
	  exec 7</dev/null &&
	  $TESTDIR/lsfd.sh >run-fd-caller.out &&
	  $flux_imp run lsfd >run-fd.out
	) &&
	test_debug "cat run-fd.out" &&
	grep "^7$" run-fd-caller.out &&
	grep "^2$" run-fd.out &&
	test_expect_code 1 grep "^7$" run-fd.out
'
#  sudo(8) closes descriptors above 2 itself, so open fd 7 in a shell
#  run under sudo, then exec the IMP from that shell.
test_expect_success SUDO \
	'flux-imp run closes inherited file descriptors under sudo' '
	$SUDO sh -c "exec 7</dev/null && $TESTDIR/lsfd.sh" \
	    >run-fd-sudo-caller.out &&
	$SUDO FLUX_IMP_CONFIG_PATTERN=$TESTDIR/test.toml \
	    sh -c "exec 7</dev/null && exec $flux_imp run lsfd" \
	    >run-fd-sudo.out &&
	test_debug "cat run-fd-sudo.out" &&
	grep "^7$" run-fd-sudo-caller.out &&
	grep "^2$" run-fd-sudo.out &&
	test_expect_code 1 grep "^7$" run-fd-sudo.out
'

wait_for_file() {
        count=0 &&
        while ! test -f $1; do
            sleep 0.1
            count=$((count+1))
            test $count -gt 20 && break
        done
	test -f $1
}
test_expect_success SUDO,NO_CHAIN_LINT 'flux-imp run: setuid IMP lingers' '
	$SUDO $flux_imp run sleep &
	imp_pid=$! &&
	wait_for_file $TESTDIR/sleep.pid &&
	test_when_finished "$SUDO rm -f $TESTDIR/sleep.pid" &&
	pid=$(cat $TESTDIR/sleep.pid) &&
	test $(ps --no-header -o comm -p ${pid}) = "flux-imp" &&
	kill -TERM $pid &&
	test_expect_code 143 wait $imp_pid
'
test_expect_success SUDO,NO_CHAIN_LINT 'flux-imp run: setuid IMP can successfully forward SIGINT' '
	$SUDO $flux_imp run sleep &
	imp_pid=$! &&
	wait_for_file $TESTDIR/sleep.pid &&
	test_when_finished "$SUDO rm -f $TESTDIR/sleep.pid" &&
	pid=$(cat $TESTDIR/sleep.pid) &&
	kill -INT $pid &&
	test_expect_code 130 wait $imp_pid
'
test_expect_success SUDO 'flux-imp run will not run file with bad ownership' '
	$SUDO chown $USER $TESTDIR/test.sh &&
	test_must_fail $SUDO $flux_imp run test &&
	$SUDO chown root $TESTDIR/test.sh
'
test_expect_success SUDO 'flux-imp run will not run file with bad perms' '
	$SUDO chmod 775 $TESTDIR/test.sh &&
	test_must_fail $SUDO $flux_imp run test &&
	$SUDO chmod 755 $TESTDIR/test.sh
'
test_expect_success SUDO 'flux-imp run checks ownership of parent dir' '
	$SUDO chown $USER $TESTDIR &&
	test_must_fail $SUDO $flux_imp run test &&
	$SUDO chown root $TESTDIR
'
test_expect_success SUDO 'flux-imp run checks permission of parent dir' '
	$SUDO chmod 777 $TESTDIR &&
	test_must_fail $SUDO $flux_imp run test &&
	$SUDO chmod 755 $TESTDIR
'
test_expect_success SUDO 'create test script in subdirectory' '
	$SUDO mkdir $TESTDIR/bin &&
	$SUDO cp $TESTDIR/test.sh $TESTDIR/bin/test.sh &&
	$SUDO chmod 755 $TESTDIR/bin $TESTDIR/bin/test.sh &&
	$SUDO $flux_imp run subdir
'
test_expect_success SUDO 'flux-imp run checks permission of all dirs in path' '
	test_when_finished "$SUDO chmod 755 $TESTDIR" &&
	$SUDO chmod 757 $TESTDIR &&
	test_must_fail $SUDO $flux_imp run subdir 2>subdir-perm.err &&
	test_debug "cat subdir-perm.err" &&
	grep "world-writable without sticky bit: $TESTDIR\$" subdir-perm.err
'
test_expect_success SUDO 'flux-imp run checks ownership of all dirs in path' '
	test_when_finished "$SUDO chown root $TESTDIR" &&
	$SUDO chown $USER $TESTDIR &&
	test_must_fail $SUDO $flux_imp run subdir 2>subdir-owner.err &&
	test_debug "cat subdir-owner.err" &&
	grep "insecure directory ownership: $TESTDIR\$" \
	    subdir-owner.err
'
test_expect_success SUDO 'flux-imp run refuses dir writable by group root' '
	test_when_finished "$SUDO chmod 755 $TESTDIR/bin" &&
	$SUDO chgrp root $TESTDIR/bin &&
	$SUDO chmod 775 $TESTDIR/bin &&
	test_must_fail $SUDO $flux_imp run subdir 2>subdir-group.err &&
	test_debug "cat subdir-group.err" &&
	grep "group-writable without sticky bit: $TESTDIR/bin\$" subdir-group.err
'
test_expect_success SUDO 'cleanup test directory (sudo)' '
	$SUDO rm -rf $TESTDIR
'
test_expect_success 'cleanup test directory' '
	if test -d $TESTDIR; then rm -rf $TESTDIR; fi
'
test_done
