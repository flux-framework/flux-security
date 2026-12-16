#!/bin/sh
#

test_description='config file path security checks'

# Append --logfile option if FLUX_TESTS_LOGFILE is set in environment:
test -n "$FLUX_TESTS_LOGFILE" && set -- "$@" --logfile
. `dirname $0`/sharness.sh

if ! test_have_prereq SUDO; then
   skip_all='skipping all cf security tests, sudo support not found'
   test_done
fi

cf=${SHARNESS_BUILD_DIRECTORY}/t/src/cf
sudo="sudo --preserve-env=FLUX_IMP_CONFIG_PATTERN"

#  Use /tmp, not TMPDIR, since every directory in the path of a
#   config file must be owned by root when checked under sudo.
test_expect_success 'create temporary test directory in /tmp' '
	CF_TESTDIR=$(mktemp -d -p /tmp \
	             t0101-cf-security.XXXXXXXXXX) &&
	FLUX_IMP_CONFIG_PATTERN="${CF_TESTDIR}/*.toml" &&
	export CF_TESTDIR FLUX_IMP_CONFIG_PATTERN &&
	cleanup "sudo rm -rf $CF_TESTDIR"
'
test_expect_success 'create valid test config' '
	cat <<-EOF >${CF_TESTDIR}/test.toml
	[tab]
	id = 1
	ok = "success"
	value = "foo"
	EOF
'
test_expect_success 'cf test program works' '
	$cf tab.id &&
	test $($cf tab.id) = 1
'
test_expect_success 'cf refuses to read config with insecure file ownership' '
	name=bad-owner &&
	sudo chown root $CF_TESTDIR &&
	test_when_finished "sudo chown $(id -u) $CF_TESTDIR" &&
	test_must_fail $sudo $cf tab.ok 2>cf-${name}.err &&
	test_debug "cat cf-${name}.err" &&
	grep "${CF_TESTDIR}.*: insecure file ownership" cf-${name}.err
'
test_expect_success 'change ownership of test file' '
	sudo chown root.root $CF_TESTDIR/*.toml
'
test_expect_success 'cf refuses to read config with insecure dir ownership' '
	name=bad-dir-owner &&
	test_must_fail $sudo $cf tab.ok 2>cf-${name}.err &&
	test_debug "cat cf-${name}.err" &&
	grep "insecure directory ownership: ${CF_TESTDIR}$" cf-${name}.err
'
test_expect_success 'change ownership of test dir' '
	sudo chown root.root $CF_TESTDIR
'
test_expect_success 'cf now succeeds reading config' '
	$sudo $cf tab.ok
'
test_expect_success 'cf reads config with current group write permissions' '
	name=group-write &&
	group=$(sudo id -n -g) &&
	sudo chgrp $group $CF_TESTDIR/test.toml &&
	sudo chmod 660 $CF_TESTDIR/test.toml &&
	$sudo $cf tab.ok
'
test_expect_success 'cf refuses to read config w/ world write perms' '
	name=world-write &&
	sudo chmod 606 $CF_TESTDIR/test.toml &&
	test_must_fail $sudo $cf tab.ok 2>cf-${name}.err &&
	test_debug "cat cf-${name}.err" &&
	grep "${CF_TESTDIR}.*: bad file permissions" cf-${name}.err
'
test_expect_success 'cf refuses to read config w/ other group write perms' '
	name=other-group-write &&
	sudo chgrp $(id -n -g) $CF_TESTDIR/test.toml &&
	sudo chmod 660 $CF_TESTDIR/test.toml &&
	test_must_fail $sudo $cf tab.ok 2>cf-${name}.err &&
	test_debug "cat cf-${name}.err" &&
	grep "${CF_TESTDIR}.*: bad file permissions" cf-${name}.err
'
test_expect_success 'reset file and directory permissions' '
	sudo chgrp root $CF_TESTDIR/test.toml &&
	sudo chmod 600 $CF_TESTDIR/test.toml &&
	$sudo $cf tab.ok
'
test_expect_success 'cf refuses to read config w/ group writable directory' '
	name=world-writable-dir &&
	sudo chgrp $(id -n -g) $CF_TESTDIR &&
	sudo chmod 770 $CF_TESTDIR &&
	test_must_fail $sudo $cf tab.ok 2>cf-${name}.err &&
	test_debug "cat cf-${name}.err" &&
	grep "directory is group-writable without sticky bit: ${CF_TESTDIR}$" \
	     cf-${name}.err
'
test_expect_success 'cf refuses to read config w/ world writable directory' '
	name=world-writable-dir &&
	sudo chmod 707 $CF_TESTDIR &&
	test_must_fail $sudo $cf tab.ok 2>cf-${name}.err &&
	test_debug "cat cf-${name}.err" &&
	grep "directory is world-writable without sticky bit: ${CF_TESTDIR}$" \
	     cf-${name}.err
'
test_expect_success 'cf refuses group writable directory and sticky bit' '
	name=group-writable-sticky &&
	sudo chgrp $(id -n -g) $CF_TESTDIR &&
	sudo chmod 1770 $CF_TESTDIR &&
	test_must_fail $sudo $cf tab.ok 2>cf-${name}.err &&
	test_debug "cat cf-${name}.err" &&
	grep "parent directory is writable by others: ${CF_TESTDIR}$" \
	     cf-${name}.err
'
test_expect_success 'cf refuses world writable directory and sticky bit' '
	name=world-writable-sticky &&
	sudo chmod 1707 $CF_TESTDIR &&
	test_must_fail $sudo $cf tab.ok 2>cf-${name}.err &&
	test_debug "cat cf-${name}.err" &&
	grep "parent directory is writable by others: ${CF_TESTDIR}$" \
	     cf-${name}.err
'
test_expect_success 'reset directory permissions' '
	sudo chgrp root $CF_TESTDIR &&
	sudo chmod 755 $CF_TESTDIR &&
	$sudo $cf tab.ok
'
test_expect_success 'move config to a subdirectory' '
	sudo mkdir $CF_TESTDIR/conf.d &&
	sudo mv $CF_TESTDIR/test.toml $CF_TESTDIR/conf.d/test.toml &&
	FLUX_IMP_CONFIG_PATTERN="${CF_TESTDIR}/conf.d/*.toml" &&
	$sudo $cf tab.ok
'
test_expect_success 'cf refuses to read config w/ world writable ancestor' '
	name=world-writable-ancestor &&
	test_when_finished "sudo chmod 755 $CF_TESTDIR" &&
	sudo chmod 777 $CF_TESTDIR &&
	test_must_fail $sudo $cf tab.ok 2>cf-${name}.err &&
	test_debug "cat cf-${name}.err" &&
	grep "world-writable without sticky bit: ${CF_TESTDIR}$" \
	     cf-${name}.err
'
test_expect_success 'cf refuses to read config w/ insecure ancestor owner' '
	name=bad-ancestor-owner &&
	test_when_finished "sudo chown root $CF_TESTDIR" &&
	sudo chown $(id -u) $CF_TESTDIR &&
	test_must_fail $sudo $cf tab.ok 2>cf-${name}.err &&
	test_debug "cat cf-${name}.err" &&
	grep "insecure directory ownership: ${CF_TESTDIR}$" \
	     cf-${name}.err
'
test_expect_success 'cf refuses config via symlink in insecure directory' '
	name=insecure-symlink &&
	mkdir ${CF_TESTDIR}.link &&
	ln -s ${CF_TESTDIR}/conf.d ${CF_TESTDIR}.link/conf.d &&
	test_when_finished "rm -rf ${CF_TESTDIR}.link" &&
	(
	  export FLUX_IMP_CONFIG_PATTERN="${CF_TESTDIR}.link/conf.d/*.toml" &&
	  test_must_fail $sudo $cf tab.ok 2>cf-${name}.err
	) &&
	test_debug "cat cf-${name}.err" &&
	grep "insecure directory ownership" cf-${name}.err
'
test_expect_success 'cf refuses config via symlink owned by user' '
	name=user-symlink &&
	sudo mkdir ${CF_TESTDIR}/links &&
	sudo ln -s ${CF_TESTDIR}/conf.d ${CF_TESTDIR}/links/conf.d &&
	sudo chown -h $(id -u) ${CF_TESTDIR}/links/conf.d &&
	(
	  export FLUX_IMP_CONFIG_PATTERN="${CF_TESTDIR}/links/conf.d/*.toml" &&
	  test_must_fail $sudo $cf tab.ok 2>cf-${name}.err
	) &&
	test_debug "cat cf-${name}.err" &&
	grep "insecure symlink ownership: ${CF_TESTDIR}/links/conf.d$" \
	     cf-${name}.err
'
test_expect_success 'cf allows config via symlink owned by root' '
	sudo chown -h root ${CF_TESTDIR}/links/conf.d &&
	FLUX_IMP_CONFIG_PATTERN="${CF_TESTDIR}/links/conf.d/*.toml" \
	    $sudo $cf tab.ok
'
test_done
