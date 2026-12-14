#!/bin/sh
#

test_description='IMP exec basic functionality test

Basic flux-imp exec functionality and corner case handing tests
'

# Append --logfile option if FLUX_TESTS_LOGFILE is set in environment:
test -n "$FLUX_TESTS_LOGFILE" && set -- "$@" --logfile
. `dirname $0`/sharness.sh

flux_imp=${SHARNESS_BUILD_DIRECTORY}/src/imp/flux-imp
sign=${SHARNESS_BUILD_DIRECTORY}/t/src/sign

echo "# Using ${flux_imp}"

CGROUP_MOUNT=$(awk '$3 == "cgroup2" {print $2}' /proc/self/mounts)
test -n "$CGROUP_MOUNT" || bail_out "Failed to get cgroup2 mount dir!"
CURRENT_CGROUP_PATH=$(cat /proc/self/cgroup | sed -n s/^0:://p)
CGROUP_PATH="${CGROUP_MOUNT}${CURRENT_CGROUP_PATH}/imp-shell.$$"
echo "using CGROUP_PATH=$CGROUP_PATH"

fake_imp_input() {
	printf '{"J":"%s"}' $(echo $1 | $sign)
}
# Some shells do not support passing environment variable in the same
# line as the invocation. Therefore add a sign-none.toml version of
# the fake_imp_input() helper function: (sign-none.toml is defined later)
fake_input_sign_none() {
	printf '{"J":"%s"}' \
	 $(echo foo | env FLUX_IMP_CONFIG_PATTERN=sign-none.toml $sign)
}
wait_for_file() {
	count=0 &&
	while ! test -f $1; do
	    sleep 0.1
	    count=$((count+1))
	    test $count -gt 20 && break
	    test_debug "echo retrying count=${count}"
	done
}
imp_exec_sign_none() {
	fake_input_sign_none | \
	  $SUDO FLUX_IMP_CONFIG_PATTERN=sign-none.toml \
	    $flux_imp exec $@
}

cat <<EOF >helper.sh
#!/bin/sh
printf '{"J":"%s"}' \$(echo \$1 | $sign)
test -z "\$IMP_HELPER_FAIL"
EOF
chmod +x helper.sh

cat <<EOF >sleeper.sh
#!/bin/sh
printf "\$PPID\n" >$(pwd)/sleeper.pid
exec /bin/sleep "\$@"
EOF
chmod +x sleeper.sh

cat <<EOF >printenv.sh
#!/bin/sh
exec /usr/bin/env
EOF
chmod +x printenv.sh

#  Session keyring tests need keyctl(1) from keyutils, and a kernel and
#  seccomp policy that allow joining a new session keyring.
KEYCTL=$(command -v keyctl)
test -n "$KEYCTL" \
  && $KEYCTL session - $KEYCTL show @s >/dev/null 2>&1 \
  && test_set_prereq KEYCTL

#  Usage: keyring-caller.sh OUTFILE CMD [ARGS...]
#  Write the current session keyring id to OUTFILE, then exec CMD. Run
#  this under "keyctl session -" so the caller has its own session
#  keyring, which the IMP would otherwise pass to the job shell.
cat <<EOF >keyring-caller.sh
#!/bin/sh
out=\$1
shift
$KEYCTL id @s >\$out && exec "\$@"
EOF
chmod +x keyring-caller.sh

cat <<EOF >keyring.sh
#!/bin/sh
echo id=\$($KEYCTL id @s)
echo uid=\$($KEYCTL rdescribe @s | cut -d';' -f2)
EOF
chmod +x keyring.sh

cat <<'EOF' >selfkill.sh
#!/bin/sh
kill -$1 $$
EOF
chmod +x selfkill.sh

test_expect_success 'create config allowing current user to exec imp' '
	cat <<-EOF >imp-test.toml
	allow-sudo = true
	[exec]
	allowed-users = [ "$(whoami)" ]
	EOF
'
export FLUX_IMP_CONFIG_PATTERN=imp-test.toml
test_expect_success 'flux-imp exec returns error when run with no args' '
	test_must_fail $flux_imp exec
'
test_expect_success 'flux-imp exec returns error when run with only 1 arg' '
	test_must_fail $flux_imp exec foo
'
test_expect_success 'flux-imp exec returns error with no input' '
	test_must_fail $flux_imp exec shell arg < /dev/null
'
test_expect_success 'flux-imp exec returns error with bad input ' '
	echo foo | test_must_fail $flux_imp exec shell arg
'
test_expect_success 'flux-imp exec returns error with bad JSON input ' '
	echo "{}" | test_must_fail $flux_imp exec shell arg
'
test_expect_success 'flux-imp exec returns error with invalid JSON input ' '
	echo "{" | test_must_fail $flux_imp exec shell arg
'

#  Now run the expected failure tests above with a helper of /usr/bin/cat:
export FLUX_IMP_EXEC_HELPER=cat
test_expect_success 'flux-imp exec returns error with no input' '
	test_must_fail $flux_imp exec shell arg < /dev/null
'
test_expect_success 'flux-imp exec returns error with bad input ' '
	echo foo | test_must_fail $flux_imp exec shell arg
'
test_expect_success 'flux-imp exec returns error with bad JSON input ' '
	echo "{}" | test_must_fail $flux_imp exec shell arg
'
test_expect_success 'flux-imp exec returns error with invalid JSON input ' '
	echo "{" | test_must_fail $flux_imp exec shell arg
'
unset FLUX_IMP_CONFIG_PATTERN
unset FLUX_IMP_EXEC_HELPER

test_expect_success 'create configs for flux-imp exec and signer' '
	cat <<-EOF >no-unpriv-exec.toml &&
	allow-sudo = true
	[sign]
	max-ttl = 30
	default-type = "none"
	allowed-types = [ "none" ]
	[exec]
	allowed-users = [ "$(whoami)" ]
	allowed-shells = [ "id", "echo" ]
	EOF
	cat <<-EOF >sign-none.toml &&
	allow-sudo = true
	[sign]
	max-ttl = 30
	default-type = "none"
	allowed-types = [ "none" ]
	[exec]
	allowed-users = [ "$(whoami)" ]
	allowed-shells = [ "id", "echo", "$(pwd)/sleeper.sh",
	                   "$(pwd)/printenv.sh", "$(pwd)/linger.sh",
	                   "$(pwd)/selfkill.sh", "$(pwd)/keyring.sh" ]
	allow-unprivileged-exec = true
	EOF
	sed "s|allow-unprivileged-exec = true|&\\
	allowed-environment = [ \"SITE_VAR\", \"SITE_GLOB_*\" ]|" \
	    sign-none.toml >sign-none-env.toml &&
	cat <<-EOF >sign-none-allowed-munge.toml &&
	allow-sudo = true
	[sign]
	max-ttl = 30
	default-type = "none"
	allowed-types = [ "munge" ]
	[exec]
	allowed-users = [ "$(whoami)" ]
	allowed-shells = [ "id", "echo" ]
	allow-unprivileged-exec = true
	EOF
	cp sign-none.toml pam-test.toml &&
	cat <<-EOF >>pam-test.toml
	pam-support = true
	EOF
'
test_expect_success 'flux-imp exec fails in unprivileged mode by default' '
	( export FLUX_IMP_CONFIG_PATTERN=no-unpriv-exec.toml  &&
	  fake_imp_input foo | \
		test_must_fail $flux_imp exec echo good >noexec.out 2>&1
	) &&
	grep "IMP not installed setuid" noexec.out
'
test_expect_success 'flux-imp exec works in unprivileged mode if configured' '
	( export FLUX_IMP_CONFIG_PATTERN=sign-none.toml  &&
	  fake_imp_input foo | $flux_imp exec echo good >works.out
	) &&
	cat >works.expected <<-EOF &&
	good
	EOF
	test_cmp works.expected works.out
'
test_expect_success 'flux-imp exec works in unprivileged mode with helper' '
	( export FLUX_IMP_CONFIG_PATTERN=sign-none.toml  &&
	  export FLUX_IMP_EXEC_HELPER=$(pwd)/helper.sh &&
	  $flux_imp exec echo good-again >works-helper.out
	) &&
	cat >works-helper.expected <<-EOF &&
	good-again
	EOF
	test_cmp works-helper.expected works-helper.out
'
test_expect_success 'flux-imp exec returns error with invalid helper' '
	( export FLUX_IMP_CONFIG_PATTERN=sign-none.toml &&
	  export FLUX_IMP_EXEC_HELPER="foo bar" &&
	  fake_imp_input foo | \
		test_must_fail $flux_imp exec echo good >badhelper.out 2>&1
	) &&
	test_debug "cat badhelper.out" &&
	grep "imp: popen:" badhelper.out
'
test_expect_success 'flux-imp returns error with empty helper' '
	( export FLUX_IMP_CONFIG_PATTERN=sign-none.toml &&
	  export FLUX_IMP_EXEC_HELPER="" &&
	  fake_imp_input foo | \
		test_must_fail $flux_imp exec echo OK >emptyhelper.out 2>&1
	) &&
	test_debug "cat emptyhelper.out" &&
	grep "FLUX_IMP_EXEC_HELPER is empty" emptyhelper.out
'
test_expect_success 'flux-imp exec fails when helper exits with nonzero status' '
	( export FLUX_IMP_CONFIG_PATTERN=sign-none.toml  &&
	  export FLUX_IMP_EXEC_HELPER=$(pwd)/helper.sh &&
	  export IMP_HELPER_FAIL=1 &&
	  test_must_fail $flux_imp exec echo foo >badhelper.log 2>&1
	) &&
	test_debug "cat badhelper.log" &&
	grep "helper.*failed" badhelper.log
'
test_expect_success 'flux-imp exec fails when signature type not allowed' '
	( export FLUX_IMP_CONFIG_PATTERN=./sign-none-allowed-munge.toml  &&
	  fake_imp_input foo | \
	    test_must_fail $flux_imp exec echo good >badmech.log 2>&1
	) &&
	test_debug "cat badmech.log" &&
	grep "signature validation failed" badmech.log
'
test_expect_success 'flux-imp bails out with no configuration' '
	( export FLUX_IMP_CONFIG_PATTERN=/nosuchthing &&
	  fake_imp_input foo | \
	    test_must_fail $flux_imp exec echo good >badconf.log 2>&1
	) &&
	grep -i "Failed to load configuration" badconf.log
'
test_expect_success 'flux-imp exec fails with invalid stdin input' '
	( export FLUX_IMP_CONFIG_PATTERN=sign-none.toml &&
	  echo foo | \
	    test_must_fail $flux_imp exec echo good >badjson.log 2>&1
	) &&
	grep -i "invalid json input" badjson.log
'
test_expect_success 'flux-imp exec: shell must be in allowed users' '
	sed "s/allowed-users =//" sign-none.toml > sign-none-nousers.toml &&
	( export FLUX_IMP_CONFIG_PATTERN=sign-none-nousers.toml &&
	  fake_imp_input foo | \
	    test_must_fail $flux_imp exec echo good >nousers.log 2>&1
	) &&
	grep -i "not in allowed-users list" nousers.log
'
#  The IMP inherits its environment from the unprivileged instance owner
#  and passes it to a job shell running as a different user. Only the
#  allowlist should survive.
imp_exec_printenv() {
	toml=$1 && shift &&
	fake_input_sign_none | \
	  env FLUX_IMP_CONFIG_PATTERN=$toml "$@" \
	    $flux_imp exec $(pwd)/printenv.sh arg
}
test_expect_success 'flux-imp exec passes required environment to shell' '
	imp_exec_printenv sign-none.toml \
	    FLUX_URI=local:///test/uri \
	    FLUX_KVS_NAMESPACE=job-1234 \
	    FLUX_EXEC_CONSTRAINED_RESOURCES=1 >env-ok.out &&
	grep "^FLUX_URI=local:///test/uri$" env-ok.out &&
	grep "^FLUX_KVS_NAMESPACE=job-1234$" env-ok.out &&
	grep "^FLUX_EXEC_CONSTRAINED_RESOURCES=1$" env-ok.out
'
test_expect_success 'flux-imp exec sets a default PATH' '
	imp_exec_printenv sign-none.toml PATH=/evil >env-path.out &&
	grep "^PATH=/usr/sbin:/usr/bin:/sbin:/bin$" env-path.out
'
#  A side installation may need its own PATH, so the default is set
#  before the allowlist is applied and PATH may be named there.
test_expect_success 'flux-imp exec allows PATH in allowed-environment' '
	sed "s|allow-unprivileged-exec = true|&\\
	allowed-environment = [ \"PATH\" ]|" \
	    sign-none.toml >sign-none-path.toml &&
	imp_exec_printenv sign-none-path.toml \
	    PATH=/opt/flux/bin:/usr/bin >env-path-ok.out &&
	grep "^PATH=/opt/flux/bin:/usr/bin$" env-path-ok.out
'
test_expect_success 'flux-imp exec does not leak environment to shell' '
	imp_exec_printenv sign-none.toml \
	    FLUX_CONNECTOR_PATH=/evil \
	    FLUX_MODULE_PATH=/evil \
	    FLUX_EXEC_PATH_PREPEND=/evil \
	    FLUX_PYTHONPATH_PREPEND=/evil \
	    FLUX_LUA_PATH_PREPEND=/evil \
	    OTHER_VAR=leaked >env-scrub.out &&
	test_debug "cat env-scrub.out" &&
	test_expect_code 1 grep "^FLUX_CONNECTOR_PATH=" env-scrub.out &&
	test_expect_code 1 grep "^FLUX_MODULE_PATH=" env-scrub.out &&
	test_expect_code 1 grep "_PREPEND=" env-scrub.out &&
	test_expect_code 1 grep "^OTHER_VAR=" env-scrub.out
'
test_expect_success 'flux-imp exec extends environment with allowed-environment' '
	imp_exec_printenv sign-none-env.toml \
	    SITE_VAR=good \
	    SITE_GLOB_ONE=good \
	    SITE_VAR_BAD=bad \
	    OTHER_VAR=bad >env-ext.out &&
	test_debug "cat env-ext.out" &&
	grep "^SITE_VAR=good$" env-ext.out &&
	grep "^SITE_GLOB_ONE=good$" env-ext.out &&
	test_expect_code 1 grep "^SITE_VAR_BAD=" env-ext.out &&
	test_expect_code 1 grep "^OTHER_VAR=" env-ext.out
'
#  N.B. the variables under test are set with env(1) inside the sudo
#  command rather than as sudo VAR=val arguments, so that they reach the
#  IMP regardless of the env_reset and env_delete settings in sudoers.
#  Otherwise sudo may strip them and the test would pass vacuously.
test_expect_success SUDO 'flux-imp exec does not leak environment under sudo' '
	fake_input_sign_none | \
	  $SUDO FLUX_IMP_CONFIG_PATTERN=sign-none.toml \
	    env FLUX_URI=local:///test/uri \
	        FLUX_CONNECTOR_PATH=/evil \
	        OTHER_VAR=leaked \
	      $flux_imp exec $(pwd)/printenv.sh arg >env-sudo.out &&
	test_debug "cat env-sudo.out" &&
	grep "^FLUX_URI=local:///test/uri$" env-sudo.out &&
	test_expect_code 1 grep "^FLUX_CONNECTOR_PATH=" env-sudo.out &&
	test_expect_code 1 grep "^OTHER_VAR=" env-sudo.out
'
#  The job shell must not share the session keyring of the IMP caller,
#  and the new keyring must be owned by the job user rather than root.
test_expect_success SUDO,KEYCTL \
	'flux-imp exec runs shell in a new session keyring' '
	fake_input_sign_none | \
	  $SUDO FLUX_IMP_CONFIG_PATTERN=sign-none.toml \
	    $KEYCTL session - ./keyring-caller.sh keyring-caller.out \
	      $flux_imp exec $(pwd)/keyring.sh arg >keyring.out &&
	test_debug "cat keyring-caller.out keyring.out" &&
	caller=$(cat keyring-caller.out) &&
	shell=$(sed -n "s/^id=//p" keyring.out) &&
	test -n "$caller" &&
	test -n "$shell" &&
	test "$shell" != "$caller" &&
	grep "^uid=$(id -u)$" keyring.out
'
test_expect_success SUDO 'flux-imp exec: user must be in allowed-shells' '
	test_must_fail imp_exec_sign_none printf good >badshell.log 2>&1 &&
	test_debug "cat badshell.log" &&
	grep -i "not in allowed-shells" badshell.log
'
test_expect_success SUDO 'flux-imp exec works under sudo' '
	imp_exec_sign_none id -u >id-sudo.out &&
	test_debug "echo expecting uid=$(id -u), got $(cat id-sudo.out)" &&
	id -u > id-sudo.expected &&
        test_cmp id-sudo.expected id-sudo.out
'
test_expect_success 'flux-imp exec sets FLUX_IMP_EXEC_USERID' '
	( export FLUX_IMP_CONFIG_PATTERN=sign-none.toml &&
	  fake_imp_input foo | \
	    $flux_imp exec $(pwd)/printenv.sh arg >userid.out
	) &&
	grep "^FLUX_IMP_EXEC_USERID=$(id -u)$" userid.out
'
test_expect_success 'flux-imp exec overwrites inherited FLUX_IMP_EXEC_USERID' '
	( export FLUX_IMP_CONFIG_PATTERN=sign-none.toml &&
	  export FLUX_IMP_EXEC_USERID=0 &&
	  fake_imp_input foo | \
	    $flux_imp exec $(pwd)/printenv.sh arg >userid-forged.out
	) &&
	test_debug "grep FLUX_IMP_EXEC_USERID userid-forged.out" &&
	grep "^FLUX_IMP_EXEC_USERID=$(id -u)$" userid-forged.out &&
	test_expect_code 1 grep "^FLUX_IMP_EXEC_USERID=0$" userid-forged.out
'
#  The environment allowlist drops an inherited FLUX_IMP_EXEC_USERID on
#  its own, so name the variable in allowed-environment to ensure it
#  survives the rebuild. This is what the IMP must overwrite.
test_expect_success 'flux-imp exec overwrites allowed FLUX_IMP_EXEC_USERID' '
	sed "s|allow-unprivileged-exec = true|&\\
	allowed-environment = [ \"FLUX_IMP_EXEC_USERID\" ]|" \
	    sign-none.toml >sign-none-uid.toml &&
	( export FLUX_IMP_CONFIG_PATTERN=sign-none-uid.toml &&
	  export FLUX_IMP_EXEC_USERID=0 &&
	  fake_imp_input foo | \
	    $flux_imp exec $(pwd)/printenv.sh arg >userid-allowed.out
	) &&
	test_debug "grep FLUX_IMP_EXEC_USERID userid-allowed.out" &&
	grep "^FLUX_IMP_EXEC_USERID=$(id -u)$" userid-allowed.out &&
	test_expect_code 1 grep "^FLUX_IMP_EXEC_USERID=0$" userid-allowed.out
'
test_expect_success SUDO 'flux-imp exec sets FLUX_IMP_EXEC_USERID under sudo' '
	imp_exec_sign_none $(pwd)/printenv.sh arg >userid-sudo.out &&
	grep "^FLUX_IMP_EXEC_USERID=$(id -u)$" userid-sudo.out
'
test_expect_success SUDO 'flux-imp exec passes more than one argument to shell' '
	imp_exec_sign_none id --zero --user >id-sudo2.out &&
	test_debug "echo expecting uid=$(id -u), got $(cat -v id-sudo2.out)" &&
	id --zero --user > id-sudo2.expected &&
        test_cmp id-sudo2.expected id-sudo2.out
'
test "$chain_lint" = "t" || test_set_prereq NO_CHAIN_LINT
test_expect_success SUDO,NO_CHAIN_LINT 'flux-imp exec: setuid IMP lingers' '
	imp_exec_sign_none $(pwd)/sleeper.sh 15 >linger.out 2>&1 &
	imp_pid=$! &&
	test_when_finished "rm -f sleeper.pid" &&
	wait_for_file sleeper.pid &&
        test_debug "cat sleeper.pid"
	test -f sleeper.pid &&
	pid=$(cat sleeper.pid) &&
	test $(ps --no-header -o comm -p ${pid}) = "flux-imp" &&
	kill -TERM $pid &&
	test_expect_code 143 wait $imp_pid
'
test_expect_success SUDO,NO_CHAIN_LINT 'flux-imp exec: SIGUSR1 sends SIGKILL' '
	imp_exec_sign_none $(pwd)/sleeper.sh 15 >sigkill.out 2>&1 &
	imp_pid=$! &&
	test_when_finished "rm -f sleeper.pid" &&
	wait_for_file sleeper.pid &&
	test -f sleeper.pid &&
	pid=$(cat sleeper.pid) &&
	kill -USR1 $pid &&
	test_expect_code 137 wait $imp_pid
'
#  SIGUSR2 is blocked in the IMP since it is not a forwarded signal
test_expect_success SUDO 'flux-imp exec: exits when child killed by SIGUSR2' '
	fake_input_sign_none >selfkill.in &&
	test_expect_code 140 timeout 10 \
		$SUDO FLUX_IMP_CONFIG_PATTERN=sign-none.toml \
		$flux_imp exec $(pwd)/selfkill.sh USR2 <selfkill.in
'
# Notes about cgroup kill testing below:
# - systemd-run is used as a convenient way to execute the IMP inside a
#   cgroup named with imp-shell prefix defined in RFC 15.
# - systemd-run is run with --collect so that a failure shouldn't leave
#   a stale transient unit on the system
# - systemd-run is run under sudo instead of `systemd-run sudo flux-imp`
#   because the IMP will send SIGKILL to all processes except itself in the
#   cgroup.procs file. If run directly under sudo, then sudo is a parent of
#   the IMP in the cgroup and gets SIGKILLed.
#
command -v systemd-run >/dev/null 2>&1  \
  && test_have_prereq SUDO \
  && $SUDO systemd-run --collect /bin/true >/dev/null 2>&1 \
  && test_set_prereq SYSTEMD_RUN

test_expect_success SUDO,NO_CHAIN_LINT,SYSTEMD_RUN \
	'flux-imp exec: SIGURS1 sends SIGKILL using cgroup kill' '
	FLUX_IMP_CONFIG_PATTERN=$(pwd)/sign-none.toml \
	  fake_imp_input foo | \
		$SUDO systemd-run --collect --scope \
			--unit=imp-shell-$$ \
			-E FLUX_IMP_CONFIG_PATTERN=sign-none.toml \
				$flux_imp exec $(pwd)/sleeper.sh 5 &
	pid=$! &&
	test_when_finished "rm -f sleeper.pid" &&
	wait_for_file sleeper.pid &&
	kill -USR1 $(cat sleeper.pid) &&
	test_expect_code 137 wait $pid
'

test_have_prereq SUDO &&
 $SUDO mkdir $CGROUP_PATH &&
 test_set_prereq CGROUPFS &&
 cleanup "$SUDO rmdir $CGROUP_PATH"

cat <<'EOF' >run-in-cgroup.sh
#!/bin/sh
path=$1
shift
test -d $path || mkdir -p $path &&
echo "moving pid $$ to $path" >&2 &&
echo $$ >${path}/cgroup.procs &&
echo "running $@ as $(id -u)" >&2 &&
exec "$@"
EOF
chmod +x run-in-cgroup.sh

test_have_prereq SUDO &&
 $SUDO ./run-in-cgroup.sh $CGROUP_PATH cat /proc/self/cgroup &&
 test_set_prereq CGROUP_WRITABLE


#  Rewrite sleeper script so it results in a hierarchy of processes
cat <<EOF>sleeper.sh
#!/bin/sh
printf "\$PPID\n" >$(pwd)/sleeper.pid
(/bin/sleep "\$@")
EOF
chmod +x sleeper.sh

test_expect_success SUDO,CGROUPFS,NO_CHAIN_LINT,CGROUP_WRITABLE \
	'flux-imp exec: SIGUSR1 sends SIGKILL via cgroup kill' '
	fake_input_sign_none | \
		$SUDO FLUX_IMP_CONFIG_PATTERN=sign-none.toml \
			./run-in-cgroup.sh "$CGROUP_PATH" \
				$flux_imp exec $(pwd)/sleeper.sh 15 &
	imp_pid=$! &&
	test_when_finished "rm -f sleeper.pid" &&
	wait_for_file sleeper.pid &&
	kill -USR1 $(cat sleeper.pid) &&
	test_expect_code 137 wait $imp_pid &&
	test_must_be_empty ${CGROUP_PATH}/cgroup.procs
'

test_expect_success SUDO,CGROUPFS,NO_CHAIN_LINT,CGROUP_WRITABLE \
	'flux-imp exec: SIGUSR1 waits for cgroup to be empty' '
	fake_input_sign_none | \
		$SUDO FLUX_IMP_CONFIG_PATTERN=sign-none.toml \
			./run-in-cgroup.sh "$CGROUP_PATH" \
				$flux_imp exec $(pwd)/sleeper.sh 15 &
	imp_pid=$! &&
	test_when_finished "rm -f sleeper.pid" &&
	wait_for_file sleeper.pid &&
	kill -TERM $(cat sleeper.pid) &&
	sleep .5 &&
	kill -USR1 $(cat sleeper.pid) &&
	test_expect_code 143 wait $imp_pid &&
	test_must_be_empty ${CGROUP_PATH}/cgroup.procs
'

#  Usage: linger.sh term|ignore
#  Leave a background process in the cgroup and exit. With "term", the
#  process writes SIGTERM to linger.status and exits on SIGTERM. With
#  "ignore", it ignores SIGTERM.
cat <<EOF >linger.sh
#!/bin/sh
printf "\$PPID\n" >$(pwd)/imp.pid
if test "\$1" = "ignore"; then
	action=""
else
	action="echo SIGTERM >$(pwd)/linger.status; exit 0"
fi
sh -c "trap '\$action' TERM; echo \\\$\\\$ >$(pwd)/linger.pid; sleep 3600 & wait" \
	</dev/null >/dev/null 2>&1 &
i=0
while ! test -s $(pwd)/linger.pid && test \$i -lt 100; do
	sleep 0.1
	i=\$((i+1))
done
EOF
chmod +x linger.sh

#  SIGKILL processes in the cgroup via the IMP if it is still running
cleanup_linger() {
	if test -n "$1" && kill -0 $1 2>/dev/null; then
		$SUDO kill -USR1 $(cat imp.pid) &&
		wait $1
	fi
	return 0
}

#  Wait up to $2 seconds for pid $1 to exit
wait_for_exit() {
	count=0 &&
	while kill -0 $1 2>/dev/null; do
	    sleep 0.1
	    count=$((count+1))
	    test $count -gt $(($2*10)) && return 1
	done
	return 0
}

test_expect_success SUDO,CGROUPFS,NO_CHAIN_LINT,CGROUP_WRITABLE \
	'flux-imp exec: SIGTERM is sent to cgroup after shell exits' '
	rm -f imp.pid linger.pid linger.status &&
	fake_input_sign_none | \
		$SUDO FLUX_IMP_CONFIG_PATTERN=sign-none.toml \
			./run-in-cgroup.sh "$CGROUP_PATH" \
				$flux_imp exec $(pwd)/linger.sh term &
	imp_pid=$! &&
	test_when_finished "cleanup_linger $imp_pid" &&
	wait_for_file linger.pid &&
	wait_for_exit $imp_pid 10 &&
	wait $imp_pid &&
	test_debug "cat linger.status" &&
	test "$(cat linger.status)" = "SIGTERM" &&
	test_must_be_empty ${CGROUP_PATH}/cgroup.procs
'
test_expect_success SUDO,CGROUPFS,NO_CHAIN_LINT,CGROUP_WRITABLE \
	'flux-imp exec: waits for process that ignores SIGTERM' '
	rm -f imp.pid linger.pid linger.status &&
	fake_input_sign_none | \
		$SUDO FLUX_IMP_CONFIG_PATTERN=sign-none.toml \
			./run-in-cgroup.sh "$CGROUP_PATH" \
				$flux_imp exec $(pwd)/linger.sh ignore &
	imp_pid=$! &&
	test_when_finished "cleanup_linger $imp_pid" &&
	wait_for_file linger.pid &&
	test_must_fail wait_for_exit $imp_pid 2 &&
	! test -f linger.status &&
	$SUDO kill -USR1 $(cat imp.pid) &&
	wait $imp_pid &&
	test_must_be_empty ${CGROUP_PATH}/cgroup.procs
'

$flux_imp version | grep -q pam || test_set_prereq NO_PAM
test_expect_success NO_PAM,SUDO 'flux-imp exec: fails if not built with PAM but pam-support=true' '
	( export FLUX_IMP_CONFIG_PATTERN=pam-test.toml &&
	  fake_imp_input foo | \
		test_must_fail $SUDO FLUX_IMP_CONFIG_PATTERN=pam-test.toml \
			$flux_imp exec echo ok > pam-err.out 2>&1
	) &&
	test_debug "cat pam-err.out" &&
	grep "IMP was built without --enable-pam" pam-err.out
'
test_done
