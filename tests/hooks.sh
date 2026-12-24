#!/bin/bash
# Registers REAL hooks and lets them run as root and as an account.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/hooks.sh [target/debug]
# Needs deploy/setup/95-extensions.sh to have run.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
users="hookone hooktwo hookthree"
code=/var/cpanel/panelkeel-test module=/var/cpanel/perl5/lib/PanelKeelTest
[ -e /usr/local/cpanel/3rdparty/bin/php ] || { echo "run deploy/setup/95-extensions.sh first" >&2; exit 1; }
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
for f in $code $module $module.pm; do [ ! -e $f ] || { echo "$f already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
pids=()
finish() {
    [ $? = 0 ] || tail -n 30 "$dir"/*.log >&2 || true
    for u in $users; do "$dir/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || kill "${pids[@]}" 2>/dev/null || true
    for u in $users; do getent passwd $u >/dev/null && userdel -r $u 2>/dev/null || true; done
    rm -rf "$dir" $code $module.pm
}
trap finish EXIT
# Outside the build folder, which other users may not be able to open.
install -m 755 "$bin"/{panelkeel-broker,panelkeel-function,panelkeel-runner,panelkeel-extensions,whmapi1,uapi,cpapi2} "$dir/"
for name in manage_hooks hook; do ln -s panelkeel-extensions "$dir/$name"; done
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json
export PANELKEEL_RUNNER_SOCKET=$dir/runner.sock PANELKEEL_SHARED_IP=192.0.2.10
start_runner() {
    SECRET_OF_THE_SERVICE=1 "$dir/panelkeel-runner" 2>>"$dir/runner.log" 9>&- & runner=$!; pids+=($runner)
    for _ in $(seq 50); do [ -S "$PANELKEEL_RUNNER_SOCKET" ] && break; sleep 0.1; done
}
start_runner
"$dir/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
for _ in $(seq 50); do [ -S "$PANELKEEL_USER_SOCKET" ] && break; sleep 0.1; done

failed=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1: $2"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "[$3] is not in [$2]"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else bad "$1" "[$3] is in [$2]"; fi; }
whm() { "$dir/whmapi1" --output=json "$@"; }
why() { "$dir/whmapi1" --output=json "$@" | python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["result"], m["reason"])'; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@"; }
manage() { "$dir/manage_hooks" "$@" 2>&1 || true; }
# The value at a path like data.user in line N of a file with one JSON text per line.
at() { sed -n "$2p" "$1" | python3 -c 'import json,sys
v=json.load(sys.stdin)
for k in sys.argv[1].split("."): v=v[k]
print(v)' "$3"; }

mkdir -m 755 $code $code/open; mkdir -m 1777 $code/seen
cat > $code/hook.php <<'P'
#!/usr/local/cpanel/3rdparty/bin/php -q
<?php
// As in the documented example: reads what is there at once, without waiting for more.
$stdin = fopen('php://stdin', 'r'); stream_set_blocking($stdin, 0); $raw = '';
while (($line = fgets($stdin, 1024)) !== false) { $raw .= trim($line); }
$input = json_decode($raw, true);
$one = fn($event, $stage, $argument, $more = []) => $more + ['category' => 'Whostmgr', 'event' => $event,
    'stage' => $stage, 'hook' => __FILE__ . " $argument", 'exectype' => 'script'];
if (in_array('--describe', $argv)) {
    echo json_encode([$one('Accounts::Create', 'post', '--add'), $one('Accounts::Remove', 'pre', '--remove', ['blocking' => 1])]);
    exit;
}
file_put_contents('/var/cpanel/panelkeel-test/seen/php', json_encode(['arguments' => $argv, 'uid' => posix_getuid(),
    'groups' => posix_getgroups(), 'environment' => getenv(), 'input' => $input]) . "\n", FILE_APPEND);
if (in_array('--remove', $argv) && file_exists('/var/cpanel/panelkeel-test/keep')) { echo 'BAILOUT The invoice is open'; exit; }
if (in_array('--more', $argv) && $input['context']['stage'] == 'pre' && file_exists('/var/cpanel/panelkeel-test/refuse')) { echo 'BAILOUT Not today'; exit; }
echo '1 fine';
P
cat > $module.pm <<'P'
package PanelKeelTest;
use strict; use warnings; use JSON;
sub describe {
    return [
        { category => 'Passwd', event => 'ChangePasswd', stage => 'pre', hook => 'PanelKeelTest::password',
          exectype => 'module', blocking => 1 },
        { category => 'Cpanel', event => 'UAPI::Variables::get_user_information', stage => 'post',
          hook => 'PanelKeelTest::after', exectype => 'module' },
    ];
}
sub password {
    my ($context, $data) = @_;
    print "This text is not the answer\n";
    die "BAILOUT Too weak" if $data->{new_password} =~ /weak/;
    return (1, "$context->{event} for $data->{user}");
}
sub after {
    my ($context, $data) = @_;
    open my $f, '>>', '/var/cpanel/panelkeel-test/seen/module' or die $!;
    print $f encode_json({ uid => $<, user => $data->{user}, output => $data->{output}, args => $data->{args} }), "\n";
    return (1, 'ok');
}
1;
P
cat > $code/plain.sh <<'P'
#!/bin/sh
echo "$(id -u) $(id -G) $1" >> "/var/cpanel/panelkeel-test/seen/$1"
echo "1 ok"
P
chmod 755 $code/hook.php $code/plain.sh
seen=$code/seen

echo "== Registration"
out=$(manage add script $code/hook.php)
has "a script describes its hooks" "$out" "Added hook for Whostmgr::Accounts::Create to hooks registry"
has "both of them" "$out" "Added hook for Whostmgr::Accounts::Remove to hooks registry"
has "not twice" "$(manage add script $code/hook.php)" "registered already"
has "a module describes its hooks" "$(manage add module PanelKeelTest)" "Added hook for Passwd::ChangePasswd to hooks registry"
own="--manual --category Cpanel --event UAPI::Variables::get_user_information"
manage add script $code/plain.sh $own --stage pre --action=account >/dev/null
manage add script $code/plain.sh $own --stage=pre --action root --escalateprivs 1 >/dev/null
manage add script $code/plain.sh --manual 1 --category Cpanel --event Api2::SubDomain::listsubdomains --stage post --action older >/dev/null
has "an event that never comes" "$(manage add script $code/plain.sh --manual --category Whostmgr --event Server::Type::Change::enable --stage pre --action never)" "will not run"
lacks "the event of an update comes" "$(manage add script $code/plain.sh --manual --category System --event upcp --stage pre --action upcp)" "will not run"
for e in Accounts::Modify Accounts::set_shell; do for s in pre post; do
    lacks "$e, $s" "$(manage add script $code/hook.php --manual --category Whostmgr --event $e --stage $s --blocking 1 --action=--more)" "will not run"
done; done
manage add script $code/hook.php --manual --category ModSecurity --event ModSecurity::modsec_set_setting --stage pre --action=--more >/dev/null
has "the list for people" "$(manage list)" "hook: $code/hook.php --add"
is "the list for programs" "$(manage list --output=JSON | python3 -c 'import json,sys; print(json.load(sys.stdin)["Whostmgr"]["Accounts::Remove"][0]["blocking"])')" 1
is "the list of the API" "$(whm list_hooks | python3 -c 'import json,sys; print(*[c["category"] for c in json.load(sys.stdin)["data"]["categories"]])')" "Cpanel ModSecurity Passwd System Whostmgr"

echo "== Events of the server"
is "an account" "$(why createacct username=hookone domain=hookone.example password=first-long-pass)" "1 Account Creation Ok"
whm createacct username=hooktwo domain=hooktwo.example password=second-long-pass >/dev/null
is "the hook knows its domain" "$(at $seen/php 1 input.data.domain)" hookone.example
is "it knows its event" "$(at $seen/php 1 input.context.event) $(at $seen/php 1 input.context.stage)" "Accounts::Create post"
is "it runs as root" "$(at $seen/php 1 uid)" 0
lacks "without the environment of the service" "$(at $seen/php 1 environment)" SECRET_OF_THE_SERVICE
lacks "without the password" "$(cat $seen/php)" first-long-pass
touch $code/keep
has "a script refuses" "$(why removeacct username=hookone)" "0 A hook on this server refused this: The invoice is open"
is "the account is still there" "$(id -u hookone >/dev/null 2>&1 && echo yes)" yes
has "a module refuses" "$(why passwd user=hookone password=weak-but-long)" "0 A hook on this server refused this: Too weak"
has "and agrees" "$(why passwd user=hookone password=third-long-pass)" "1 "
lacks "passwords stay out of the log" "$(cat "$dir"/*.log)" -long-pass
last() { tail -n 1 $seen/php > "$dir/last"; at "$dir/last" 1 "$1"; }
has "a change of an account" "$(why modifyacct user=hookone contactemail=one@hookone.example)" "1 "
is "its event" "$(last input.context.event) $(last input.context.stage)" "Accounts::Modify post"
is "it names the account" "$(last input.data.user)" hookone
touch $code/refuse
has "it can refuse a change" "$(why modifyacct user=hookone contactemail=two@hookone.example)" "0 A hook on this server refused this: Not today"
lacks "which then did not happen" "$(whm accountsummary user=hookone)" two@hookone.example
before=$(wc -l < $seen/php)
as hookone "$dir/uapi" --output=json DomainInfo list_domains >/dev/null
is "nothing for other functions" "$(wc -l < $seen/php)" "$before"
rm $code/refuse
is "an event by hand" "$("$dir/hook" --category=System --event=upcp --stage=pre) $(wc -l < $seen/upcp)" "Hooks that ran: 1 1"

echo "== Functions of an account"
uid=$(id -u hookone) gid=$(id -g hookone)
as hookone "$dir/uapi" --output=json Variables get_user_information name=domain >/dev/null
is "the hook runs as the account" "$(cat $seen/account)" "$uid $gid account"
is "with root's rights only where it says so" "$(cat $seen/root)" "0 0 root"
is "a module too" "$(at $seen/module 1 uid) $(at $seen/module 1 user) $(at $seen/module 1 args.name)" "$uid hookone domain"
is "it gets the answer" "$(at $seen/module 1 output.domain)" hookone.example
as hookone "$dir/cpapi2" --output=json SubDomain listsubdomains >/dev/null
is "the older interface has its own event" "$(cat $seen/older)" "$uid $gid older"

echo "== Attacks"
has "a customer cannot register" "$(as hookone "$dir/manage_hooks" add script $code/plain.sh --manual --category Whostmgr --event Accounts::Create --stage pre 2>&1 || true)" "may only be executed by root"
send() { as "$1" python3 - "$2" "$3" <<'P'
import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n"); print(s.makefile().readline().strip() or "closed")
except OSError as e:
    print("closed", e)
P
}
add='{"hooks":{"add":{"category":"Whostmgr","event":"Accounts::Create","stage":"pre","kind":"script","hook":"/bin/sh","check":null,"rollback":null,"blocking":false,"escalate":false,"weight":null,"notes":""}}}'
has "not at the panel's socket" "$(send hookone "$PANELKEEL_SOCKET" "{\"auth\":\"local_root\",\"op\":$add}")" closed
has "not at the open socket" "$(send hookone "$PANELKEEL_USER_SOCKET" "{\"auth\":\"local_user\",\"op\":$add}")" access_denied
job='{"job":{"program":"/usr/bin/id","args":[],"env":{},"folder":"/","user":null,"time_limit":{"secs":5,"nanos":0},"most_output":1000},"input":0}'
has "not at the runner" "$(send hookone "$PANELKEEL_RUNNER_SOCKET" "$job")" closed
chmod 666 "$PANELKEEL_RUNNER_SOCKET"
has "not even if somebody opens its socket" "$(send hookone "$PANELKEEL_RUNNER_SOCKET" "$job")" closed
chmod 600 "$PANELKEEL_RUNNER_SOCKET"
token=$(whm api_token_create token_name=reseller acl-1=create-acct acl-2=kill-acct acl-3=cpanel-api acl-4=thirdparty | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["token"])')
list=$(python3 - "$PANELKEEL_SOCKET" "$token" <<'P'
import json, socket, sys
for op in ("list", {"remove": {"id": "x"}}, {"reorder": {"ids": ["x"]}}, {"describe": {"kind": "script", "code": "/bin/sh"}}):
    s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
    auth = {"token": {"user": "root", "token": sys.argv[2], "ip": "127.0.0.1"}}
    s.sendall(json.dumps({"auth": auth, "op": {"hooks": op}}).encode() + b"\n")
    print(json.loads(s.makefile().readline())["Err"]["missing_privilege"])
P
)
is "administrators with some rights cannot touch hooks" "$(echo $list)" "all all all all"
home=$(getent passwd hookone | cut -d: -f6)
printf '#!/bin/sh\nid >/tmp/panelkeel-stolen\n' > "$home/evil"; chmod 755 "$home/evil"; chown root:root "$home/evil"
manual="--manual --category Whostmgr --event Accounts::Create --stage pre"
has "root's file in a home directory is no hook" "$(manage add script "$home/evil" $manual)" "cannot be a hook"
ln -s "$home/evil" $code/link
has "nor is a link to it" "$(manage add script $code/link $manual)" "cannot be a hook"
cp $code/plain.sh $code/open/; chown hookone $code/open
has "nor a file in a folder of a customer" "$(manage add script $code/open/plain.sh $manual)" "cannot be a hook"
chown root $code/open; chmod 775 $code/open/plain.sh
has "nor a file that a group can change" "$(manage add script $code/open/plain.sh $manual)" "cannot be a hook"
chmod 755 $code/open/plain.sh
manage add script $code/open/plain.sh $manual --action=swapped >/dev/null
chown hookone $code/open/plain.sh; rm $code/keep
has "a hook that changed hands is skipped" "$(why removeacct username=hooktwo) $(why createacct username=hooktwo domain=hooktwo.example password=second-long-pass)" "1 Account Creation Ok"
is "it did not run" "$(ls $seen/swapped 2>/dev/null)" ""
is "nor did the customer's program" "$(ls /tmp/panelkeel-stolen 2>/dev/null)" ""
# The text of a customer is data, never a command.
as hookone "$dir/uapi" --output=json Variables get_user_information 'name=$(id>/tmp/panelkeel-stolen);`id`' >/dev/null
is "a customer's text is not run" "$(ls /tmp/panelkeel-stolen 2>/dev/null)" ""

echo "== Without the runner"
kill $runner; wait $runner 2>/dev/null || true
has "what must be asked first does not happen" "$(why removeacct username=hookone)" "0 A hook on this server refused this: A program that must agree to it could not be started."
has "the rest goes on" "$(why createacct username=hookthree domain=hookthree.example password=third-long-pass)" "1 "
start_runner
has "and works again after" "$(why removeacct username=hookthree)" "1 "
out=$(manage delete script $code/hook.php)
has "hooks can be deleted" "$out" "Deleted hook $code/hook.php --add"
lacks "and are gone" "$(manage list)" "hook.php --add"
[ $failed = 0 ] && echo "all checks passed"
exit $failed
