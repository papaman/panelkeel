#!/bin/bash
# Greylisting, viruses in mail and files, rules of other providers, and settings that harden the server, on REAL servers,
# with attacks from another account and other addresses.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/protection.sh [target/debug]
# Changes this machine's root password, sshd, PAM, Apache, Exim, Dovecot and ClamAV while it runs, and puts all back.
# Build first: cargo build --workspace. Needs iproute2, zip, traceroute and a compiler.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
# shellcheck source=tests/protection-servers.sh
. "$(dirname "$0")/protection-servers.sh"
own_dns "$0" "$@"
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/panelkeel-greylist" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
[ ! -d /run/systemd/system ] || { echo "this test starts the services itself, so it needs a machine without systemd, such as a container" >&2; exit 1; }
for p in ip zip traceroute gcc clamd systemd-socket-activate; do command -v $p >/dev/null || { echo "$p is missing" >&2; exit 1; }; done
users="prtone prttwo" admin=prtadmin
for u in $users $admin; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
mail_is_free; protection_is_free
made="/etc/panelkeel /etc/panelkeel-waf /run/panelkeel /usr/libexec/panelkeel /etc/ssh/sshd_config.d/00-panelkeel.conf
    /etc/ssh/sshd_config.d/01-panelkeel-passwords.conf /etc/pam.d/sshd.before-panel /etc/apache2/mods-available/security2.conf.before-panel
    /etc/apparmor.d/panelkeel-jailshell /etc/security/limits.d/90-panelkeel.conf /run/panelkeel-watch.sock"
for f in $made; do [ ! -e "$f" ] || { echo "$f already exists" >&2; exit 1; }; done
[ ! -s /root/.ssh/authorized_keys ] || { echo "root has SSH keys, and this test needs a server without" >&2; exit 1; }
changed="/etc/shadow /etc/pam.d/sshd /etc/shells /etc/apache2/mods-available/security2.conf"
server=198.51.100.1
! (exec 3<>/dev/tcp/127.0.0.1/80) 2>/dev/null || { echo "stop Apache first, this test starts its own" >&2; exit 1; }
! pgrep -f "php-fpm: master" >/dev/null || { echo "stop PHP-FPM first, this test starts its own" >&2; exit 1; }
dir=$(mktemp -d); chmod 755 "$dir"; broker=; started=()
install -m 755 "$bin/panelkeel-broker" "$bin/panelkeel-function" "$bin/panelkeel-files" "$bin/panelkeel-web" "$bin/panelkeel-watch" "$dir/"
# The setup scripts restart services with it. Here, this script does.
mkdir "$dir/path"; printf '#!/bin/sh\nexit 0\n' > "$dir/path/systemctl"; chmod 755 "$dir/path/systemctl"
export PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=$server PANELKEEL_NETWORK=/proc/$$/ns/net
# Only Debian and its relatives have this list.
overrides() { ! command -v dpkg-statoverride >/dev/null || dpkg-statoverride --list; }
overrides=$(overrides)
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 15 "$dir"/*.log >&2 || true
    whm panelkeel_set_hardening compilers=1 traceroute=1 shell_limits=0 >/dev/null 2>&1 || true
    for u in $users; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    [ -z "$broker" ] || { kill "$broker"; wait "$broker"; } 2>/dev/null || true
    mail_stop; protection_stop
    # Only what this script started.
    for pid in "${started[@]}"; do { kill "$pid"; wait "$pid"; } 2>/dev/null || true; done
    apache2ctl stop >/dev/null 2>&1 || true
    [ -z "${gate:-}" ] || stop_gate
    for t in guard access; do nft delete table inet panelkeel_$t 2>/dev/null || true; done
    ip netns del prtaway 2>/dev/null || true
    for u in $users; do
        rm -f /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    userdel $admin 2>/dev/null || true; groupdel panelkeel-compilers 2>/dev/null || true
    for f in $changed; do [ ! -e "$dir/old$f" ] || cp -p "$dir/old$f" "$f"; done
    # shellcheck disable=SC2086
    rm -rf "$dir" $made
}
trap finish EXIT

failed=0
ok() { echo "ok   $1${PANELKEEL_TEST_TIME:+ ($SECONDS)}"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:400}"; failed=1; [ -z "${PANELKEEL_TEST_STOP:-}" ] || exit 1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3] in [$2]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"]) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
pick() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }
# With the path of a customer, not that of root.
as() { local u=$1; shift; HOME=/home/$u PATH=/usr/local/bin:/usr/bin:/bin setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --init-groups "$@" 9>&-; }
away() { ip netns exec prtaway "$@" 9>&-; }

# ---- the services ----
for f in $changed; do [ ! -e "$f" ] || { mkdir -p "$dir/old${f%/*}"; cp -p "$f" "$dir/old$f"; }; done
setup() { env PATH="$dir/path:$PATH" "${@:2}" sh -eu "deploy/setup/$1" >/dev/null 2>>"$dir/setup.log" || { cat "$dir/setup.log" >&2; exit 1; }; }
setup 10-web.sh
cat > "$dir/dns" <<D
out.example MX 10 mail.out.example
mail.out.example A 198.51.100.20
listed.example MX 10 mail.out.example
listed.example TXT v=spf1 ip4:198.51.100.21 -all
D
mail_on=0.0.0.0 mail_start
setup 60-security.sh
protection_start

ip netns add prtaway
ip link add prtsrv type veth peer name prtcli netns prtaway
ip addr add $server/24 dev prtsrv; ip link set prtsrv up
ip -n prtaway link set lo up; ip -n prtaway link set prtcli up
for n in 20 21 22 23; do ip -n prtaway addr add 198.51.100.$n/24 dev prtcli; done

# As its socket unit has it.
systemd-socket-activate --accept --inetd -l /run/panelkeel-watch.sock -E CURL_CA_BUNDLE="$dir/rules-cert.pem" -E no_proxy=rules.example \
    "$dir/panelkeel-watch" 2>"$dir/watch.log" 9>&- & started+=($!)
for _ in $(seq 100); do [ -S /run/panelkeel-watch.sock ] && break; sleep 0.1; done

export PANELKEEL_GUARD_UID=$(id -u panelkeel-guard) PANELKEEL_WEB_UID=$(id -u nobody)
start_broker() {
    install -d -m 0755 /run/panelkeel
    # Without a network of its own, like its unit.
    unshare --net "$dir/panelkeel-broker" 2>>"$dir/broker.log" 9>&- & broker=$!
    for _ in $(seq 100); do [ -S /run/panelkeel/user.sock ] && break; sleep 0.1; done
}
stop_broker() { kill "$broker"; wait "$broker" 2>/dev/null || true; broker=; rm -f /run/panelkeel/*.sock; }
start_broker
# shellcheck source=tests/gate.sh
. tests/gate.sh
for v in /usr/sbin/php-fpm*; do "$v" -F >"$dir/php.log" 2>&1 9>&- & started+=($!); done
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
chown nobody "$dir/key.pem"
PANELKEEL_TLS_CERT=$dir/cert.pem PANELKEEL_TLS_KEY=$dir/key.pem PANELKEEL_CUSTOMER_ADDRESS=$server:20833 PANELKEEL_ADMIN_ADDRESS=$server:20873 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=$server:20823 PANELKEEL_ADMIN_PLAIN_ADDRESS=$server:20863 PANELKEEL_DATABASE_ADDRESS=$server:20853 \
    PANELKEEL_WEBMAIL_ADDRESS=$server:20963 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=$server:20953 \
    setpriv --reuid nobody --regid nogroup --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & started+=($!)
apache2ctl start 2>"$dir/apache.log" 9>&-
for port in 80 2525; do for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null && break; sleep 0.1; done; done

for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=main-secret-1; good "with a mailbox" uapi $u Email/add_pop email=box password=box-secret-1; done
one=/home/prtone two=/home/prttwo

# ---- greylisting ----
cat > "$dir/send.py" <<'P'
# FROM_ADDRESS SENDER RECIPIENT TEXT: prints what the server answers in the end.
import smtplib, sys
source, sender, to, text = sys.argv[1:]
try:
    s = smtplib.SMTP("198.51.100.1", 2525, "mail.out.example", 20, (source, 0))
    s.sendmail(sender, [to], f"From: {sender}\r\nTo: {to}\r\nSubject: Hello\r\n\r\n{text}\r\n"); print("accepted")
except smtplib.SMTPRecipientsRefused as e: print(*list(e.recipients.values())[0])
except smtplib.SMTPResponseException as e: print(e.smtp_code, e.smtp_error)
P
send() { away python3 -I "$dir/send.py" "198.51.100.$1" "$2" "$3" "${4:-Hello}" 2>&1; }
is "mail comes in at once before greylisting" "$(send 20 ann@out.example box@prtone.example)" accepted
good "times" whm save_cpgreylist_config initial_block_time_mins=1 must_try_time_mins=10
good "greylisting on" whm enable_cpgreylist
good "one account goes without" uapi prttwo cPGreyList/disable_all_domains
has "an unknown server has to wait" "$(send 20 ann@out.example box@prtone.example)" "Try again"
waits=$SECONDS
has "at once is too early" "$(send 20 ann@out.example box@prtone.example)" "Try again"
is "the other account's mail does not wait" "$(send 20 ann@out.example box@prttwo.example)" accepted
is "nor what the sender's domain allows" "$(send 21 ann@listed.example box@prtone.example)" accepted
has "a server that it does not allow waits" "$(send 20 ann@listed.example box@prtone.example)" "Try again"
good "a trusted network" whm create_cpgreylist_trusted_host ip=198.51.100.22/32 comment=ours
"$bin/panelkeel-scripts" manage_greylisting --export > "$dir/hosts.json"
good "taken away" whm delete_cpgreylist_trusted_host ip=198.51.100.22
good "and back from the exported list" "$bin/panelkeel-scripts" manage_greylisting --import="$dir/hosts.json"
is "with its comment" "$(whm read_cpgreylist_trusted_hosts | pick '[h["comment"] for h in d["greylist_trusted_hosts"]]')" "['ours']"
trusted() { for _ in $(seq 40); do [ "$(send 22 bea@out.example box@prtone.example)" != accepted ] || return 0; sleep 0.5; done; return 1; }
good "does not wait" trusted
entries=$(whm read_cpgreylist_deferred_entries | pick '[(e["sender_ip"],e["from_addr"],e["to_addr"],e["deferred_count"]) for e in d["greylist_deferred_entries"] if e["from_addr"]=="ann@out.example"]')
has "the administrator sees who waits" "$entries" "('198.51.100.20', 'ann@out.example', 'box@prtone.example', 2)"
ask_grey='import socket; s=socket.socket(socket.AF_UNIX); s.connect("/run/panelkeel-greylist.sock"); s.send(b"all\t203.0.113.1\ta@b.example\tc@prtone.example\n"); print(s.recv(99))'
bad "a customer cannot ask or fill the list" as prttwo python3 -I -c "$ask_grey"
bad "nor read whose mail waits" as prttwo cat /etc/panelkeel-mail/greylist
bad "nor change another account's domain" uapi prttwo cPGreyList/disable_domains domains=prtone.example

# ---- viruses ----
is "the scanner runs" "$(whm panelkeel_virus_settings | pick 'd["installed"],d["running"],d["scan_mail"]')" "(1, 1, 1)"
has "mail with a virus is refused" "$(send 22 bea@out.example box@prttwo.example "$virus")" "has a virus"
as prttwo sh -c "printf 'Subject: x\n\n$virus\n' | /usr/sbin/sendmail -f box@prttwo.example someone@out.example" >"$dir/sendmail.out" 2>&1 || true
is "also from a customer's program" "$(exim4 -bpr | grep -c someone@out.example || true)" 0
good "off for mail" whm panelkeel_set_virus_settings scan_mail=0
is "then it comes in" "$(send 22 bea@out.example box@prttwo.example "$virus")" accepted
good "on again" whm panelkeel_set_virus_settings scan_mail=1

as prtone sh -c "mkdir -p ~/public_html/deep && echo '$virus' > ~/public_html/deep/bad.php && echo fine > ~/public_html/good.php"
# Another account's file, and one that only root reads.
as prttwo sh -c "echo '$virus' > ~/secret && chmod 600 ~/secret"
as prtone ln -s $two/secret $one/public_html/foreign
as prtone ln -s /var/lib/clamav/panelkeel-test.ndb $one/public_html/system
scan() {
    uapi "$1" ClamScanner/start_scan scan_type="$2" >/dev/null || return 1
    for _ in $(seq 150); do [ "$(uapi "$1" ClamScanner/get_scan_status | pick 'd["scan_complete"]')" != 1 ] || return 0; sleep 0.2; done; return 1
}
found() { uapi "$1" ClamScanner/list_infected_files | pick '[(f["file"],f["virus_type"]) for f in d]'; }
good "a scan ends" scan prtone home
is "and finds only the account's own file" "$(found prtone)" "[('$one/public_html/deep/bad.php', 'PanelKeel.Test.UNOFFICIAL')]"
good "a scan of the other account's mail" scan prttwo mail
has "finds the message that came in" "$(found prttwo)" "$two/mail/prttwo.example/box/"
# Not through a pipe: grep ends at the first match, and that counts as a failure of clamconf.
if [[ $(clamconf -g clamd.conf) == *EnableShutdownCommand* ]]; then
    as prttwo python3 -I -c 'import socket; s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect("/run/clamav/clamd.ctl"); s.send(b"zSHUTDOWN\0"); s.recv(99)' 2>/dev/null || true
    sleep 0.5; is "a customer cannot stop the scanner" "$(whm panelkeel_virus_settings | pick 'd["running"]')" 1
else
    # This version cannot refuse it.
    good "a scanner that a customer stops starts again" grep -qx Restart=always /etc/systemd/system/clamav-daemon.service.d/panelkeel.conf
fi

cure() { uapi "$1" ClamScanner/disinfect_files actions="{\"$2\":\"$3\"}"; }
bad "a file that was not found stays" cure prtone $two/secret delete
# The folder on the way becomes a link to another account's after the scan.
as prttwo sh -c "mkdir -m 755 ~/victim && echo '$virus' > ~/victim/bad.php && chmod 711 ~"
as prtone sh -c "mv ~/public_html/deep ~/public_html/real && ln -s $two/victim ~/public_html/deep"
cure prtone $one/public_html/deep/bad.php delete >/dev/null 2>&1 || true
good "a link does not lead to another account's file" test -s $two/victim/bad.php
as prtone sh -c "rm ~/public_html/deep && mv ~/public_html/real ~/public_html/deep"
# The quarantine and the log lead elsewhere.
as prttwo mkdir -m 777 $two/open
as prtone sh -c "mkdir -p ~/.panelkeel && rm -rf ~/.panelkeel/quarantine && ln -s $two/open ~/.panelkeel/quarantine; rm -f ~/.clamavconnector.disinfection.log; ln -s $two/open/log ~/.clamavconnector.disinfection.log"
cure prtone $one/public_html/deep/bad.php quarantine >/dev/null 2>&1 || true
is "nothing is written into another account's folder" "$(ls -A $two/open)" ""
as prtone rm -f $one/.panelkeel/quarantine
good "again" scan prtone public_html
if [ -e $one/public_html/deep/bad.php ]; then good "into quarantine" cure prtone $one/public_html/deep/bad.php quarantine; else no "the file is still there" "it is gone"; fi
bad "the file is gone from the website" test -e $one/public_html/deep/bad.php
is "and closed" "$(stat -c '%a %U' $one/.panelkeel/quarantine/*bad.php)" "600 prtone"
is "nothing is left" "$(found prtone)" "[]"
good "what customers may scan" whm panelkeel_set_scan_paths user=prtone scan_paths=mail
bad "holds" scan prtone home

# ---- rules of other providers ----
visit() { curl -s -o /dev/null -w '%{http_code}' --noproxy '*' -H "Host: prtone.example" "http://$server/good.php?q=$1"; }
rule() { echo "SecRule ARGS:q \"@streq $1\" \"id:$2,phase:2,deny,status:403,log,msg:'Acme says no'\""; }
publish Acme 1 "$(rule rotten 7700001)"
is "before, the word is harmless" "$(visit rotten)" 200
is "a look at the rules" "$(whm modsec_preview_vendor "url=$(rules_url Acme)" | pick 'd["name"],d["installed"]')" "('Acme rules', 0)"
good "in use" "$bin/panelkeel-scripts" modsec_vendor add "$(rules_url Acme)"
is "the word is refused" "$(visit rotten)" 403
is "others are not" "$(visit fresh)" 200
publish Acme 2 "$(rule stale 7700002)"
good "automatic updates" "$bin/panelkeel-scripts" modsec_vendor enable-updates Acme
good "a new version" "$bin/panelkeel-scripts" modsec_vendor update --auto
is "its rule works" "$(visit stale)" 403
is "the old one is gone" "$(visit rotten)" 200
publish Acme 3 'SecRule ARGS:q "@noSuchOperator x" "id:7700003,phase:2,deny"'
bad "a version with a mistake is refused" whm modsec_update_vendor "url=$(rules_url Acme)"
is "and the last one still works" "$(visit stale)" 403
publish Evil 1 "SecRule ARGS:q \"@streq x\" \"id:7700004,phase:2,pass,exec:/bin/true\""
bad "rules that run programs are refused" whm modsec_add_vendor "url=$(rules_url Evil)"
publish Evil 2 "Include /etc/shadow"
bad "and those that read other files" whm modsec_add_vendor "url=$(rules_url Evil)"
publish Evil 3 "$(rule x 7700005)"; echo >> "$dir/site/Evil.zip"
bad "and those with a wrong checksum" whm modsec_add_vendor "url=$(rules_url Evil)"
publish Evil 4 "$(rule x 7700006)"
python3 -I - "$dir/site" <<'P'
import hashlib, re, sys, zipfile
z = sys.argv[1] + "/Evil.zip"
with zipfile.ZipFile(z, "a") as f: f.writestr("Evil/../../../../tmp/panelkeel-escaped.conf", "SecAction \"id:1,pass\"")
m = sys.argv[1] + "/meta_Evil.yaml"; t = open(m).read(); open(m, "w").write(re.sub("MD5: .*", "MD5: " + hashlib.md5(open(z, "rb").read()).hexdigest(), t))
P
bad "and paths that lead out of the archive" whm modsec_add_vendor "url=$(rules_url Evil)"
bad "nothing was written there" test -e /tmp/panelkeel-escaped.conf
is "nothing of them is left" "$(ls /etc/panelkeel-waf/providers)" Acme
row=$(whm modsec_get_log | pick '[r["id"] for r in (d if isinstance(d,list) else d["data"]) if r["meta_id"]==7700002][0]')
good "a report" whm modsec_report_rule row_ids="$row" email=root@example.com type=other message=Harmless send=1
has "reaches the provider" "$(cat "$dir/site/report")" Harmless
good "switched off" "$bin/panelkeel-scripts" modsec_vendor disable Acme
is "its rules rest" "$(visit stale)" 200
good "and on" "$bin/panelkeel-scripts" modsec_vendor enable Acme
is "they work again" "$(visit stale)" 403
good "removed" "$bin/panelkeel-scripts" modsec_vendor remove Acme
is "its rules are gone" "$(visit stale)" 200

# ---- who may sign in as root ----
echo "root:prt-root-secret-1" | chpasswd
sign_in() { away curl -sk --noproxy '*' -o /dev/null -w '%{http_code}' --interface "198.51.100.$1" -u "${2:-root}:${3:-prt-root-secret-1}" "https://$server:${4:-20873}/${5:-json-api/version?api.version=1}"; }
is "root signs in from anywhere" "$(sign_in 20)" 200
good "only from one address" whm restrict_whm_root_access cidr=198.51.100.23
is "which works" "$(sign_in 23)" 200
is "another does not" "$(sign_in 20)" "$(sign_in 20 root wrong)"
hasnt "and is not let in" "$(sign_in 20)" 200
is "customers are not concerned" "$(sign_in 20 prtone main-secret-1 20833 execute/DomainInfo/list_domains)" 200
stop_broker; start_broker
hasnt "also after a restart" "$(sign_in 20)" 200
good "the way back" env PATH="$bin:$PATH" bash deploy/security/panelkeel-rescue
is "opens it again" "$(sign_in 20)" 200

# ---- hardening ----
modes() { stat -Lc '%n %a %U:%G' /usr/bin/gcc /usr/bin/cc /usr/bin/traceroute; }
before=$(modes)
compile() { as "$1" sh -c 'cd ~ && echo "int main(){return 0;}" > t.c && gcc -o t t.c && ./t'; }
good "customers compile" compile prtone
good "not any more" whm panelkeel_set_hardening compilers=0 compiler_users=prttwo traceroute=0 shell_limits=1
bad "one cannot" compile prtone
bad "nor with the inner program" as prtone sh -c '$(ls -d /usr/libexec/gcc/*/*/cc1 /usr/lib/gcc/*/*/cc1 2>/dev/null | head -n 1) --version'
good "the exception can" compile prttwo
bad "traceroute is root's" as prtone sh -c 'traceroute -V'
good "which root still has" traceroute -V
is "limits hold in a new shell" "$(su -s /bin/bash prtone -c 'ulimit -u; ulimit -Hn; ulimit -c' 2>&1 | tr '\n' ' ')" "200 4096 0 "
good "all back" whm panelkeel_set_hardening compilers=1 compiler_users=, traceroute=1 shell_limits=0
is "as it was" "$(modes)" "$before"
is "also for the package manager" "$(overrides)" "$overrides"
good "compiling works again" compile prtone

bad "SSH passwords stay while root has no key" whm panelkeel_set_hardening ssh_passwords=0
good "unless forced" whm panelkeel_set_hardening ssh_passwords=0 force=1
is "sshd agrees" "$(sshd -T | grep -E '^(password|kbdinteractive)authentication' | sort | tr '\n' ' ')" "kbdinteractiveauthentication no passwordauthentication no "
good "on again" whm panelkeel_set_hardening ssh_passwords=1
has "sshd agrees" "$(sshd -T)" "passwordauthentication yes"

useradd -M $admin
good "an administrator" whm panelkeel_set_administrator user=$admin enabled=1
administrators=sudo; getent group sudo >/dev/null || administrators=wheel
has "is in the group" "$(id -nG $admin)" "$administrators"
bad "a hosting account cannot be one" whm panelkeel_set_administrator user=prtone enabled=1 force=1
hasnt "and is not" "$(id -nG prtone)" "$administrators"
good "removed" whm panelkeel_set_administrator user=$admin enabled=0 force=1
hasnt "it is out" "$(id -nG $admin)" "$administrators"

reach() { away timeout 2 bash -c "exec 3<>/dev/tcp/$server/$1"; }
rules='[{"port":80,"protocol":"tcp","from":"198.51.100.22/32","action":"accept"},{"port":80,"protocol":"tcp","from":null,"action":"drop"},{"port":2525,"protocol":"tcp","from":null,"action":"reject"}]'
good "a port is open" reach 80
good "rules for ports" whm panelkeel_set_port_rules "rules=$rules"
bad "now it is closed" reach 80
bad "the other too" reach 2525
is "for one address it is open" "$(away curl -s --noproxy '*' -o /dev/null -w '%{http_code}' --max-time 3 --interface 198.51.100.22 -H 'Host: prtone.example' "http://$server/good.php")" 200
is "and for the server itself" "$(visit fresh)" 200
bad "nobody shuts out everyone from the panel" whm panelkeel_set_port_rules 'rules=[{"port":2087,"protocol":"tcp","from":null,"action":"drop"}]'
nft delete table inet panelkeel_access; good "a restart of the server forgets them" reach 80
stop_broker; start_broker; sleep 1
bad "the panel sets them again" reach 80
good "none" whm panelkeel_set_port_rules 'rules=[]'
good "all is open" reach 80

advice=$(whm fetch_security_advice)
for key in SSH_password_sign_in Guard_on ModSecurity_on ClamAV_running Compilers; do has "advice about $key" "$advice" "\"$key\""; done
is "the firewall is in order" "$(pick '[a["advice"]["type"] for a in d["payload"] if a["advice"]["key"]=="ModSecurity_on"]' <<<"$advice")" "['ADVISE_GOOD']"
has "customers get no advice about the server" "$(as prtone "$bin/whmapi1" fetch_security_advice 2>&1)" "result: 0"

# ---- greylisting, a minute later ----
left=$((waits + 62 - SECONDS)); [ $left -le 0 ] || sleep $left
is "the server that tries again gets through" "$(send 20 ann@out.example box@prtone.example)" accepted
is "and is known from now on" "$(send 20 ann@out.example box@prtone.example)" accepted
has "another sender still waits" "$(send 20 bob@out.example box@prtone.example)" "Try again"

exit $failed
