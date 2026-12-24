#!/bin/bash
# The installer on a REAL machine that restarts in between, which a container cannot show.
# Only for a throwaway machine with Ubuntu 24.04 and nothing installed:
#   PANELKEEL_E2E=1 ADDRESS=its-address tests/install-vm.sh PHASE [folder with the installers 0.0.2 and 0.0.3]
# Phases, in this order: install, mail, restart the machine, after-restart, update, rollback, remove,
# restart again, removed-after-restart, again, delete. The last one cleans up.
set -uo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
exec 9>/run/lock/panelkeel-system-tests; flock 9
address=${ADDRESS:?the address of this machine}; phase=${1:?phase}; arch=$(dpkg --print-architecture)
cd "${2:-/root/installers}" || exit 1
f=0; old=$PWD/panelkeel-0.0.2-$arch.sh; new=$PWD/panelkeel-0.0.3-$arch.sh
ok() { echo "ok   $1"; }; bad() { echo "FAIL $1: [$2]"; f=1; }
is() { [ "$2" = "$3" ] && ok "$1" || bad "$1" "got $2, wanted $3"; }
has() { [[ "$2" == *"$3"* ]] && ok "$1" || bad "$1" "$2 lacks $3"; }
api() { whmapi1 --output=json "$@"; }
result() { python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["result"], "" if m["result"] else m["reason"])' | sed 's/ $//'; }
site() { curl -s -m 9 -H 'Host: vmone.example' "http://$1/"; }
all_up() {
    is "services" "$(systemctl is-active apache2 mariadb pdns exim4 dovecot spamd panelkeel-broker panelkeel-web panelkeel-runner panelkeel-guard panelkeel-webmail panelkeel-ftp panelkeel-transport panelkeel-apps panelkeel-gate.socket panelkeel-watch.socket panelkeel-addresses panelkeel-greylist.socket panelkeel-mailroute.socket | sort -u)" active
    has "mailing lists" "$(systemctl is-active panelkeel-lists) $(uapi --user=vmone --output=json Email list_lists)" "active {"; has "and theirs is there" "$(uapi --user=vmone --output=json Email list_lists)" news@vmone.example
    has "SSH reads its settings" "$(sshd -T 2>&1)" "usepam yes"; is "the restricted shell" "$(su - vmone -c "ls /etc/panelkeel >/dev/null 2>&1 || echo hidden")" hidden
    has "webmail" "$(curl -sk -m 9 "https://$address:2096/login/")" "Sign in to your mailbox"; has "FTP" "$(curl -s -m 9 -u vmone:First-Secret-12 "ftp://$address/public_html/")" index.php
    is "nothing failed" "$(systemctl --failed --no-legend | grep -v quotaon)" ""
    is "website with PHP" "$(site $address)" hello
    [ ! -e mail-there ] || is "the stored mail" "$(mails vmone)" 1
    is "zone" "$(python3 - $address <<'P'
import socket,struct,sys
q=struct.pack('>HHHHHH',1,0,1,0,0,0)+b''.join(bytes([len(p)])+p.encode() for p in 'vmone.example'.split('.'))+b'\0'+struct.pack('>HH',1,1)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(5);s.sendto(q,(sys.argv[1],53));print(socket.inet_ntoa(s.recv(512)[-4:]))
P
)" $address
    for p in 21 25 465 587 143 993 110 995 80 443 2077 2078 2079 2080 2083 2085 2087 2096; do timeout 5 bash -c "exec 3<>/dev/tcp/$address/$p" 2>/dev/null || bad "port $p" closed; done
    is "root signs in with the panel's password" "$(curl -sk -m 9 -o /dev/null -w '%{http_code}' -u root:Panel-Secret-123 "https://$address:2087/json-api/version?api.version=1")" 200
}
# Mail as a stranger's server would bring it: without signing in, on port 25. The sender is empty, as in a
# delivery report, because Exim refuses a sender whose domain takes no mail.
send() { python3 - "$1" $address <<'P'
import smtplib,sys
s=smtplib.SMTP(sys.argv[2],25,local_hostname='mail.example.com',timeout=60)
s.sendmail('',[sys.argv[1]],'From: someone@example.com\r\nTo: %s\r\nSubject: hello\r\nMessage-ID: <1@example.com>\r\nDate: Wed, 23 Dec 2026 12:00:00 +0000\r\n\r\nhello\r\n'%sys.argv[1]);s.quit()
P
}
mails() { find /home/"$1"/mail -type f -path '*/new/*' 2>/dev/null | wc -l; }
arrives() { for _ in $(seq 60); do [ "$(mails "$1")" -gt 0 ] && break; sleep 1; done; [ "$(mails "$1")" -gt 0 ] && ok "$2" || { bad "$2" "no message"; tail -8 /var/log/exim4/mainlog; return 1; }; }
case $phase in
mail)
    has "the queue runs every five minutes" "$(pgrep -a exim4)" "-q5m"
    send info@vmone.example; arrives vmone "mail from outside arrives" && touch mail-there
    is "second account" "$(api createacct username=vmtwo domain=vmtwo.example password=Second-Secret-12 | result)" 1
    uapi --user=vmtwo --output=json Email add_pop email=info password=Mail-Secret-12 domain=vmtwo.example >/dev/null
    send info@vmtwo.example; arrives vmtwo "mail for the second one"
    is "it can be removed right after" "$(api removeacct username=vmtwo | result)" 1
    is "and is gone" "$(getent passwd vmtwo; ls -d /home/vmtwo 2>/dev/null)" ""
    systemctl start panelkeel-gate.service; is "the gate" "$(systemctl is-active panelkeel-gate.socket panelkeel-gate.service | sort -u)" active; systemctl show -p NRestarts,User panelkeel-gate.service; stat -c '%A %U %n' /run/panelkeel-gate.sock
    is "nothing was denied to it" "$(journalctl -b -u panelkeel-gate --no-pager | grep -ciE 'denied|not permitted|fail')" 0 ;;
install)
    out=$(sh $old check --address $address 2>&1); echo "$out"; has "ready" "$out" "This server is ready."
    printf '%s\n' hostname=host.example.net address=$address nameserver1=ns1.example.net nameserver2=ns2.example.net admin_password=Panel-Secret-123 > answers; chmod 600 answers; chown root: answers
    s=$(date +%s); out=$(sh $old --answers $PWD/answers 2>&1); echo "$out"; echo "     took $(( $(date +%s)-s ))s"
    has "installed" "$out" "PanelKeel 0.0.2 is installed."; is "host name" "$(hostname)" host.example.net
    is "account" "$(api createacct username=vmone domain=vmone.example password=First-Secret-12 | result)" 1
    setpriv --reuid vmone --regid vmone --clear-groups sh -c 'rm -f /home/vmone/public_html/index.html; echo "<?php echo strrev(\"olleh\");" > /home/vmone/public_html/index.php'
    is "mailbox" "$(uapi --user=vmone --output=json Email add_pop email=info password=Mail-Secret-12 domain=vmone.example | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["status"])')" 1
    is "mailing list" "$(uapi --user=vmone --output=json Email add_list list=news password=Third-Secret-12 domain=vmone.example | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["status"])')" 1; api modifyacct user=vmone HASSHELL=1 >/dev/null
    all_up
    if findmnt -no OPTIONS -T /home | grep -q quota; then
        is "disk limit" "$(api editquota user=vmone quota=20 | result)" 1
        setpriv --reuid vmone --regid vmone --clear-groups dd if=/dev/zero of=/home/vmone/big bs=1M count=40 2>/dev/null && bad "the limit holds" "40 MB fit into 20" || ok "the limit holds"
        rm -f /home/vmone/big; api editquota user=vmone quota=0 >/dev/null
    else echo "     no quotas on /home, so limits are not tested"; fi
    echo "-- IPv6"; ip -6 -o addr show scope global; ip -6 -o addr show scope link | head -3; ss -Hltn | awk '$4 ~ /^\[|^\*/ {print $4}' | sort -u | tr '\n' ' '; echo
    has "mail listens on IPv6 as well" "$(ss -Hltn)" "[::]:993"
    link=$(panelkeel link); has "one-time link" "$link" "https://$address:2087/"; url=$(echo "$link" | grep -o 'https://[^ ]*')
    is "link leads to the guide" "$(curl -sk -L -c /tmp/j -b /tmp/j -o /dev/null -w '%{url_effective}' "$url" | sed 's/.*cpsess[0-9]*//')" /setup
    is "and works once" "$(curl -skL -o /dev/null -w '%{http_code}' "$url")" 403 ;;
after-restart) echo "up since $(uptime -s)"; is "host name" "$(hostname)" host.example.net; all_up ;;
update)
    out=$(panelkeel update $new 2>&1); echo "$out"; has "updated" "$out" "PanelKeel 0.0.3 is installed."; all_up ;;
rollback)
    out=$(panelkeel rollback --yes 2>&1); echo "$out"; has "back" "$out" "PanelKeel 0.0.2 is back."; all_up ;;
remove)
    out=$(panelkeel remove --yes 2>&1); echo "$out"; has "removed, accounts stay" "$out" "Kept and still running: vmone"; is "website stays" "$(site $address)" hello; is "and its mail" "$(mails vmone)" 1; is "its shell" "$(su - vmone -c "echo yes")" yes ;;
removed-after-restart) is "website stays" "$(site $address)" hello; is "mail, lists and DNS stay" "$(systemctl is-active exim4 dovecot pdns panelkeel-lists | sort -u)" active; is "the panel is gone, but for the way to PHP" "$(command -v panelkeel; pgrep -l panelkeel | cut -d " " -f 2- | sort -u)" panelkeel-gate; is "that one started by itself" "$(systemctl is-active panelkeel-gate.socket)" active ;;
again)
    out=$(sh $old --yes --address $address 2>&1); echo "$out" | sed 's/session=[^ ]*/session=HIDDEN/'; has "installed again" "$out" "is installed."; is "the account is back" "$(api listaccts | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["acct"][0]["user"])')" vmone; all_up ;;
delete)
    out=$(panelkeel remove --yes --delete-accounts vmone 2>&1); echo "$out"; has "all removed" "$out" "The panel is removed."
    is "nothing left" "$(ls -d /etc/panelkeel* /var/lib/panelkeel* /home/vmone 2>/dev/null; getent passwd | grep -E '^(panelkeel-|vmone)')" ""
    is "nothing failed" "$(systemctl --failed --no-legend | grep -v quotaon)" ""
    is "the rest runs" "$(systemctl is-active apache2 mariadb exim4 dovecot | sort -u)" active ;;
esac
[ $f = 0 ] && echo "PHASE $phase: all checks passed" || { echo "PHASE $phase: some checks failed"; journalctl -p warning -b --no-pager | tail -30; exit 1; }
