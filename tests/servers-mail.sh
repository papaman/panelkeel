#!/bin/bash
# The mail of an account on another server. Part of tests/servers.sh: “one” has the account mia, “two” keeps its mail.
# shellcheck disable=SC2154
echo "== Mail on another server"
P=a-long-password-1 X='curl --noproxy "*" -sk -m 30'
for u in mia nele; do whm one force_dedistribution_from_node node_alias=post user=$u >/dev/null 2>&1 || true; done
whm one unlink_server_node alias=post >/dev/null 2>&1 || true
for s in one two; do
    for u in mia nele rosa; do whm $s removeacct username=$u >/dev/null 2>&1 || true; done
    on $s 'exim4 -bpr | awk "\$3 ~ /-/ {print \$3}" | xargs -r exim4 -Mrm >/dev/null 2>&1; true'
done
whm two api_token_revoke token_name=mail >/dev/null 2>&1 || true
token=$(whm two api_token_create token_name=mail | field 'v["token"]')
good "a link" whm one link_server_node_with_api_token alias=post hostname=two.example.net username=root "api_token=$token" skip_tls_verification=1
good "mia" whm one createacct username=mia domain=mia.example password=$P hasshell=1
mia() { as one mia 'uapi --output=json "$@"' "$@" | field 'v["result"]["status"], v["result"]["errors"] or ""'; }
mia Email set_default_address domain=mia.example fwdopt=fail failmsgs=Nobody >/dev/null
is "a mailbox" "$(mia Email add_pop email=info password=$P domain=mia.example)" "1 "
# deliver FROM_SERVER TO_SERVER ADDRESS SUBJECT: as a server of the world. Without a sender, because no name here has a domain in the DNS.
deliver() { on "$1" 'swaks --to "$2" --from "<>" --server "$1" --header "Subject: $3" --body "text of $3" 2>&1' "${ip[$2]}" "$3" "$4" || true; }
found() { on "$1" 'grep -rl "text of $1" /home/mia/mail 2>/dev/null | wc -l' "$2"; }
# imap SERVER LOGIN PASSWORD: how many messages the inbox has. read_mail: with their text.
imap() { on "$1" "$X"' -u "$1:$2" "imaps://127.0.0.1/INBOX?ALL" | tr -d "\r" | sed "s/^\* SEARCH *//" | wc -w' "$2" "$3"; }
deliver one one info@mia.example first >/dev/null
later "a message here" 1 found one first
is "is read here" "$(imap one info@mia.example $P)" 1

is "nothing of the kind on two" "$(on two 'getent passwd mia || echo nobody')" nobody
bad "an unknown server" "" whm one modifyacct user=mia mail_node_alias=nowhere
good "the mail moves" whm one modifyacct user=mia mail_node_alias=post
is "it is there" "$(found two first)" 1
is "and only there" "$(on one 'ls /home/mia/mail 2>/dev/null | wc -l')" 0
is "with the account's own user" "$(on two 'find /home/mia/mail ! -user mia | wc -l')" 0
is "closed to others" "$(on two 'stat -c %a /home/mia/mail')" 700
is "the API says so" "$(whm one accountsummary user=mia | field 'v["acct"][0]["child_nodes"]')" "[{'alias': 'post', 'workload': 'Mail'}]"
later "signing in goes through" 1 imap one info@mia.example $P
is "with the right password only" "$(imap one info@mia.example wrong)" 0
has "the messages can be read" "$(on one "$X"' -u info@mia.example:$1 "imaps://127.0.0.1/INBOX;MAILINDEX=1"' $P)" "text of first"
has "and over POP3" "$(on one "$X"' -u info@mia.example:$1 "pop3s://127.0.0.1/1"' $P)" "text of first"
on two 'cd /etc/panelkeel-mail; cp -p tls.crt /root/c; cp -p tls.key /root/k; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=two.example.net -addext subjectAltName=DNS:two.example.net -keyout /tmp/k -out /tmp/c 2>/dev/null; cat /tmp/c > tls.crt; cat /tmp/k > tls.key; systemctl reload dovecot; sleep 1'
is "no password goes to a server with another key" "$(imap one info@mia.example $P)" 0
deliver one one info@mia.example impostor >/dev/null; sleep 1
is "and no message" "$(found two impostor)" 0
on two 'cd /etc/panelkeel-mail; cat /root/c > tls.crt; cat /root/k > tls.key; rm /root/c /root/k; systemctl reload dovecot; sleep 1'; on one 'exim4 -qff'
later "the right one gets it" 1 found two impostor
is "the main mailbox too" "$(on one "$X"' -o /dev/null -w "%{http_code}%{errormsg}" -u mia:$1 "imaps://127.0.0.1/INBOX?ALL"' $P)" 000
has "names lead there" "$(on one 'dig +short @"$1" mia.example MX' "${ip[one]}")" "two.example.net."

deliver one one info@mia.example second >/dev/null
later "mail to this server goes on" 1 found two second
deliver one two info@mia.example third >/dev/null
later "mail to the other one arrives" 1 found two third
has "an unknown address is refused here" "$(deliver one one nobody@mia.example x)" "550"
has "and there" "$(deliver one two nobody@mia.example x)" "550"
has "two sends for nobody else" "$(deliver one two someone@far.example x)" "550"
sent=$(on one 'swaks --to info@mia.example --from info@mia.example --server 127.0.0.1:465 -tlsc --auth PLAIN --auth-user info@mia.example --auth-password $1 --header "Subject: own" --body "text of own" 2>&1' $P || true)
has "sending with a password" "$sent" "235"
later "arrives there" 1 found two own
is "a new mailbox" "$(mia Email add_pop email=second password=$P domain=mia.example)" "1 "
deliver one one second@mia.example fourth >/dev/null
later "works" 1 imap one second@mia.example $P
is "a new password" "$(mia Email passwd_pop email=info password=another-long-one-2 domain=mia.example)" "1 "
later "counts" 5 imap one info@mia.example another-long-one-2
is "and the old one does not" "$(imap one info@mia.example $P)" 0
is "a forwarder" "$(mia Email add_forwarder domain=mia.example email=sales fwdopt=fwd fwdemail=second@mia.example)" "1 "
deliver one one sales@mia.example fifth >/dev/null
later "forwards there" 2 imap one second@mia.example $P
is "who uses how much" "$(as one mia 'uapi --output=json Email list_pops_with_disk' | field 'len(v["result"]["data"]), v["result"]["data"][0]["_diskused"] != "0"')" "3 True"

echo "== Webmail"
page=$(on one 'jar=$(mktemp); c() { '"$X"' -b $jar -c $jar "$@"; }
    to=$(c -D - -o /dev/null --data-urlencode user=info@mia.example --data-urlencode "pass=$1" https://127.0.0.1:2096/login/ | tr -d "\r" | sed -n "s/^location: \\(.*\\)home$/\\1/p")
    c -L "https://127.0.0.1:2096$to"; echo; c -H "X-Roundcube-Request: x" "https://127.0.0.1:2096${to}?_task=mail&_action=list&_mbox=INBOX&_remote=1"; rm $jar' another-long-one-2)
has "opens the mailbox" "$page" "info@mia.example"
has "with its messages" "$page" "third"

echo "== The other server is away"
on two 'systemctl stop exim4 dovecot'
has "a message waits" "$(deliver one one info@mia.example sixth)" "250"
is "here" "$(on one 'sleep 2; exim4 -bpc')" 1
on two 'systemctl start exim4 dovecot; systemctl stop panelkeel-web'
has "a change is saved" "$(mia Email add_pop email=third password=$P domain=mia.example)" "saved"
on two 'systemctl start panelkeel-web'; on one 'exim4 -qff'
later "the message arrives" 1 found two sixth
for _ in $(seq 80); do on two 'grep -q "^third@mia.example" /etc/panelkeel-mail/boxes' && break; sleep 1; done
good "and the change within a minute or so" on two 'grep -q "^third@mia.example" /etc/panelkeel-mail/boxes'

echo "== What the other server lets in"
bad "no sign-in to the panel there" "" on two "$X"' -f -u mia:$1 https://127.0.0.1:2083/execute/Email/list_pops' $P
is "no FTP" "$(on two 'curl --noproxy "*" -s -m 9 -o /dev/null -w "%{exitcode}" -u mia:$1 ftp://127.0.0.1/' $P)" 67
is "no shell" "$(on two 'getent passwd mia | cut -d: -f7 | grep -c nologin')" 1
bad "alice there cannot read it" "denied" as two alice 'cat /home/mia/mail/mia.example/info/new/* /home/mia/mail/mia.example/info/cur/*'
bad "nor open its webmail" "" as two alice 'uapi Session create_webmail_session_for_mail_user login=info domain=mia.example | grep -q "status: 1"'
stream() { on one "$X"' -w "%{http_code}" -o /dev/null "${@:3}" "https://$1:2087/nodes/mail?$2"' "${ip[two]}" "$@"; }
q="server=$(printf 'f%.0s' $(seq 64))&host=one.example.net&account=mia&id=$(printf 'a%.0s' $(seq 32))"
is "the stream needs a login" "$(stream "$q")" 403
is "for reading and writing" "$(stream "$q" -T /etc/hostname)" 403
is "alice's is not enough" "$(stream "$q" -u alice:$P)" 403
is "another server's name neither" "$(stream "$q" -H "Authorization: whm root:$token")" 409
is "only one address" "$(stream "$q&x=1" -H "Authorization: whm root:$token")" 400
for f in list_kept_accounts node_ask node_drop node_keep node_receipt; do bad "a customer's $f" "" as two alice 'whmapi1 panelkeel_'$f' account=mia | grep -q "result: 1"'; done
lacks "the token is in no log" "$(on one 'cat /var/log/panelkeel*/* 2>/dev/null; journalctl --no-pager')$(on two 'cat /var/log/panelkeel*/* 2>/dev/null; journalctl --no-pager')" "$token"
hash=$(on one 'grep ^info@mia.example: /etc/panelkeel-mail/logins | cut -d: -f2')
lacks "nor a password's hash" "$(on one 'cat /var/log/panelkeel*/* 2>/dev/null; journalctl --no-pager')$(on two 'cat /var/log/panelkeel*/* 2>/dev/null; journalctl --no-pager')" "$hash"

echo "== Backups and the way back"
good "an archive" on one 'rm -f /root/cpmove-mia.tar.gz; pkgacct mia /root >/dev/null'
is "has the messages" "$(on one 'mkdir -p /tmp/a; tar -xzf /root/cpmove-mia.tar.gz -C /tmp/a; grep -rl "text of " /tmp/a | wc -l; rm -r /tmp/a')" 8
bad "the link stays" "" whm one unlink_server_node alias=post
# A link in place of the folder must lead nowhere.
as one mia 'rm -rf ~/mail; ln -s /home/alice ~/mail'
files=$(on one 'find /home/alice | sort | sha256sum')
good "the mail comes back" whm one modifyacct user=mia mail_node_alias=.local
is "nothing went through a link" "$(on one 'find /home/alice | sort | sha256sum')" "$files"
is "all of it" "$(on one 'grep -rl "text of " /home/mia/mail | wc -l')" 8
later "and signing in is as before" 6 imap one info@mia.example another-long-one-2
lacks "the names too" "$(on one 'dig +short @"$1" mia.example MX' "${ip[one]}")" "two.example.net."
for _ in $(seq 80); do on two '! getent passwd mia >/dev/null' && break; sleep 1; done
is "the other server has nothing left" "$(on two 'getent passwd mia || echo nobody; ls -d /home/mia 2>/dev/null; grep -c mia /etc/panelkeel-mail/{boxes,logins,users,accounts} | cut -d: -f2 | sort -u')" $'nobody\n0'

echo "== A move that is interrupted"
as one mia 'cd ~/mail/mia.example/info/cur; for n in $(seq 40); do head -c 8000000 /dev/urandom > "$n.big:2,S"; done; cd ..; cat cur/*.big* | sha256sum > ~/sum'
whm one modifyacct user=mia mail_node_alias=post >/dev/null 2>&1 & move=$!
for _ in $(seq 100); do on two '[ -d /home/mia/mail ]' && break; sleep 0.2; done
on one 'systemctl restart panelkeel-broker'; wait $move || true
later "the panel is back" '"version"' whm one version
is "everything is still here" "$(on one 'cd /home/mia/mail/mia.example/info; cat cur/*.big* | sha256sum | cmp - /home/mia/sum && echo same')" same
is "and counts here" "$(whm one accountsummary user=mia | field 'v["acct"][0]["child_nodes"]')" "[]"
later "signing in works" 46 imap one info@mia.example another-long-one-2
again() { whm one modifyacct user=mia mail_node_alias=post 2>&1; }
for _ in $(seq 90); do out=$(again) && break; sleep 1; done
is "a second try goes through" "$(whm one accountsummary user=mia | field 'len(v["acct"][0]["child_nodes"])')" 1
is "with everything" "$(on two 'cat /home/mia/mail/mia.example/info/cur/*.big* | sha256sum' | cut -c-64)" "$(on one 'cut -c-64 /home/mia/sum')"

echo "== New accounts, and an emergency"
good "an account that begins there" whm one createacct username=nele domain=nele.example password=$P mail_node_alias=post
is "is there" "$(on two 'getent passwd nele | cut -d: -f1')" nele
bad "none is made if that fails" "" whm one createacct username=rosa domain=rosa.example password=$P mail_node_alias=nowhere
is "not even in part" "$(on one 'getent passwd rosa || echo nobody')" nobody
is "who is where" "$(whm one list_user_child_nodes | field '[(a["user"], a["alias"]) for a in v["payload"]]')" "[('mia', 'post'), ('nele', 'post')]"
is "the other side knows it too" "$(whm two panelkeel_list_kept_accounts | field '[(a["account"], a["host"]) for a in v["accounts"]]')" "[('mia', 'one.example.net'), ('nele', 'one.example.net')]"
good "an account that is removed" whm one removeacct username=nele
for _ in $(seq 80); do on two '! getent passwd nele >/dev/null' && break; sleep 1; done
is "is removed there too" "$(on two 'getent passwd nele || echo nobody')" nobody
on two 'systemctl stop panelkeel-web'
good "without the other server" whm one force_dedistribution_from_node node_alias=post user=mia
later "the mailbox is here, and empty" 0 imap one info@mia.example another-long-one-2
deliver one one info@mia.example seventh >/dev/null
later "and gets mail" 1 found one seventh
on two 'systemctl start panelkeel-web'
later "the messages there are not deleted" 1 found two sixth
good "until somebody removes the account" whm two removeacct username=mia
good "the link ends" whm one unlink_server_node alias=post
whm one removeacct username=mia >/dev/null
is "no failed service" "$(for s in one two; do on $s 'systemctl --failed --no-legend | grep -E "panelkeel|exim|dovecot" | grep -v first-signatures || true'; done)" ""
