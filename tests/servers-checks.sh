#!/bin/bash
# What tests/servers.sh checks on its two servers: “one” is the server with the accounts, “two” works for it.
# shellcheck disable=SC2154
echo "== Accounts and a token"
for s in one two; do
    whm $s removeacct username=alice >/dev/null 2>&1 || true
    whm $s start_profile_activation code=STANDARD >/dev/null; later "$s is a standard server" '"running": 0' whm $s panelkeel_profile_progress
    good "an account on $s" whm $s createacct username=alice domain=alice-$s.example password=a-long-password-1 hasshell=1
    on $s 'echo hello > /home/alice/public_html/index.html; chown alice: /home/alice/public_html/index.html'
done
for a in $(whm one list_linked_server_nodes | field '" ".join(n["alias"] for n in v["payload"])'); do whm one unlink_server_node alias="$a" >/dev/null; done
for a in $(whm one list_configclusterservers | field '" ".join(v)'); do whm one delete_configclusterserver name="$a" >/dev/null; done
whm two api_token_revoke token_name=parent >/dev/null 2>&1 || true
token=$(whm two api_token_create token_name=parent | field 'v["token"]')
login=(hostname=two.example.net username=root "api_token=$token")

echo "== Links"
# Just after the installation the program that asks the other server may still wait for the broker.
later "a certificate that nobody vouches for" "certificate" whm one link_server_node_with_api_token alias=two "${login[@]}"
bad "a wrong token" "refused" whm one link_server_node_with_api_token alias=two hostname=two.example.net username=root api_token=WRONG skip_tls_verification=1
bad "itself" "itself" whm one link_server_node_with_api_token alias=me hostname=one.example.net username=root "api_token=$(whm one api_token_create "token_name=t$RANDOM" | field 'v["token"]')" skip_tls_verification=1
good "with the key of that moment" whm one link_server_node_with_api_token alias=two "${login[@]}" skip_tls_verification=1
status=$(whm one get_server_node_status "${login[@]}" skip_tls_verification=1)
has "it says what it runs" "$(field 'v["enabled_services"]' <<<"$status")" "'imap'"
is "and that nobody vouches for it" "$(field 'v["tls_verified"]' <<<"$status")" 0
has "what is linked" "$(whm one list_linked_server_nodes)" '"worker_capabilities": {"Mail": {}}'
lacks "the token is in no log here" "$(on one 'cat /var/log/panelkeel*/* /var/log/panelkeel*.log 2>/dev/null; journalctl --no-pager')" "$token"
lacks "nor there" "$(on two 'cat /var/log/panelkeel*/* /var/log/panelkeel*.log 2>/dev/null; journalctl --no-pager')" "$token"
on two 'systemctl stop panelkeel-web'
answer=$(raw one get_linked_server_node alias=two)
is "a server that is away is no error" "$(field 'v["metadata"]["result"], v["data"]["hostname"]' <<<"$answer")" "1 two.example.net"
has "but it is said" "$answer" "Not every server answered"
# Somebody else in its place.
on two 'cp -p /etc/panelkeel/tls/panel.pem /root/panel.pem; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=two.example.net -addext subjectAltName=DNS:two.example.net -keyout /tmp/k -out /tmp/c 2>/dev/null; cat /tmp/c /tmp/k > /etc/panelkeel/tls/panel.pem; systemctl start panelkeel-web; sleep 1'
before=$(on two 'cat /var/log/panelkeel-web/* 2>/dev/null | grep -c node_status || true')
has "a server with another key gets nothing" "$(raw one get_linked_server_node alias=two)" "Not every server answered"
is "also no question" "$(on two 'cat /var/log/panelkeel-web/* 2>/dev/null | grep -c node_status || true')" "$before"
on two 'mv /root/panel.pem /etc/panelkeel/tls/panel.pem; systemctl restart panelkeel-web'
later "the right one again" '"reason":"OK"' raw one get_linked_server_node alias=two

echo "== The group"
fingerprint=$(whm two panelkeel_transfer_fingerprint | field 'v["fingerprint"]')
bad "an unknown certificate" "certificate" whm one add_configclusterserver name=two.example.net user=root "key=$token"
good "with its fingerprint" whm one add_configclusterserver name=two.example.net user=root "key=$token" "tls_fingerprint=$fingerprint"
setting=(module=Main key=allowparkhostnamedomainsubdomains)
value() { whm "$1" get_tweaksetting "${setting[@]}" | field 'v["tweaksetting"]["value"]'; }
new=$((1 - $(value two)))
whm one set_tweaksetting "${setting[@]}" value=$new >/dev/null
is "settings are sent" "$(whm one panelkeel_push_settings | field 'v["servers"][0]["problem"], "allowparkhostnamedomainsubdomains" in v["servers"][0]["changed"]')" " True"
is "and taken" "$(value two)" $new
on one 'printf "{\"allowparkhostnamedomainsubdomains\":%s}" "$1" > /root/saved; chmod 600 /root/saved' $((1 - new))
good "a saved configuration" whm one restore_config_from_file module=Main path=/root/saved
is "is in use" "$(value one)" $((1 - new))
page=$(on one 'curl --noproxy "*" -sk -u root:a-long-password-1 -F module=Main -F "file=@/root/saved" "https://127.0.0.1:2087/json-api/restore_config_from_upload?api.version=1"')
has "the same as a form with a file" "$page" "Nothing was changed"
has "not without a login" "$(on one 'curl --noproxy "*" -sk -F module=Main -F "file=@/root/saved" "https://127.0.0.1:2087/json-api/restore_config_from_upload?api.version=1"')" "denied"

echo "== Attacks by a customer"
as one alice 'printf allowparkhostnamedomainsubdomains=0 > ~/mine; ln -sf /etc/shadow ~/shadow; ln -sf /root/saved ~/saved'
for f in mine shadow saved; do bad "root does not read alice's $f" "" whm one restore_config_from_file module=Main path=/home/alice/$f; done
for f in list_linked_server_nodes panelkeel_node_status get_current_profile start_profile_activation; do
    bad "a customer's $f" "" as one alice 'whmapi1 '$f' code=DNSNODE | grep -q "result: 1"'
done
bad "the state with the token" "denied" as one alice 'cat /var/lib/panelkeel/state.json'
bad "the way to other servers" "" as one alice 'exec 3<>/dev/null; python3 -c "import socket; s=socket.socket(socket.AF_UNIX); s.connect(\"/run/panelkeel/transport.sock\")"'
good "a reseller" whm one setupreseller user=alice makeowner=0
whm one setacls reseller=alice acl-list-accts=1 acl-edit-account=1 >/dev/null
for f in list_linked_server_nodes list_configclusterservers get_available_profiles "unlink_server_node&alias=two" "panelkeel_push_settings&x=1" "is_role_enabled&role=DNS"; do
    answer=$(on one 'curl --noproxy "*" -sk -u alice:a-long-password-1 "https://127.0.0.1:2087/json-api/$1&api.version=1" | head -c 400' "${f/&/?}$([[ $f == *"&"* ]] || echo '?x=1')")
    lacks "a reseller's $f" "$answer" '"result":1'
done
whm one unsetupreseller user=alice >/dev/null

echo "== Profiles"
bad "a server with links stays standard" "Unlink" whm one start_profile_activation code=DNSNODE
sql=$(uapi_db() { as two alice 'uapi Mysql create_database name=alice_x'; }; uapi_db)
has "a database" "$sql" "status: 1"
bad "databases keep their server" "databases" whm two start_profile_activation code=MAILNODE
as two alice 'uapi Mysql delete_database name=alice_x' >/dev/null
is "what alice would lose" "$(whm two panelkeel_profile_losses code=MAILNODE | field '[l["module"] for l in v["losses"]]')" "['DNS', 'FileStorage', 'WebServer']"
activate() { whm two start_profile_activation "$@" >/dev/null; later "profile $1" '"running": 0' whm two panelkeel_profile_progress; is "without a problem" "$(whm two panelkeel_profile_progress | field 'v["problem"]')" ""; }
open() { on one 'nc -z -w 3 "$1" "$2" 2>/dev/null && echo open || echo closed' "${ip[two]}" "$1"; }
state() { on two 'systemctl is-active "$1" || true' "$1"; }
is "the website before" "$(on one 'curl --noproxy "*" -s -H "Host: alice-two.example" "http://$1/"' "${ip[two]}")" hello
activate code=MAILNODE
for u in $APACHE_SERVICE pdns mariadb panelkeel-ftp $SPAMD_SERVICE; do is "$u is off" "$(state $u)" inactive; done
for u in $EXIM_SERVICE dovecot panelkeel-webmail panelkeel-web panelkeel-plain; do is "$u runs" "$(state $u)" active; done
for p in 25 993 995 2087 80; do is "port $p" "$(open $p)" open; done
for p in 21 53 443 3306; do is "port $p" "$(open $p)" closed; done
on two 'mkdir -p /var/lib/panelkeel-challenges; echo proof > /var/lib/panelkeel-challenges/abc-DEF_1; chmod 644 /var/lib/panelkeel-challenges/abc-DEF_1'
plain() { on one 'curl --noproxy "*" -s --path-as-is -m 5 -o - -w " %{http_code} %{redirect_url}" -H "Host: $3" "http://$1$2"' "${ip[two]}" "$1" "$2"; }
has "certificates can still be proven" "$(plain /.well-known/acme-challenge/abc-DEF_1 alice-two.example)" "proof"
on two 'rm /var/lib/panelkeel-challenges/abc-DEF_1'
for p in ../../../etc/passwd ..%2f..%2f..%2fetc%2fpasswd . "" "a/../../x"; do has "no way out with “$p”" "$(plain "/.well-known/acme-challenge/$p" x.example)" " 404 "; done
has "visitors find the panel" "$(plain / alice-two.example)" "307 https://alice-two.example:2083/"
has "and webmail" "$(plain / webmail.alice-two.example)" "307 https://webmail.alice-two.example:2096/"
has "no FTP account" "$(as two alice 'uapi Ftp add_ftp user=x pass=a-long-password-1')" "profile leaves out"
bad "also not for the administrator" "profile leaves out" whm two adddns domain=new.example ip=192.0.2.1
has "a mailbox" "$(as two alice 'uapi Email add_pop email=box password=a-long-password-1 domain=alice-two.example')" "status: 1"
is "no shell" "$(on two 'getent passwd alice | cut -d: -f7')" /usr/sbin/nologin
is "roles" "$(for r in WebServer MailReceive DNS; do whm two is_role_enabled role=$r | field 'v["enabled"]'; done | tr '\n' ' ')" "0 1 0 "
bad "no service comes back by itself" "" whm two configureservice service=httpd enabled=1 monitored=1
sleep 1; on two 'systemctl stop panelkeel-plain; systemctl enable --now '$APACHE_SERVICE' 2>/dev/null; systemctl restart panelkeel-broker'
later "an update that starts it is put right" inactive state $APACHE_SERVICE
later "and port 80 answers" "307" plain / x.example
good "an account can still be suspended" whm two suspendacct user=alice
good "and opened again" whm two unsuspendacct user=alice
is "and has no shell then" "$(on two 'getent passwd alice | cut -d: -f7')" /usr/sbin/nologin

activate code=DNSNODE
is "names are answered" "$(on one 'dig +short +time=3 @"$1" alice-two.example A | wc -l' "${ip[two]}")" 1
for p in 143 993 110 995 2096; do echo "     port $p: $(open $p)"; done
for p in 993 995; do is "port $p" "$(open $p)" closed; done
has "no mail from outside" "$(on one 'swaks --to box@alice-two.example --from x@one.example.net --server "$1" 2>&1' "${ip[two]}" || true)" "550"
has "but from here" "$(on two 'printf "Subject: x\n\nhere\n" | sendmail -f root@two.example.net box@alice-two.example; sleep 3; find /home/alice/mail -path "*new*" -type f | wc -l')" 1
echo "     restarting the server"; docker restart -t 20 "$(box two)" >/dev/null
later "it comes back" '"code": "DNSNODE"' whm two get_current_profile
for u in $APACHE_SERVICE mariadb; do is "$u is still off" "$(state $u)" inactive; done
on two 'cat /etc/hosts' | grep -q two.example.net || on two 'printf "%s two.example.net\n%s one.example.net\n" "$1" "$2" >> /etc/hosts' "${ip[two]}" "${ip[one]}"

activate code=STANDARD
for u in $APACHE_SERVICE pdns mariadb panelkeel-ftp $SPAMD_SERVICE dovecot $EXIM_SERVICE; do later "$u is back" active state $u; done
is "port 80 is the web server's" "$(state panelkeel-plain)" inactive
is "the website is as before" "$(on one 'curl --noproxy "*" -s -H "Host: alice-two.example" "http://$1/"' "${ip[two]}")" hello
is "and the shell" "$(on two 'getent passwd alice | cut -d: -f7' | grep -c nologin || true)" 0
is "and mail" "$(open 993)" open
# A service that does not start again.
activate code=MAILNODE
on two 'echo "broken here" > '$APACHE_CONF/zz-broken.conf
whm two start_profile_activation code=STANDARD >/dev/null; later "a web server that cannot start" '"running": 0' whm two panelkeel_profile_progress
has "is reported" "$(whm two panelkeel_profile_progress | field 'v["problem"]')" "not changed"
is "and the last profile stays" "$(whm two get_current_profile | field 'v["code"]') $(state $APACHE_SERVICE) $(state panelkeel-plain)" "MAILNODE inactive active"
on two 'rm '$APACHE_CONF/zz-broken.conf
activate code=STANDARD

echo "== The end of a link"
good "the group ends" whm one delete_configclusterserver name=two.example.net
good "its token gets an end" whm one unlink_server_node alias=two handle_api_token=expire_24h
is "in a day" "$(whm two api_token_list | field 'round((v["tokens"]["parent"]["expires_at"] - __import__("time").time()) / 3600)')" 24
[ ! -e tests/servers-mail.sh ] || . tests/servers-mail.sh
if [ -n "${PUPPETEER:-}" ]; then
    echo "== The screens"
    whm two api_token_revoke token_name=screens >/dev/null 2>&1 || true
    token=$(whm two api_token_create token_name=screens | field 'v["token"]')
    for s in one two; do whm $s removeacct username=vera >/dev/null 2>&1 || true; done
    ONE=$(box one) TWO=$(box two) ADDRESS=${ip[one]} OTHER=${ip[two]} TOKEN=$token FINGERPRINT=$fingerprint DIR=$dir timeout 400 node tests/servers.mjs || failed=1
fi
