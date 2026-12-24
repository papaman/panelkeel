# shellcheck shell=bash
# Part of transfer.sh, which starts the two servers and reads this file.
for _ in $(seq 50); do on new curl -sk -o /dev/null https://old.example:2087/ && break; sleep 0.1; done

# ---- what is moved ----
root_pw='Root-pw 1"\$' anna_pw='anna-Pw "1\' ben_pw=ben-secret-1
on old sh -c 'printf "%s\n" "root:$1" | chpasswd' _ "$root_pw"
whm old addpkg name=small quota=50 maxpark=5 maxaddon=5 >/dev/null
whm old createacct username=tfanna domain=tfanna.example password="$anna_pw" plan=small contactemail=me@else.example >/dev/null
whm old createacct username=tfben domain=tfben.example password="$ben_pw" plan=small >/dev/null
whm old createacct username=tfcarl domain=tfcarl.example password=carl-secret-1 plan=small >/dev/null
whm old createacct username=tfeve domain=tfeve.example password=eve-secret-1 >/dev/null
whm old setupreseller user=tfeve makeowner=0 >/dev/null
anna() { uapi old tfanna "$@" >/dev/null; }
anna Mysql/create_database name=tfanna_shop
anna Mysql/create_user name=tfanna_web password="Db-secret'1"
anna Mysql/set_privileges_on_database user=tfanna_web database=tfanna_shop privileges="ALL PRIVILEGES"
anna Postgresql/create_database name=tfanna_stock
anna Postgresql/create_user name=tfanna_clerk password=Pg-secret-1
anna Postgresql/grant_all_privileges user=tfanna_clerk database=tfanna_stock
anna Email/add_pop email=info@tfanna.example password=mail-secret-1 quota=50
anna Email/add_forwarder domain=tfanna.example email=sales@tfanna.example fwdopt=fwd fwdemail=me@else.example
printf 'Subject: before the move\n\nhello\n' | on old curl -s smtp://127.0.0.1:2525 --mail-from me@else.example --mail-rcpt info@tfanna.example -T - || no "a message arrives"
read_mail() { on "$1" curl -s "imap://127.0.0.1:2143/INBOX;MAILINDEX=1" -u info@tfanna.example:mail-secret-1; }
for _ in $(seq 50); do [[ "$(read_mail old || true)" != *before* ]] || break; sleep 0.1; done
anna SubDomain/addsubdomain domain=blog rootdomain=tfanna.example dir=public_html/blog || no "a subdomain"
whm old addzonerecord domain=tfanna.example name=shop.tfanna.example. type=A address=203.0.113.9 ttl=300 >/dev/null
# Choices about websites and visitors, FTP accounts and cron jobs.
anna Ftp/add_ftp user=up pass=Ftp-secret-1 homedir=public_html quota=5 || no "an FTP account"
anna LangPHP/php_ini_set_user_basic_directives type=home directive-1=memory_limit:77M || no "a PHP setting"
anna Mime/add_hotlink urls=http://friend.example extensions=jpg redirect_url=http://tfanna.example/no.gif allow_null=1 || no "hotlinks"
anna BlockIP/add_ip ip=198.51.100.9 || no "a blocked visitor"
printf '0 5 1 1 * /home/tfanna/run\n' | on old crontab -u tfanna -
chosen() { uapi "$1" tfanna Ftp/list_ftp skip_acct_types='main|logaccess'; uapi "$1" tfanna LangPHP/php_ini_get_user_basic_directives type=home; uapi "$1" tfanna Mime/list_hotlinks; on "$1" crontab -u tfanna -l; on "$1" grep -c 198.51.100.9 /etc/apache2/panelkeel-sites/tfanna.conf; }
sql old tfanna_web "Db-secret'1" tfanna_shop "create table goods (id int primary key, name varchar(90), pic blob) charset utf8mb4; insert into goods values (1,'Tea; \\\\ \\'cup\\' ☕', x'00ff0a27'), (2, null, null);
    create view cheap as select id from goods; create trigger t before insert on goods for each row set new.name = upper(new.name)"
psql old tfanna_clerk Pg-secret-1 tfanna_stock "create table boxes (id serial primary key, note text); insert into boxes (note) values ('one'), (E'two\tthree\\\\')"
as old tfanna tee public_html/index.php >/dev/null <<'P'
<?php $d = new mysqli("localhost", "tfanna_web", "Db-secret'1", "tfanna_shop", 0, "/srv/data/run/db.sock");
echo "moved ", $d->query("select count(*) from goods")->fetch_row()[0], " ", posix_getpwuid(posix_geteuid())["name"];
P
as old tfanna bash -c 'umask 022; mkdir -p "public_html/sub dir" private; chmod 700 private; echo secret > private/key; chmod 600 private/key
    printf "odd\n" > "public_html/sub dir/a b'"'"' ü.txt"; ln -s ../private/key public_html/link; ln -s /etc/shadow public_html/shadow; ln public_html/index.php public_html/same.php
    head -c 3000000 /dev/urandom > private/big; chmod 751 "public_html/sub dir"; : > public_html/empty; touch -d 2020-01-02 public_html/empty'
as old tfben bash -c 'echo ben > public_html/index.html'
whm old suspendacct user=tfcarl reason=unpaid >/dev/null
is "the website answers at the old server" "$(page old tfanna.example /)" "moved 2 tfanna"
before=$(files old tfanna); hash=$(on old sh -c 'grep "^tfanna:" /etc/shadow | cut -d: -f2')

# ---- signing in ----
transfer() { whm new "$@"; }
create() { transfer create_remote_root_transfer_session comm_transport=https compressed=1 copy_reseller_privs=0 enable_custom_pkgacct=0 host=old.example low_priority=0 restore_threads=3 transfer_threads=3 \
    unencrypted=0 unrestricted_restore=1 use_backups=0 user=root password="$root_pw" "$@"; }
key=$(transfer panelkeel_transfer_identify host=old.example port=2087 | value 'v["fingerprint"]')
is "the other server shows its own fingerprint" "$key" "$(whm old panelkeel_transfer_fingerprint | value 'v["fingerprint"]')"
has "an unknown server gets no login" "$(create || true)" "$key"
bad "another key than the server has is refused" create tls_fingerprint="$(whm new panelkeel_transfer_fingerprint | value 'v["fingerprint"]')"
hasnt "and nothing was asked there" "$(cat "$dir/old/up/srv/data/web.log")" transfer_overview
has "a wrong password is refused" "$(create tls_fingerprint="$key" password=wrong || true)" "refused the login"
id=$(create tls_fingerprint="$key" | value 'v["transfer_session_id"]')
add() { local to=$1; shift; transfer enqueue_transfer_item transfer_session_id="$to" "$@" >/dev/null; }
state() { transfer get_transfer_session_state transfer_session_id="$1" | value 'v["state_name"]'; }
ended() { local s; for _ in $(seq 400); do s=$(state "$1"); [[ $s == RUNNING ]] || break; sleep 0.15; done; echo "$s"; }
item() { transfer panelkeel_transfer_sessions transfer_session_id="$1" | value "next(i for i in reversed(v['sessions'][0]['items']) if i['name'] == '$2')$3"; }
problems() { transfer panelkeel_transfer_sessions transfer_session_id="$1" | value "[(i['name'], i['state'], i['problem'], [f['text'] for f in i['findings'] if f['result'] in ('failed', 'dangerous')]) for i in v['sessions'][0]['items'] if i['state'] != 'done']"; }

# ---- many at a time ----
add "$id" module=PackageRemoteRoot package=small
for u in tfanna tfben tfcarl; do add "$id" module=AccountRemoteRoot user=$u localuser=$u; done
# Looks for the logins in the list of processes while everything runs.
printf "%s\n" "$root_pw" "$anna_pw" > "$dir/secrets"
( for _ in $(seq 200); do cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\0' ' ' | grep -a -c -F -f "$dir/secrets" || true; sleep 0.03; done > "$dir/seen" ) & watcher=$!
transfer start_transfer_session transfer_session_id="$id" >/dev/null
is "three accounts move at once" "$(ended "$id")" COMPLETED
kill $watcher 2>/dev/null || true; wait $watcher 2>/dev/null || true
[ "$(state "$id")" = COMPLETED ] || problems "$id"
is "no password is in a list of processes" "$(sort -u "$dir/seen")" 0
is "files, links and rights are the same" "$(diff <(echo "$before") <(files new tfanna))" ""
is "a link that leads out of the account still is one, and nothing more" "$(on new readlink /home/tfanna/public_html/shadow)" /etc/shadow
is "the login password is the same" "$(on new sh -c 'grep "^tfanna:" /etc/shadow | cut -d: -f2')" "$hash"
is "and it signs in" "$(on new curl -sk -u "tfanna:$anna_pw" "https://127.0.0.1:2083/execute/Tokens/list" | value 'v["status"]')" 1
is "the website runs here, with its database" "$(page new tfanna.example /)" "moved 2 tfanna"
is "rows are the same, byte for byte" "$(sql new tfanna_web "Db-secret'1" tfanna_shop 'select id,name,hex(pic) from goods order by id')" "$(sql old tfanna_web "Db-secret'1" tfanna_shop 'select id,name,hex(pic) from goods order by id')"
is "PostgreSQL too" "$(psql new tfanna_clerk Pg-secret-1 tfanna_stock 'select * from boxes order by id')" "$(psql old tfanna_clerk Pg-secret-1 tfanna_stock 'select * from boxes order by id')"
has "mailboxes came" "$(uapi new tfanna Email/list_pops)" info@tfanna.example
has "with their messages and the same password" "$(read_mail new || true)" "before the move"
has "and forwarders" "$(uapi new tfanna Email/list_forwarders domain=tfanna.example)" sales@tfanna.example
zone() { whm "$1" dumpzone domain="$2"; }
has "zones have the new address" "$(zone new tfanna.example)" $new_ip
has "but addresses elsewhere stay" "$(zone new tfanna.example)" 203.0.113.9
is "FTP accounts, PHP settings, hotlinks, cron jobs and blocked visitors came" "$(chosen new)" "$(chosen old)"
has "and were checked" "$(item "$id" tfanna '["checked"]')" "certificates and mail are as they were"
is "the package came" "$(whm new accountsummary user=tfanna | value 'v["acct"][0]["plan"]')" small
is "a suspended account stays suspended" "$(whm new accountsummary user=tfcarl | value 'v["acct"][0]["suspended"]')" 1
has "every part was checked" "$(item "$id" tfanna '["checked"]')" "databases with 2 tables are as they were"
is "the old server was not changed" "$(files old tfanna)" "$before"
hasnt "its zones neither" "$(zone old tfanna.example)" $new_ip
is "the website still answers there" "$(page old tfanna.example /)" "moved 2 tfanna"
log=$(cat "$dir"/{old,new}/up/srv/data/*.log; cat "$dir"/{old,new}/up/srv/state/state.json; find "$dir"/{old,new}/up/srv/{backups,data/agent} -type f -exec cat {} + | strings)
for secret in "$root_pw" "Db-secret'1" 'Root-pw 1' 'Root-pw%201' "$anna_pw"; do hasnt "[${secret:0:9}...] is in no log and no file of the panel" "$log" "$secret"; done
has "an account that is here is not overwritten" "$(transfer enqueue_transfer_item transfer_session_id="$id" module=AccountRemoteRoot user=tfben localuser=tfben || true)" "already in use"

# ---- visitors, there and back ----
transfer panelkeel_transfer_switch_dns transfer_session_id="$id" user=tfben >/dev/null
has "the old server's zone leads here" "$(zone old tfben.example)" $new_ip
hasnt "and nowhere else" "$(zone old tfben.example)" "\"$old_ip\""
bad "such an account is not taken back" transfer panelkeel_transfer_undo transfer_session_id="$id" user=tfben
transfer panelkeel_transfer_switch_dns transfer_session_id="$id" user=tfben back=1 >/dev/null
hasnt "it leads back again" "$(zone old tfben.example)" $new_ip
transfer panelkeel_transfer_undo transfer_session_id="$id" user=tfben >/dev/null
bad "and the account is gone here" on new getent passwd tfben
good "but not there" on old getent passwd tfben

# ---- one account with its own login ----
own() { transfer create_remote_user_transfer_session host=old.example unrestricted_restore=0 tls_fingerprint="$key" "$@" | value 'v["transfer_session_id"]'; }
mine=$(own password="$ben_pw"); add "$mine" module=AccountRemoteUser user=tfben localuser=tfnew
transfer start_transfer_session transfer_session_id="$mine" >/dev/null
is "an account brings itself, under another name" "$(ended "$mine")" COMPLETED; [ "$(state "$mine")" = COMPLETED ] || problems "$mine"
is "with its files" "$(on new cat /home/tfnew/public_html/index.html)" ben
whm new removeacct username=tfnew >/dev/null
# The same with the scripts, which read the password from standard input.
script() { on new /opt/panelkeel/panelkeel-scripts "$@" 2>&1; }
to=(--host=old.example --session=tls_fingerprint="$key")
out=$(script transfer_account_as_user "${to[@]}" --user=tfben --enqueue=localuser=tfnew <<<"$ben_pw" || true)
has "the script for one account" "$out" "is completed."
hasnt "it does not show the password" "$out" "$ben_pw"
is "brings its files" "$(on new cat /home/tfnew/public_html/index.html)" ben
seen=$(sed -n 's/^Session: //p' <<<"$out")
has "its log can be seen again" "$(script view_transfer "$seen")" "tfben: done"
whm new removeacct username=tfnew >/dev/null
has "a wrong password is said" "$(script transfer_accounts_as_root "${to[@]}" --user=tfben <<<wrong || true)" "refused the login"
has "an unknown server too" "$(script transfer_accounts_as_root --host=old.example --user=tfben <<<"$root_pw" || true)" "$key"
bad "an unknown account ends with an error" eval 'script transfer_accounts_as_root "${to[@]}" --user=tfnobody <<<"$root_pw"'
has "the script for the root of the other server" "$(script transfer_accounts_as_root "${to[@]}" --user=tfben <<<"$root_pw" || true)" "tfben: done"
is "brings the files too" "$(on new cat /home/tfben/public_html/index.html)" ben
whm new removeacct username=tfben >/dev/null
mine=$(own password="$ben_pw"); add "$mine" module=AccountRemoteUser user=tfeve localuser=tfeve
transfer start_transfer_session transfer_session_id="$mine" >/dev/null
is "with a password of another account nothing comes" "$(ended "$mine")" FAILED
bad "and nothing stays" on new getent passwd tfeve

# ---- the way back when the panel itself stops ----
broker() { on "$1" sh -c 'kill -9 "$(cat /run/broker.pid)"; rm -f /run/user.sock /run/broker.sock; touch /run/restart-broker; for _ in $(seq 100); do [ -S /run/user.sock ] && /opt/panelkeel/whmapi1 version >/dev/null 2>&1 && exit; sleep 0.1; done'
    for _ in $(seq 50); do transfer panelkeel_transfer_identify host=old.example >/dev/null 2>&1 && break; sleep 0.2; done; }
whm new removeacct username=tfanna >/dev/null
again=$(create tls_fingerprint="$key" | value 'v["transfer_session_id"]'); add "$again" module=AccountRemoteRoot user=tfanna localuser=tfanna
transfer start_transfer_session transfer_session_id="$again" >/dev/null
on new sh -c 'for _ in $(seq 1000); do getent passwd tfanna >/dev/null && exit; sleep 0.02; done'
broker new
is "after a crash in the middle the item has failed" "$(item "$again" tfanna '["state"]')" failed
bad "and half an account does not stay" on new getent passwd tfanna
hasnt "nor its databases" "$(root_sql new 'show databases; select user from mysql.user')" tfanna
is "nor its files" "$(on new sh -c 'ls -d /home/tfanna /etc/apache2/panelkeel-sites/tfanna.conf /srv/backups/.work/* 2>/dev/null')" ""
has "the login is forgotten" "$(add_out=$(transfer enqueue_transfer_item transfer_session_id="$again" module=AccountRemoteRoot user=tfanna localuser=tfanna || true); echo "$add_out")" "ign in"
transfer panelkeel_transfer_login transfer_session_id="$again" password="$root_pw" >/dev/null
add "$again" module=AccountRemoteRoot user=tfanna localuser=tfanna; transfer start_transfer_session transfer_session_id="$again" >/dev/null; ended "$again" >/dev/null
is "a second try works" "$(item "$again" tfanna '["state"]')" "done"
transfer panelkeel_transfer_undo transfer_session_id="$again" user=tfanna >/dev/null

# ---- a server that lies ----
mkdir "$dir/old/up/srv/evil"; cp "$here/transfer-liar.py" "$dir/old/up/srv/evil/liar.py"
liar=2999
lie() { echo "$1" > "$dir/old/up/srv/evil/mode"; }
liar_start() { on old sh -c 'cd /srv/evil; rm -f ready; openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=old.example -keyout key.pem -out cert.pem 2>/dev/null; setsid python3 -I liar.py '$liar' >>liar.log 2>&1 & for _ in $(seq 100); do [ -e /srv/evil/ready ] && break; sleep 0.1; done'; }
lie honest; liar_start
false_key=$(transfer panelkeel_transfer_identify host=old.example port=$liar | value 'v["fingerprint"]')
# Moves one account from the liar and tells how that ended. The first words after the mode are for the session.
try() {
    local mode=$1 user=$2; shift 2
    lie honest; evil=$(create port=$liar tls_fingerprint="$false_key" "$@" | value 'v["transfer_session_id"]')
    add "$evil" module=AccountRemoteRoot user="$user" localuser="$user" reseller=1; lie "$mode"
    transfer start_transfer_session transfer_session_id="$evil" >/dev/null; ended "$evil" >/dev/null; item "$evil" "$user" '["state"]'
    problems "$evil" > "$dir/why"
}
gone() { bad "$1: nothing stays" on new sh -c "getent passwd $2 || ls -d /home/$2 || ls -d /srv/backups/.work/*"; }
is "an honest middleman changes nothing" "$(try honest tfben)" "done"; whm new removeacct username=tfben >/dev/null
is "a cut archive is noticed" "$(try cut tfben)" failed; has "with that reason" "$(cat "$dir/why")" "did not arrive"; gone "a cut archive" tfben
is "a redirect is not followed" "$(try redirect tfben)" failed; gone "a redirect" tfben
hasnt "and nothing else on this server was asked" "$(cat "$dir/new/up/srv/data/web.log")" stolen
is "another account in the archive is refused" "$(try other tfben)" failed; has "with that reason" "$(cat "$dir/why")" "of the account “tfother”"; gone "another account" tfben; bad "and it is not made" on new getent passwd tfother
is "damaged DNS records take everything back" "$(try zone tfben)" failed; has "with that reason" "$(cat "$dir/why")" "removed here"; gone "damaged records" tfben
is "paths that lead out are refused" "$(try paths tfben)" failed; has "with that reason" "$(cat "$dir/why")" "leaves the archive"; gone "such an archive" tfben
# Keeps what came, to look at it.
is "links that lead out of the account are noticed" "$(try links tfben keep_incomplete=1)" failed
good "and with that wish the account stays" on new ls /home/tfben/public_html/index.html
for f in /etc/cron.d/pk-evil /etc/pk-evil /home/pk-evil /tmp/pk-evil; do bad "a hostile archive does not write $f" on new ls -d $f; done
is "and brings no program with foreign rights, device or file of root" "$(on new sh -c 'find /home/tfben \( -perm /6000 -o -type b -o -type c -o -user 0 \) -ls')" ""
is "nor a second name for a file of the system" "$(on new stat -c %h /etc/shadow)" 1
good "a database that is not the account's stays" root_sql new "select count(*) from mysql.user"
whm new removeacct username=tfben >/dev/null
is "a stranger's account is moved with limits of this server" "$(try greedy tfben unrestricted_restore=0)" "done"
is "without a shell" "$(on new sh -c 'getent passwd tfben | cut -d: -f7')" /usr/sbin/nologin
is "not as a reseller" "$(whm new listresellers)" '{"reseller": []}'
whm new removeacct username=tfben >/dev/null
is "privileges come from a trusted server" "$(try greedy tfben copy_reseller_privs=1)" "done"
is "but never the one for everything" "$(whm new panelkeel_reseller user=tfben | value '"all" in v["reseller"]["privileges"]')" False
whm new removeacct username=tfben >/dev/null
# It sends for ever.
lie honest; evil=$(create port=$liar tls_fingerprint="$false_key" | value 'v["transfer_session_id"]'); add "$evil" module=AccountRemoteRoot user=tfben localuser=tfben; lie endless
transfer start_transfer_session transfer_session_id="$evil" >/dev/null; for _ in $(seq 50); do [ "$(item "$evil" tfben '["bytes"]')" -lt 1000000 ] || break; sleep 0.1; done
transfer abort_transfer_session transfer_session_id="$evil" >/dev/null; for _ in $(seq 60); do [ "$(item "$evil" tfben '["state"]')" = fetching ] || break; sleep 0.1; done
is "an endless archive can be stopped" "$(item "$evil" tfben '["state"]')" aborted; gone "an endless archive" tfben
# The same address with another key: somebody took its place.
lie honest; on old sh -c 'kill "$(cat /srv/evil/ready)"; rm -f /srv/evil/seen'; sleep 0.3; liar_start
bad "a server that has another key now is refused" create port=$liar tls_fingerprint="$false_key"
is "before it gets the login" "$(on old sh -c 'cat /srv/evil/seen 2>/dev/null')" ""

# ---- other accounts ----
code() { on new curl -sk -o /dev/null -w '%{http_code}' "$@"; }
is "an account may send itself" "$(code -u "tfben:$ben_pw" "https://old.example:2083/transfer/archive?account=tfben&id=abcdefgh1")" 200
for port in 2083 2087; do
    is "but nobody else, port $port" "$(code -u "tfben:$ben_pw" "https://old.example:$port/transfer/archive?account=tfanna&id=abcdefgh2")" 403
    is "nor without a login, port $port" "$(code "https://old.example:$port/transfer/archive?account=tfanna&id=abcdefgh3")" 403
done
# What a customer's own program can say to the panel.
says() { as "$1" tfben python3 -I -c 'import socket,sys
s=socket.socket(socket.AF_UNIX); s.connect("/run/user.sock"); s.sendall(sys.argv[1].encode()+b"\n"); print(s.makefile().readline())' "{\"auth\":\"local_user\",\"op\":{\"transfer\":$2}}" 2>&1 || true; }
for op in '"overview"' '{"sessions":{"id":null}}' '{"send":{"account":"tfanna","id":"abcdefgh4","skip":{}}}' '{"sent":{"account":"tfanna","id":"abcdefgh2"}}' '{"readdress":{"account":"tfben","from":"192.0.2.1","to":"192.0.2.9"}}'; do
    has "a customer's program may not ask for ${op:0:24}" "$(says old "$op")" Err
done
bad "nor read the folder with archives" as old tfben ls /srv/backups
is "the old server still has everybody" "$(whm old listaccts | value 'sorted(a["user"] for a in v["acct"])')" "['tfanna', 'tfben', 'tfcarl', 'tfeve']"
is "with their files" "$(files old tfanna)" "$before"

# ---- the screens ----
if [ -n "${PUPPETEER:-}" ]; then
    for u in $(whm new listaccts | value '" ".join(a["user"] for a in v["acct"])'); do whm new removeacct username="$u" >/dev/null; done
    env -u HTTPS_PROXY DIR="$dir" NEW="${first[new]}" ROOT_PW="$root_pw" BEN_PW="$ben_pw" KEY="$key" timeout 300 nsenter --target "${first[new]}" --net node "$here/transfer.mjs" 9>&- || failed=1
else
    echo "the screens were not tried: PUPPETEER is not set"
fi
