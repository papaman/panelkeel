#!/bin/bash
# Uses contacts, messages, keys, pictures, file types and compression of REAL accounts, behind a real Apache and with
# the real gpg and ssh programs, and attacks one account from the other.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/preferences.sh [target/debug]
# Needs a running Apache, PHP-FPM, exim4, dovecot-core, gnupg, openssh-server and python3. Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}"); cd "$(dirname "$0")/.."
users="prefone preftwo"
(exec 3<>/dev/tcp/127.0.0.1/80) 2>/dev/null || { echo "Apache is not running" >&2; exit 1; }
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
# The broker writes these while it believes that there is a mail server.
mail_files="/etc/valiases /etc/vfilters /etc/vdomainaliases /etc/userdomains /etc/localdomains /etc/secondarymx /etc/manualmx"
for f in $mail_files; do [ ! -e "$f" ] || { echo "$f already exists" >&2; exit 1; }; done
[ ! -e /var/cpanel/news ] || { echo "/var/cpanel/news already exists" >&2; exit 1; }
dir=$(mktemp -d); chmod 755 "$dir"
pids=() made_user= made_mail= sshd=
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the logs"; tail -n 20 "$dir"/*.log; }
    for u in $users; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ -z "$sshd" ] || kill "$sshd" 2>/dev/null || true
    [ ${#pids[@]} = 0 ] || { kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; }
    # If the panel could not remove an account: a PHP pool of a missing user would stop PHP for the whole machine.
    for u in $users; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf /var/lib/panelkeel/ssl/accounts/$u
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    [ -z "$made_user" ] || userdel panelkeel-apps
    [ -z "$made_mail" ] || rmdir /etc/panelkeel-mail
    stop_gate; rm -rf "$dir" $mail_files /var/cpanel/news; rmdir /var/cpanel 2>/dev/null || true
}
# shellcheck source=tests/gate.sh
. tests/gate.sh
trap finish EXIT
# For the broker only, messages go into a file instead of into the world.
printf '#!/bin/sh\n{ echo "to: $4"; cat; } >> %s/mail\n' "$dir" > "$dir/exim4"; chmod 755 "$dir/exim4"; : > "$dir/mail"
[ -d /etc/panelkeel-mail ] || { mkdir /etc/panelkeel-mail; made_mail=1; }
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json
export PANELKEEL_SHARED_IP=127.0.0.1 PANELKEEL_APPS_SOCKET=$dir/apps/runner.sock PANELKEEL_APPS_SITES=$dir/apps/sites
export PANELKEEL_LOG_DIR=$dir/log; mkdir "$dir/log" "$dir/files"; cp crates/apps/files/* "$dir/files/"
getent passwd panelkeel-apps >/dev/null || { useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-apps; made_user=1; }
install -d -o panelkeel-apps "$dir/apps" "$dir/log-apps"
# As the unit starts it.
caps=-all,+setuid,+setgid,+kill
PANELKEEL_APPS_FILES=$dir/files PANELKEEL_LOG_DIR=$dir/log-apps setpriv --reuid panelkeel-apps --regid panelkeel-apps \
    --groups "$(getent group www-data | cut -d: -f3)" --bounding-set $caps --inh-caps $caps --ambient-caps $caps --no-new-privs \
    "$bin/panelkeel-apps" 2>"$dir/apps.log" 9>&- & pids+=($!)
# Outside the build folder, which other users may not be able to open.
install -m 755 "$bin"/{panelkeel-broker,panelkeel-function,panelkeel-files,whmapi1,uapi} "$dir/"; bin=$dir
unshare --mount sh -c 'mount --bind "$1/exim4" /usr/sbin/exim4; mount --bind /bin/true /usr/bin/doveadm; exec "$1/panelkeel-broker"' sh "$dir" 2>"$dir/broker.log" 9>&- & pids+=($!); broker=$!
for _ in $(seq 50); do [ -S "$PANELKEEL_USER_SOCKET" ] && [ -S "$PANELKEEL_APPS_SOCKET" ] && break; sleep 0.1; done

failed=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1: ${2:-}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [${2:0:600}], wanted [$3] in it"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "has [$3]"; fi; }
good() { local n=$1 out; shift; if out=$("$@"); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@"); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["reason"]); sys.exit(1-m["result"])'; }
# api ACCOUNT MODULE FUNCTION key=value...: prints the data or the error.
api() { local u=$1; shift; "$bin/uapi" --output=json --user="$u" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"], ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
# One that reads its parameters from standard input, as secrets should come.
api_in() { api "$1" --input=json "${@:2}"; }
get() { python3 -c 'import json,sys
v=json.load(sys.stdin)
for k in sys.argv[1].split("."): v=v[int(k)] if isinstance(v,list) else v[k]
print(v if isinstance(v,str) else json.dumps(v))' "$1"; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups env HOME=/home/$u USER=$u "$@" 9>&-; }
visit() { local host=$1 path=$2; shift 2; curl -s --noproxy '*' --max-time 20 -H "Host: $host.example" "$@" "http://127.0.0.1$path"; }
# A change of Apache's settings needs a moment to reach every process.
until_has() { local end=$((SECONDS + 10)) want=$1 out=; shift; while [ $SECONDS -lt $end ]; do out=$("$@" 2>&1 || true); [[ "$out" != *"$want"* ]] || break; sleep 0.2; done; echo "$out"; }
one=/home/prefone two=/home/preftwo
good "an account" whm createacct username=prefone domain=prefone.example password=first-pass-1 contactemail=old@else.example
good "a second account" whm createacct username=preftwo domain=preftwo.example password=second-pass-2
[ $failed = 0 ] || exit 1
as preftwo sh -c "echo TWOSECRET > $two/secret; chmod 600 $two/secret"
echo ROOTSECRET > "$dir/root"; chmod 600 "$dir/root"

echo "== contacts and messages"
# From now on the mail server looks as if it was set up. Making accounts needs a real one then, messages do not.
mail_seems() { nsenter -t "$broker" -m sh -c "$1"; }
mail_seems 'mount -t tmpfs none /etc/panelkeel-mail; echo test.example > /etc/panelkeel-mail/hostname'
contact() { printf '{"password":"%s","old_address":["%s"],"address":["%s"]}' "$@" | api_in prefone ContactInformation set_email_addresses; }
bad "a wrong password changes nothing" contact wrong old@else.example new@else.example
bad "nor does a wrong old address" contact first-pass-1 other@else.example new@else.example
bad "an address that is an option is refused" contact first-pass-1 old@else.example "-oQ/tmp@else.example"
good "the address changes" contact first-pass-1 old@else.example new@else.example
has "the old address hears of it" "$(cat "$dir/mail")" "to: old@else.example"
has "the new one too" "$(cat "$dir/mail")" "to: new@else.example"
is "the account has it" "$(api prefone Variables get_user_information name=contact_email | get contact_email)" new@else.example
good "messages about passwords go off" api prefone ContactInformation set_notification_preferences 'preferences={"notify_password_change":0}'
has "which is a message itself" "$(cat "$dir/mail")" "turned off"
: >"$dir/mail"
change() { printf '{"oldpass":"%s","newpass":"%s"}' "$1" "$2" | api_in prefone Users change_password; }
good "the password changes" change first-pass-1 other-pass-3
is "without a message" "$(cat "$dir/mail")" ""
api prefone ContactInformation set_notification_preferences 'preferences={"notify_password_change":1}' >/dev/null
good "and again" change other-pass-3 first-pass-1
has "now with one" "$(cat "$dir/mail")" "to: new@else.example"
lacks "that does not hold the password" "$(cat "$dir/mail")" first-pass-1
lacks "no log has a password" "$(cat "$dir"/log*/* "$dir"/*.log)" other-pass-3
mail_seems 'umount /etc/panelkeel-mail'

echo "== news"
mkdir -p /var/cpanel/news/root; echo '<b>Work on Sunday</b>' > /var/cpanel/news/global-news
is "news for everybody" "$(api prefone News get_news type=global | get 0 | tr -d '\n')" "<b>Work on Sunday</b>"
ln -sf "$dir/root" /var/cpanel/news/root/news
lacks "a link among the news leads nowhere" "$(api prefone News get_news type=cpanel || true)" ROOTSECRET

echo "== encryption keys"
(while :; do ps -eo args; sleep 0.05; done > "$dir/ps" 2>/dev/null 9>&-) & look=$!; pids+=($look)
both=$(api prefone GPG list_public_keys 2>&1 & api prefone GPG list_secret_keys 2>&1; wait)
is "two questions at once do not disturb each other" "$(tr -d '[:space:]' <<<"$both")" "[][]"
good "a key is made" api_in prefone GPG generate_key <<<'{"name":"Ännë One","email":"one@prefone.example","passphrase":"secret of the key","keysize":2048}'
key=$(api prefone GPG list_secret_keys); id=$(get 0.id <<<"$key")
has "with the owner's name" "$key" "Ännë"
is "in its own folder, closed" "$(stat -c '%U %a' $one/.gnupg)" "prefone 700"
api prefone GPG export_public_key key_id="$id" | get key_data > "$dir/public.asc"; chmod 644 "$dir/public.asc"
has "the public key can be read" "$(gpg --batch --homedir "$(mktemp -d -p "$dir")" --show-keys "$dir/public.asc" 2>&1)" "one@prefone.example"
bad "a wrong passphrase exports nothing" api_in prefone GPG export_secret_key <<<"{\"key_id\":\"$id\",\"passphrase\":\"wrong\"}"
secret=$(api_in prefone GPG export_secret_key <<<"{\"key_id\":\"$id\",\"passphrase\":\"secret of the key\"}" | get key_data || true)
has "the right one does" "$secret" "BEGIN PGP PRIVATE KEY BLOCK"
kill $look; wait $look 2>/dev/null || true
lacks "no argument has the passphrase" "$(cat "$dir/ps")" "secret of the key"
lacks "no log either" "$(cat "$dir"/log*/* "$dir"/*.log)" "secret of the key"
python3 -c 'import json,sys; print(json.dumps({"key_data": open(sys.argv[1]).read()}))' "$dir/public.asc" > "$dir/import.json"
is "another account brings the public key in" "$(api_in preftwo GPG import_key < "$dir/import.json" | get key_id)" "$id"
echo "for one only" | as preftwo gpg --batch --quiet --trust-model always -r one@prefone.example -e -o $two/message.gpg
cp $two/message.gpg $one/; chown prefone $one/message.gpg
is "and only the first one can read what it writes" "$(as prefone gpg --batch --quiet --pinentry-mode loopback --passphrase 'secret of the key' -d $one/message.gpg 2>/dev/null)" "for one only"
as prefone gpgconf --kill gpg-agent || true
bad "an id that is an option is refused" api prefone GPG export_public_key key_id=--homedir=$two/.gnupg
good "the key is deleted" api prefone GPG delete_keypair key_id="$id"
is "with both halves" "$(api prefone GPG list_public_keys)$(api prefone GPG list_secret_keys)" "[][]"
is "no agent stays behind" "$(ps -u prefone,preftwo -o stat=,args= | grep gpg-agent | grep -v ^Z || true)" ""
# A link instead of the folder must not reach the other account's keys.
as prefone sh -c "rm -rf $one/.gnupg; ln -s $two/.gnupg $one/.gnupg"
lacks "a link shows no keys of others" "$(api prefone GPG list_public_keys || true)" "one@prefone"
as prefone rm $one/.gnupg

echo "== known servers"
mkdir -p /run/sshd "$dir/ssh"; ssh-keygen -q -t ed25519 -N '' -f "$dir/ssh/first"; ssh-keygen -q -t ed25519 -N '' -f "$dir/ssh/second"
serve() { [ -z "$sshd" ] || { kill "$sshd"; sleep 0.3; }; /usr/sbin/sshd -D -f /dev/null -o ListenAddress=127.0.0.1 -p 20822 -h "$dir/ssh/$1" -o PidFile=none 2>>"$dir/sshd.log" 9>&- & sshd=$!; for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/20822) 2>/dev/null && break; sleep 0.1; done; }
serve first; at="host_name=127.0.0.1 port=20822"
is "a new server is not known" "$(api prefone KnownHosts verify $at | get failure_type)" new
is "and gets known" "$(api prefone KnownHosts create $at | get host.0.meta.sha256-printable)" "$(ssh-keygen -lf "$dir/ssh/first.pub" | cut -d' ' -f2)"
is "now it is" "$(api prefone KnownHosts verify $at | get status)" 1
is "ssh itself agrees" "$(as prefone ssh-keygen -F '[127.0.0.1]:20822' | tail -1 | cut -d' ' -f3)" "$(cut -d' ' -f2 "$dir/ssh/first.pub")"
serve second
is "another key is noticed" "$(api prefone KnownHosts verify $at | get failure_type)" changed
good "it can be trusted" api prefone KnownHosts update $at
is "then it is known" "$(api prefone KnownHosts verify $at | get status)" 1
good "and forgotten" api prefone KnownHosts delete $at
is "for good" "$(api prefone KnownHosts verify $at | get failure_type)" new
bad "a name that is an option is refused" api prefone KnownHosts create host_name=-f/etc/passwd

echo "== what PHP runs, types and compression"
www=$one/public_html
as prefone sh -c "echo '<?php echo 6*7;' > $www/old.page; echo x > $www/a.widget; yes word | head -5000 > $www/long.txt"
lacks "a file is not run" "$(visit prefone /old.page | grep -v '<?php' || true)" 42
good "until its ending is added" api prefone Mime add_handler extension=.page handler=application/x-httpd-php
is "then it is" "$(until_has 42 visit prefone /old.page)" 42
as preftwo sh -c "echo '<?php echo 6*7;' > $two/public_html/old.page"
has "not for the other account" "$(visit preftwo /old.page)" "<?php"
bad "other programs are refused" api prefone Mime add_handler extension=.pl handler=cgi-script
bad "an ending cannot carry settings" api prefone Mime add_handler 'extension=x">SetHandler' handler=application/x-httpd-php
good "it can go" api prefone Mime delete_handler extension=.page
has "and the file is text again" "$(until_has '<?php' visit prefone /old.page)" "<?php"
good "a type is added" api prefone Mime add_mime extension=.widget type=application/x-widget
has "browsers get it" "$(visit prefone /a.widget -I)" "application/x-widget"
good "and deleted" api prefone Mime delete_mime type=application/x-widget
lacks "then they do not" "$(visit prefone /a.widget -I)" "x-widget"
good "text is compressed" api prefone PanelKeelFiles set_compression dir=public_html type=text/plain
has "the server sends it so" "$(visit prefone /long.txt -H 'Accept-Encoding: gzip' -o /dev/null -D -)" "Content-Encoding: gzip"
is "and browsers read it" "$(visit prefone /long.txt --compressed | wc -l)" 5000
echo '<h1>lost</h1>' > "$dir/404"
good "an error page is written" api prefone Fileman save_file_content dir=public_html file=404.shtml content="$(cat "$dir/404")"
is "and visitors see it" "$(visit prefone /nowhere)" "<h1>lost</h1>"

echo "== pictures and sizes"
python3 - "$www/a.png" <<'PY'
import struct, sys, zlib
part = lambda kind, data: struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
rows = b"".join(b"\0" + bytes([9, 99, 199]) * 60 for _ in range(30))
open(sys.argv[1], "wb").write(b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack(">IIBBBBB", 60, 30, 8, 2, 0, 0, 0)) + part(b"IDAT", zlib.compress(rows)) + part(b"IEND", b""))
PY
chown prefone $www/a.png
is "a picture has a size" "$(api prefone ImageManager get_dimensions image_file=public_html/a.png)" '{"height": 30, "width": 60}'
good "it is made smaller" api prefone ImageManager resize_image image_file=public_html/a.png width=20 height=10
good "and another kind" api prefone ImageManager convert_file image_file=public_html/a.png type=jpg
is "the new one is the customer's" "$(stat -c %U $www/a.jpg) $(head -c 2 $www/a.jpg | od -An -tx1)" "prefone  ff d8"
has "sizes are counted" "$(api prefone DiskUsage fetchdiskusage path=public_html)" '"name": "public_html"'

echo "== the other account and root stay closed"
before=$(find $two -printf '%p %U %G %m %s\n' | sort)
as prefone sh -c "mkdir -p $one/.cpanel $one/trap; rm -rf $one/.cpanel/nvdata; ln -s $two $one/.cpanel/nvdata; ln -s $two $one/linked; ln -s $two/secret $one/trap/a.png; ln -s $dir/root $one/trap/b.png"
bad "sizes follow no link" api prefone DiskUsage fetchdiskusage path=linked
# A link counts from the home directory, so this one leads to a folder in it that does not exist yet.
lacks "stored values follow no link" "$(api prefone Personalization get 'names=["secret"]' || true)" TWOSECRET
api prefone Personalization set 'personalization={"x":"1"}' >/dev/null || true
bad "nor do paths with dots" api prefone DiskUsage fetchdiskusage path=../preftwo
lacks "no character set of other files" "$(api prefone Encoding guess_file file=linked/secret || true)" us-ascii
for f in a.png b.png; do bad "no picture behind the link $f" api prefone ImageManager convert_file image_file=trap/$f type=jpg; done
bad "no picture is put elsewhere" api prefone ImageManager resize_image image_file=public_html/a.png width=9 height=9 save_original_as=linked/x.png
as prefone sh -c "rm -f $www/.htaccess; ln -s $two/public_html/.htaccess $www/.htaccess"
api prefone Mime add_mime extension=.x type=text/x-own >/dev/null || true
as prefone sh -c "rm -rf $one/.trash; ln -s $two $one/.trash"
bad "the trash is no way out" api prefone Trash remove path=.trash/secret
is "nothing of the other account changed" "$(find $two -printf '%p %U %G %m %s\n' | sort)" "$before"
is "nobody uses the panel for others" "$(as preftwo "$bin/uapi" --output=json --user=prefone Locale get_attributes 2>&1 | grep -c '"status": *1' || true)" 0
is "every file still belongs to its owner" "$(find $one ! -user prefone; find $two ! -user preftwo)" ""

[ $failed = 0 ] && echo "all good" || exit 1
