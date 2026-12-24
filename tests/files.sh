#!/bin/bash
# Works on the files of REAL accounts, over HTTPS and on the command line, and attacks one from the other.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/files.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
users="filone filtwo"
(exec 3<>/dev/tcp/127.0.0.1/80) 2>/dev/null || { echo "Apache is not running" >&2; exit 1; }
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
pids=()
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the logs"; tail -n 20 "$dir"/*.log; }
    for u in $users; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || { kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; }
    # If the panel could not remove an account: a PHP pool of a missing user would stop PHP for the whole machine.
    for u in $users; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf /var/lib/panelkeel/ssl/accounts/$u
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    stop_gate; rm -rf "$dir" /tmp/panelkeel-files-*
}
trap finish EXIT
# shellcheck source=tests/gate.sh
. "$(dirname "$0")/gate.sh"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
nobody=$(id -u nobody); chown nobody "$dir/key.pem"
# Outside the build folder, which other users may not be able to open.
install -m 755 "$bin"/{panelkeel-broker,panelkeel-function,panelkeel-files,panelkeel-web,whmapi1,uapi,cpapi2} "$dir/"
bin=$dir
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json
export PANELKEEL_WEB_UID=$nobody PANELKEEL_SHARED_IP=127.0.0.1
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
for _ in $(seq 50); do [ -S "$PANELKEEL_USER_SOCKET" ] && break; sleep 0.1; done
env PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20834 PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20874 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20824 PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20864 \
    PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20854 PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20964 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20954 \
    PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:20784 PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:20774 PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:20804 PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:20794 \
    setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & pids+=($!)
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/20864) 2>/dev/null && break; sleep 0.1; done

failed=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1: ${2:-}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
good() { local n=$1 out; shift; if out=$("$@"); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@"); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
result='import json,sys; a=json.load(sys.stdin); a=a.get("result", a); print(json.dumps(a["data"], ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'
# uapi ACCOUNT MODULE FUNCTION key=value...: prints the data or the error.
uapi() { local u=$1; shift; "$bin/uapi" --output=json --user="$u" "$@" | python3 -c "$result"; }
fm() { local u=$1; shift; uapi "$u" Fileman "$@"; }
get() { python3 -c 'import json,sys
v=json.load(sys.stdin)
for k in sys.argv[1].split("."): v=v[int(k)] if isinstance(v,list) else v[k]
print(v if not isinstance(v,(dict,list)) else json.dumps(v))' "$1"; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }
C=https://localhost:20834
web() { curl -s --noproxy '*' --cacert "$dir/cert.pem" --path-as-is "$@"; }
one=/home/filone two=/home/filtwo

whm addpkg name=filone-shell hasshell=1 >/dev/null
good "an account" whm createacct username=filone domain=filone.example password=first-pass plan=filone-shell
# The restricted shell has its own test. This one is about keys.
good "a full shell" whm modifyacct user=filone SHELL=/bin/bash
good "a second account" whm createacct username=filtwo domain=filtwo.example password=second-pass
[ $failed = 0 ] || exit 1
umask 077; echo ROOTSECRET > "$dir/rootfile"; echo ROOTSECRET > /tmp/panelkeel-files-root; umask 022
as filtwo sh -c "echo TWOSECRET > $two/secret; chmod 644 $two/secret"
before=$(find $two -printf '%p %U %G %m %s\n' | sort)

echo "== the customer's own files"
good "save a file" fm filone save_file_content dir=$one/public_html file=index.php 'content=<?php echo "hé";'
is "it belongs to the customer" "$(stat -c '%U %G %a' $one/public_html/index.php)" "filone filone 644"
is "and reads back" "$(fm filone get_file_content dir=public_html file=index.php | get content)" '<?php echo "hé";'
good "a folder" fm filone mkdir path=public_html name=images permissions=0750
is "with its permissions" "$(stat -c '%U %a' $one/public_html/images)" "filone 750"
good "copy" fm filone copy_file source=public_html/index.php destination=public_html/images
good "an archive" fm filone compress_files source=public_html/images source-1=public_html/index.php destination=site.zip type=zip
is "that other programs open" "$(as filone unzip -l $one/site.zip | grep -c index.php)" 2
as filone tar -C $one/public_html -cjf $one/other.tar.bz2 images index.php
good "an archive from another program" fm filone extract_file source=other.tar.bz2 destination=new
is "gives its files back" "$(cat $one/new/images/index.php)" '<?php echo "hé";'
good "into the trash" fm filone trash_file path=new
good "and back" fm filone restore_from_trash path=new
good "permissions" fm filone set_permissions path=new/index.php permissions=0600
is "are set" "$(stat -c %a $one/new/index.php)" 600
has "search" "$(fm filone search 'regex=^index' 'attributes=user|group')" '"group": "filone", "mimeinfo": "application-x-php", "user": "filone"'
good "delete" fm filone delete_file path=new
bad "not the home itself" fm filone delete_file path=$one
is "the web server's group still has the home" "$(stat -c '%U %a' $one)" "filone 710"

echo "== links and paths that lead away"
as filone sh -c "cd $one; ln -s $two two; ln -s /etc etc; ln -s / top; ln -s ../filtwo/secret near; ln -s /tmp/panelkeel-files-root root; ln $two/secret hard 2>/dev/null || true; mkfifo pipe; ln -s /proc/self/environ env; ln -s /dev/zero zero"
for path in "dir=$two file=secret" "dir=two file=secret" "dir=. file=near" "dir=../filtwo file=secret" "dir=top$two file=secret" \
    "dir=. file=root" "dir=/etc file=shadow" "dir=etc file=passwd" "dir=top/etc file=passwd" "dir=. file=env" "dir=. file=zero" "dir=. file=pipe"; do
    # shellcheck disable=SC2086
    bad "read $path" fm filone get_file_content $path
    # shellcheck disable=SC2086
    bad "view $path" fm filone view_file $path
done
for path in $two two $one/../filtwo top/home/filtwo; do
    out=$(fm filone list_files dir=$path || true); [[ "$out" != *secret* ]] && ok "list $path" || no "list $path" "$out"
    out=$(fm filone search dir=$path || true); [[ "$out" != *filtwo/secret* && "$out" != *TWOSECRET* ]] && ok "search $path" || no "search $path" "$out"
    fm filone save_file_content dir=$path file=planted content=x >/dev/null || true
    fm filone mkdir path=$path name=planted2 >/dev/null || true
    fm filone delete_file path=$path/secret >/dev/null || true
    fm filone move_file source=$path/secret destination=mine >/dev/null || true
    fm filone trash_file path=$path/secret >/dev/null || true
    fm filone set_permissions path=$path/secret permissions=0777 >/dev/null || true
    fm filone copy_file source=$path/secret destination=copied >/dev/null || true
    fm filone compress_files source=$path/secret destination=$path/x.zip type=zip >/dev/null || true
    fm filone extract_file source=site.zip destination=$path >/dev/null || true
done
is "nothing of the other account changed" "$(find $two -printf '%p %U %G %m %s\n' | sort)" "$before"
is "and nothing of it came over" "$(grep -rls -D skip SECRET $one || true)" ""
[ ! -e /etc/planted ] && [ ! -e /etc/planted2 ] && ok "nothing in /etc" || no "nothing in /etc"
good "deleting a link" fm filone delete_file path=two
is "keeps what it points to" "$(cat $two/secret)" TWOSECRET
as filone sh -c "cd $one; mkdir -p evil/1 evil/2/a; ln -s $two evil/1/a; echo planted > evil/2/a/planted; tar cf evil.tar -C evil/1 a; tar rf evil.tar -C evil/2 a/planted"
bad "an archive that writes through its own link" fm filone extract_file source=evil.tar destination=opened
[ ! -e $two/planted ] && ok "wrote nothing" || no "wrote nothing"
as filone sh -c "mv $one/.trash $one/old-trash; ln -s $two $one/.trash"
bad "a trash that is a link" fm filone empty_trash
is "the other account is still as it was" "$(find $two -printf '%p %U %G %m %s\n' | sort)" "$before"
fm filone delete_file path=.trash >/dev/null

echo "== while the customer exchanges files for links"
as filone python3 - $one $two <<'P' & racer=$!
import os, sys, time
one, two = sys.argv[1:]
os.chdir(one); os.makedirs("race", exist_ok=True)
end = time.time() + 60
while not os.path.exists("stop") and time.time() < end:
    try:
        os.mkdir("race/d"); open("race/d/secret", "w").close()
        for name in os.listdir("race/d"): os.unlink("race/d/" + name)
        os.rmdir("race/d"); os.symlink(two, "race/d"); os.unlink("race/d")
    except OSError: pass
P
for _ in $(seq 40); do
    fm filone get_file_content dir=race/d file=secret 2>/dev/null || true
    fm filone save_file_content dir=race/d file=planted content=x || true
    fm filone delete_file path=race/d/secret || true
done > "$dir/race"
as filone touch $one/stop; wait $racer
! grep -q SECRET "$dir/race" && ok "nothing was read" || no "nothing was read"
is "and nothing was written or deleted" "$(find $two -printf '%p %U %G %m %s\n' | sort)" "$before"

echo "== who may ask"
bad "another account's files on the command line" as filone "$dir/uapi" --output=json --user=filtwo Fileman list_files dir=/
is "one's own" "$(as filone "$dir/uapi" --output=json Fileman get_file_content dir=public_html file=index.php | get result.data.from_char)" UTF-8
token=$(whm uapi_cpanel cpanel.user=filone cpanel.module=Tokens cpanel.function=create_full_access name=t | get uapi.data.token)
auth=(-H "Authorization: cpanel filone:$token")
is "with a token" "$(web "${auth[@]}" "$C/execute/Fileman/get_file_content?dir=public_html&file=index.php" | get status)" 1
is "without" "$(web -o /dev/null -w '%{http_code}' "$C/execute/Fileman/list_files?dir=/")" 403
[ -z "$(pgrep -u filone -x panelkeel-files)" ] && ok "no program is left over" || no "no program is left over"

echo "== uploads and downloads"
up() { web "${auth[@]}" "$@" "$C/execute/Fileman/upload_files"; }
head -c 30000000 /dev/urandom > "$dir/big.bin"; chmod 644 "$dir/big.bin"
answer=$(up -F dir=up -F "file-0=@$dir/big.bin;filename=big Ω.bin" -F "file-1=@$dir/cert.pem;filename=big Ω.bin")
is "two files with one name" "$(get data.uploads.1.file <<<"$answer") $(get data.succeeded <<<"$answer")" "big Ω-2.bin 2"
cmp -s "$dir/big.bin" "$one/up/big Ω.bin" && ok "the file is whole" || no "the file is whole"
is "it belongs to the customer" "$(stat -c '%U %a' "$one/up/big Ω.bin")" "filone 644"
has "an existing file stays" "$(up -F dir=up -F "file-0=@$dir/cert.pem;filename=big Ω.bin")" "already exists"
is "unless asked" "$(up -F dir=up -F overwrite=1 -F permissions=0600 -F "file-0=@$dir/cert.pem;filename=big Ω-2.bin" | get data.succeeded)" 1
for name in ../x .. a/b; do
    is "the name $name" "$(python3 - "$C" "$token" "$name" "$dir/cert.pem" <<'P'
import http.client, json, ssl, sys
host, token, name, ca = sys.argv[1:]
body = f'--b\r\nContent-Disposition: form-data; name="file-0"; filename="{name}"\r\n\r\nx\r\n--b--\r\n'
c = http.client.HTTPSConnection(host.removeprefix("https://"), context=ssl.create_default_context(cafile=ca))
c.request("POST", "/execute/Fileman/upload_files", body, {"Authorization": f"cpanel filone:{token}", "Content-Type": "multipart/form-data; boundary=b"})
print(json.load(c.getresponse())["data"]["failed"])
P
)" 1
done
as filtwo sh -c "mkdir $two/.panelkeel; echo x > $two/.panelkeel/0123456789abcdef0123456789abcdef"
before=$(find $two -printf '%p %U %G %m %s\n' | sort)
has "a file in the address is not a file" "$(web "${auth[@]}" -X POST "$C/execute/Fileman/upload_files?file-0=0123456789abcdef0123456789abcdef/x")" "multipart/form-data"
has "nor in the form" "$(up -F 'file-0=0123456789abcdef0123456789abcdef/x')" "at least one file"
is "an upload without permission" "$(web -o /dev/null -w '%{http_code}' -F "file-0=@$dir/cert.pem" "$C/execute/Fileman/upload_files")" 403
is "with a wrong token" "$(web -o /dev/null -w '%{http_code}' -H "Authorization: cpanel filtwo:$token" -F "file-0=@$dir/cert.pem" "$C/execute/Fileman/upload_files")" 403
is "no upload is left over" "$(ls -A $one/.panelkeel)" ""
( timeout 1 curl -s --noproxy '*' --cacert "$dir/cert.pem" --limit-rate 1M "${auth[@]}" -F dir=up -F "file-0=@$dir/big.bin;filename=half" "$C/execute/Fileman/upload_files" || true ) >/dev/null
sleep 0.5; [ ! -e $one/up/half ] && ok "half a file gets no place" || no "half a file gets no place"
fetch() { web "${auth[@]}" -G "$C/files/download" "$@"; }
fetch --data-urlencode "path=up/big Ω.bin" -D "$dir/head" -o "$dir/again"
cmp -s "$dir/big.bin" "$dir/again" && ok "a download" || no "a download"
has "is saved and not shown" "$(cat "$dir/head")" "content-disposition: attachment; filename*=UTF-8''big%20%CE%A9.bin"
has "and can do nothing" "$(cat "$dir/head")" "default-src 'none'; sandbox"
as filone sh -c "echo '<script>1</script>' > $one/x.svg; cp $one/x.svg $one/x.png"
fetch -d path=x.svg -d show=1 -D "$dir/head" -o /dev/null; has "a picture with a script is not shown" "$(cat "$dir/head")" "content-type: application/octet-stream"
fetch -d path=x.png -d show=1 -D "$dir/head" -o /dev/null; has "a plain picture is" "$(cat "$dir/head")" "content-type: image/png"
for path in near root etc/passwd top/etc/passwd /etc/passwd $two/secret pipe zero public_html missing; do
    is "download $path" "$(fetch -d path=$path -o /dev/null -w '%{http_code}')" 404
done
is "download without permission" "$(web -o /dev/null -w '%{http_code}' "$C/files/download?path=x.png")" 403
is "nothing of the other account changed" "$(find $two -printf '%p %U %G %m %s\n' | sort)" "$before"

echo "== folders with a password"
site() { curl -s --noproxy '*' --max-time 10 -o /dev/null -w '%{http_code}' -H "Host: ${3:-filone}.example" ${2:+-u "$2"} "http://127.0.0.1$1"; }
privacy() { local u=$1; shift; uapi "$u" DirectoryPrivacy "$@"; }
as filone sh -c "mkdir -p $one/public_html/club/deep; echo hello > $one/public_html/club/page.txt; echo hello > $one/public_html/club/deep/page.txt; printf 'ErrorDocument 404 gone\n' > $one/public_html/club/.htaccess"
is "open at first" "$(site /club/page.txt)" 200
good "protect it" privacy filone configure_directory_protection dir=public_html/club enabled=1 'authname=Club "A" \ 1'
is "closed" "$(site /club/page.txt)" 401
good "a visitor" privacy filone add_user dir=public_html/club user=vera 'password=paß word'
is "who may come in" "$(site /club/page.txt 'vera:paß word')" 200
is "also below" "$(site /club/deep/page.txt 'vera:paß word') $(site /club/deep/page.txt)" "200 401"
is "but not with another password" "$(site /club/page.txt vera:guess)" 401
good "a new password" privacy filone add_user dir=public_html/club user=vera password=second
is "replaces the old one" "$(site /club/page.txt vera:second) $(site /club/page.txt 'vera:paß word')" "200 401"
is "the customer's own line works" "$(curl -s --noproxy '*' -u vera:second -H 'Host: filone.example' http://127.0.0.1/club/missing)" gone
is "nobody can fetch the passwords" "$(site /club/.htaccess vera:second) $(site /.htpasswds/public_html/club/passwd)" "403 403"
out=$(as filtwo cat $one/.htpasswds/public_html/club/passwd 2>&1 || true); [[ "$out" != *vera* ]] && ok "nor read them on the server" || no "nor read them on the server" "$out"
is "the web server accepts it" "$(apache2ctl configtest 2>&1 | grep -c 'Syntax OK')" 1
good "delete the visitor" privacy filone delete_user dir=public_html/club user=vera
is "who stays outside" "$(site /club/page.txt vera:second)" 401
good "open it again" privacy filone configure_directory_protection dir=public_html/club enabled=0
is "open" "$(site /club/page.txt)" 200
is "with only the customer's line left" "$(cat $one/public_html/club/.htaccess)" "ErrorDocument 404 gone"
for kind in "disabled 403" "standard 200" "fancy 200"; do
    good "list of files ${kind% *}" uapi filone DirectoryIndexes set_indexing dir=public_html/club type=${kind% *}
    is "answers" "$(site /club/)" "${kind#* }"
done
as filone sh -c "ln -sfn $two $one/public_html/away; rm -rf $one/.htpasswds; ln -s $two $one/.htpasswds"
for path in $two $two/public_html ../filtwo/public_html public_html/away /etc .; do
    if [ "$path" != . ]; then bad "protect $path" privacy filone configure_directory_protection dir=$path enabled=1 authname=x; fi
    bad "a visitor for $path" privacy filone add_user dir=$path user=eve password=eve-password
done
is "nothing of the other account changed" "$(find $two -printf '%p %U %G %m %s\n' | sort)" "$before"
bad "a line of one's own in the name" privacy filone configure_directory_protection dir=public_html enabled=1 "authname=x
Options +ExecCGI"

echo "== SSH keys"
keys() { local u=$1; shift; uapi "$u" SSH "$@"; }
api2() { local u=$1; shift; "$bin/cpapi2" --output=json --user="$u" SSH "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["cpanelresult"]; print(a.get("error") or json.dumps(a["data"])); sys.exit("error" in a)'; }
mkdir -p /run/sshd; ssh-keygen -q -t ed25519 -N '' -f "$dir/host"
printf 'Port 20022\nListenAddress 127.0.0.1\nHostKey %s\nPidFile none\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\n' "$dir/host" > "$dir/sshd.conf"
/usr/sbin/sshd -D -e -f "$dir/sshd.conf" 2>"$dir/sshd.log" 9>&- & pids+=($!)
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/20022) 2>/dev/null && break; sleep 0.1; done
login() { ssh -F none -i "$1" -p 20022 -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$2@127.0.0.1" id -un 2>&1 </dev/null; }
good "a key" keys filone genkey name=work bits=2048
is "only for its owner" "$(stat -c '%U %a' $one/.ssh $one/.ssh/work | xargs)" "filone 700 filone 600"
umask 077; keys filone fetchkey name=work | get 0.key > "$dir/work"; umask 022
bad "it opens nothing yet" login "$dir/work" filone
good "allow it" api2 filone authkey key=work action=authorize
is "it opens the account" "$(login "$dir/work" filone)" filone
bad "and no other one" login "$dir/work" filtwo
good "take it back" api2 filone authkey key=work action=deauthorize
bad "it is closed" login "$dir/work" filone
good "a key with a passphrase" keys filone genkey name=closed bits=2048 'passphrase=open sesame'
is "that the standard program opens" "$(ssh-keygen -y -P 'open sesame' -f $one/.ssh/closed | cut -d' ' -f2)" "$(cut -d' ' -f2 $one/.ssh/closed.pub)"
if ssh-keygen -y -P wrong -f $one/.ssh/closed >/dev/null 2>&1; then no "only with the passphrase"; else ok "only with the passphrase"; fi
ssh-keygen -q -t ed25519 -N '' -C mine -f "$dir/mine"
good "bring a key" api2 filone importkey name=mine "key=$(cat "$dir/mine")"
api2 filone authkey key=mine action=authorize >/dev/null
is "it opens the account" "$(login "$dir/mine" filone)" filone
good "delete it" keys filone delkey name=mine pub=1
bad "with its access" login "$dir/mine" filone
for name in ../../filtwo/secret /etc/shadow authorized_keys config; do
    out=$(keys filone fetchkey name=$name || true); [[ "$out" != *SECRET* && "$out" != *root:* && "$out" != *ssh-* ]] && ok "read $name as a key" || no "read $name as a key" "$out"
done
as filone sh -c "ln -s $two/secret $one/.ssh/link; ln -s /etc/shadow $one/.ssh/shadow"
for name in link shadow; do
    out=$(keys filone fetchkey name=$name || true); [[ "$out" != *SECRET* && "$out" != *root:* ]] && ok "read the link $name" || no "read the link $name" "$out"
done
as filone sh -c "mv $one/.ssh $one/old-ssh; ln -s $two $one/.ssh"
bad "a folder that is a link" keys filone genkey name=planted bits=2048
bad "nor to allow a key" api2 filone authkey key=work action=authorize
is "nothing of the other account changed" "$(find $two -printf '%p %U %G %m %s\n' | sort)" "$before"
is "no secret in the logs" "$(grep -c -e 'open sesame' -e 'PRIVATE KEY' -e eve-password "$dir"/broker.log "$dir"/web.log | cut -d: -f2 | xargs)" "0 0"

echo "== a suspended account"
whm suspendacct user=filone >/dev/null
bad "has no work done" fm filone list_files dir=/
whm unsuspendacct user=filone >/dev/null
good "until it is back" fm filone list_files dir=/

[ $failed = 0 ] && echo "ALL OK" || exit 1
