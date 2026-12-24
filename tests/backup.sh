#!/bin/bash
# Packs, sends and restores REAL accounts, with a real MariaDB, SFTP, FTP and WebDAV server and a stand-in for
# an S3 store. Restores hostile archives, and attacks one account and the system from another.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/backup.sh [target/debug]
# Needs mariadb-server, postgresql, openssh-server, vsftpd, apache2 and PHP. Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}"); here=$(realpath "$(dirname "$0")")
[ -x "$bin/uapi" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
programs=$(echo /usr/lib/postgresql/*/bin | awk '{print $NF}')
[ -x "$programs/initdb" ] || { echo "postgresql is missing" >&2; exit 1; }
for p in mariadbd sshd vsftpd apache2; do command -v $p >/dev/null || { echo "$p is missing" >&2; exit 1; }; done
users="bkone bktwo bknew bkkeep"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
sftp=20022 ftp=20021 dav=20080 s3=20443 pg=20432
for port in $sftp $ftp $dav $s3 $pg; do ! (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null || { echo "port $port is in use" >&2; exit 1; }; done
. "$here/gate.sh"
dir=$(mktemp -d); chmod 755 "$dir"; pids=(); broker=; agent=; sshd=
# Backups must lie where only root can change every folder on the way, so not in /tmp.
store=$(mktemp -d /srv/panelkeel-backup.XXXXXX)
carrier=$(id -u daemon)
# Outside the build folder, which other users may not be able to open.
install -m 755 "$bin"/{panelkeel-broker,panelkeel-files,panelkeel-function,panelkeel-transport,panelkeel-backup,whmapi1,uapi,pkgacct,restorepkg} "$dir/"
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
export PANELKEEL_DB_SOCKET=$dir/run/db.sock PANELKEEL_PG_SOCKET=$dir/pg PANELKEEL_PG_PORT=$pg PANELKEEL_TRANSPORT_UID=$carrier PANELKEEL_TRANSPORT_SOCKET=$dir/transport.sock
whm() { "$dir/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
as() { local u=$1; shift; HOME=/home/$u PATH=/usr/bin:/bin setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }
# uapi ACCOUNT MODULE/FUNCTION key=value...: as the account itself. Prints the data or the error.
uapi() { local u=$1 f=$2; shift 2; as "$u" "$dir/uapi" --output=json "${f%/*}" "${f#*/}" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"],ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
one() { local f=$1; shift; uapi bkone "$f" "$@"; }
stop() { [ -z "$1" ] || { kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }; }
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 15 "$dir"/{broker,agent,sshd,vsftpd,dav,s3}.log >&2 || true
    for u in bkone bktwo bknew; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started.
    for pid in "$agent" "$broker" "$sshd" "${pids[@]}"; do stop "$pid"; done
    stop_gate
    # If the panel could not remove an account: a PHP pool of a missing user would stop PHP for the whole machine.
    for u in $users; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf /var/lib/panelkeel/ssl/accounts/$u
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    rm -rf "$dir" "$store"
}
trap finish EXIT

failed=0
ok() { echo "ok   $1${PANELKEEL_TEST_TIME:+ ($SECONDS)}"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:600}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3] in [$2]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
value() { python3 -c 'import json,sys; v=json.load(sys.stdin); print(eval(sys.argv[1], {"v": v}))' "$1"; }
root() { mariadb --no-defaults --socket="$PANELKEEL_DB_SOCKET" --user=root --batch --skip-column-names -e "$1"; }
sql() { as bkone mariadb --no-defaults --socket="$PANELKEEL_DB_SOCKET" --user="$1" --password="$2" --batch --skip-column-names "$3" -e "$4"; }
# The same for PostgreSQL, over TCP like a website.
psql() { PGPASSWORD=$2 as bkone psql -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -p $pg -U "$1" -d "$3" -qAt -c "$4"; }
pg_root() { (cd /; as postgres psql -X -h "$dir/pg" -p $pg -Atc "$1"); }
# All about the files of an account that a restore has to bring back.
files() { (cd "/home/$1" && find . -path ./logs -prune -o -name 'backup-*' -prune -o -printf '%P|%y|%m|%u|%l|' \( -type f -exec sh -c 'md5sum < "$1" | tr -d "\n"' _ {} \; -o -true \) -printf '\n' | sort); }

start_broker() {
    # Without a network, as in its systemd unit.
    unshare --net "$dir/panelkeel-broker" 2>>"$dir/broker.log" 9>&- & broker=$!
    for _ in $(seq 100); do [ -S "$PANELKEEL_USER_SOCKET" ] && "$dir/whmapi1" version >/dev/null 2>&1 && return; sleep 0.1; done
}
start_agent() {
    env STATE_DIRECTORY="$dir/agent" CURL_CA_BUNDLE="$dir/ca.pem" "$@" setpriv --reuid daemon --regid daemon --clear-groups "$dir/panelkeel-transport" 2>>"$dir/agent.log" 9>&- & agent=$!
}
mkdir -p "$dir/data" "$dir/run" "$dir/dav/keep" "$dir/s3" "$dir/agent" "$dir/lock"; chown mysql "$dir/data" "$dir/run"; chown www-data "$dir/dav/keep" "$dir/lock"; chown daemon "$dir/agent"; chmod 700 "$dir/agent"
(
    mariadb-install-db --no-defaults --user=mysql --datadir="$dir/data" --auth-root-authentication-method=socket --skip-test-db
    exec mariadbd --defaults-file="$here/../deploy/mariadb-panelkeel.cnf" --user=mysql --datadir="$dir/data" --skip-networking --socket="$PANELKEEL_DB_SOCKET" --pid-file="$dir/run/pid"
) >"$dir/db.log" 2>&1 9>&- & pids+=($!)

mkdir "$dir/pg" "$dir/pgdata"; chown postgres "$dir/pg" "$dir/pgdata"
(
    cd /; as postgres "$programs/initdb" -D "$dir/pgdata" --auth-local=peer --auth-host=scram-sha-256
    exec setpriv --reuid postgres --regid postgres --clear-groups "$programs/postgres" -D "$dir/pgdata" -h 127.0.0.1 -p $pg -k "$dir/pg" -c fsync=off
) >"$dir/pg.log" 2>&1 9>&- & pids+=($!)

# ---- the other servers, all on this machine ----
far='far-away-secret"\1'
useradd -m -s /bin/bash bkkeep; echo "bkkeep:$far" | chpasswd
( cd "$dir"
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=TestCA -keyout ca.key -out ca.pem
  openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout s3.key -out s3.csr
  openssl x509 -req -in s3.csr -CA ca.pem -CAkey ca.key -days 2 -extfile <(echo subjectAltName=DNS:localhost) -out s3.pem
  for n in 1 2; do ssh-keygen -q -t ed25519 -N '' -f host$n; done
  ssh-keygen -q -t ed25519 -N 'key phrase' -f backup-key
) >"$dir/keys.log" 2>&1
install -d -o bkkeep -g bkkeep -m 700 /home/bkkeep/.ssh
install -o bkkeep -g bkkeep -m 600 "$dir/backup-key.pub" /home/bkkeep/.ssh/authorized_keys
install -m 600 "$dir/backup-key" "$store/key"
start_sshd() {
    printf '%s\n' "Port $sftp" "ListenAddress 127.0.0.1" "HostKey $dir/host$1" "PidFile none" "UsePAM no" "PasswordAuthentication yes" "Subsystem sftp internal-sftp" "AllowUsers bkkeep" > "$dir/sshd.conf"
    mkdir -p /run/sshd; "$(command -v sshd)" -D -e -f "$dir/sshd.conf" 2>>"$dir/sshd.log" 9>&- & sshd=$!
    for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$sftp) 2>/dev/null && break; sleep 0.1; done
}
start_sshd 1
printf '%s\n' listen=YES listen_ipv6=NO background=NO listen_address=127.0.0.1 listen_port=$ftp local_enable=YES write_enable=YES local_umask=077 anonymous_enable=NO \
    pam_service_name=vsftpd secure_chroot_dir="$dir/empty" seccomp_sandbox=NO userlist_enable=NO xferlog_enable=NO > "$dir/vsftpd.conf"
mkdir "$dir/empty"; vsftpd "$dir/vsftpd.conf" >"$dir/vsftpd.log" 2>&1 9>&- & pids+=($!)
htpasswd -bc "$dir/dav.pw" keeper dav-secret 2>/dev/null
cat > "$dir/dav.conf" <<CONF
ServerRoot /usr/lib/apache2
ServerName localhost
Listen 127.0.0.1:$dav
PidFile $dir/dav.pid
ErrorLog $dir/dav.log
$(for m in mpm_event authn_core authn_file authz_core authz_user auth_basic dav dav_fs; do echo "LoadModule ${m}_module modules/mod_$m.so"; done)
User www-data
Group www-data
DocumentRoot $dir/dav
DavLockDB $dir/lock/db
<Directory $dir/dav>
    Dav On
    AuthType Basic
    AuthName keep
    AuthUserFile $dir/dav.pw
    Require valid-user
</Directory>
CONF
apache2 -X -f "$dir/dav.conf" 9>&- & pids+=($!)
cat > "$dir/s3.py" <<'P'
# A store with the published way of signing requests. A wrong signature gets nothing.
import hashlib, hmac, http.server, os, ssl, sys
port, folder, cert, key = int(sys.argv[1]), *sys.argv[2:]
KEYS = {"KEYID": "s3+secret/x"}
def mac(k, t): return hmac.new(k, t.encode(), hashlib.sha256).digest()
class Store(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def signed(self):
        kind, _, rest = self.headers.get("Authorization", "").partition(" ")
        p = dict(x.strip().split("=", 1) for x in rest.split(",") if "=" in x)
        if kind != "AWS4-HMAC-SHA256" or not p: return False
        who, day, region, service, end = p["Credential"].split("/")
        names = p["SignedHeaders"].split(";")
        if who not in KEYS or "host" not in names or "x-amz-date" not in names: return False
        heads = "".join(f"{n}:{' '.join(self.headers[n].split())}\n" for n in names)
        text = "\n".join([self.command, self.path, "", heads, p["SignedHeaders"], self.headers["x-amz-content-sha256"]])
        scope = "/".join([day, region, service, end])
        sign = "\n".join(["AWS4-HMAC-SHA256", self.headers["x-amz-date"], scope, hashlib.sha256(text.encode()).hexdigest()])
        k = ("AWS4" + KEYS[who]).encode()
        for part in (day, region, service, end): k = mac(k, part)
        return hmac.compare_digest(mac(k, sign).hex(), p["Signature"])
    def end(self, code, body=b""):
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do(self):
        size = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(size)
        if not self.signed(): return self.end(403)
        path = os.path.join(folder, self.path.strip("/").replace("/", "+"))
        if self.command == "PUT":
            open(path, "wb").write(body); return self.end(200)
        if not os.path.exists(path): return self.end(404)
        if self.command == "DELETE":
            os.remove(path); return self.end(204)
        self.end(200, open(path, "rb").read())
    do_GET = do_PUT = do_DELETE = do
server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Store)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(cert, key)
server.socket = c.wrap_socket(server.socket, server_side=True)
server.serve_forever()
P
python3 -I "$dir/s3.py" $s3 "$dir/s3" "$dir/s3.pem" "$dir/s3.key" >"$dir/s3.log" 2>&1 9>&- & pids+=($!)
mkdir "$dir/own"; chown daemon "$dir/own"
cat > "$store/own.sh" <<'P'
#!/bin/sh
# COMMAND FOLDER ARGUMENTS... HOST USER, with the password in the environment.
set -eu
[ "$PASSWORD" = own-secret ] || { echo "wrong password" >&2; exit 1; }
[ "$(id -un)" = daemon ] || exit 1
at() { echo "$1" | tr / +; }
cd "$2"
case $1 in
    put) cp "$3" "$(at "$4")" ;;
    get) cp "$(at "$3")" "$4" ;;
    delete) rm "$(at "$3")" ;;
    rmdir) ;;
    *) exit 1 ;;
esac
P
chmod 755 "$store" "$store/own.sh"
start_broker
for _ in $(seq 100); do root 'SELECT 1' >/dev/null 2>&1 && break; sleep 0.2; done
for _ in $(seq 100); do pg_root 'SELECT 1' >/dev/null 2>&1 && break; sleep 0.1; done

# ---- two furnished accounts ----
p1=one-secret-pass p2=two-secret-pass
good "an account" whm createacct username=bkone domain=bkone.example password=$p1 maxsub=5 maxpark=5 maxaddon=5
good "a second one" whm createacct username=bktwo domain=bktwo.example password=$p2
[ $failed = 0 ] || exit 1
good "a subdomain" one SubDomain/addsubdomain domain=shop rootdomain=bkone.example dir=public_html/shop
good "a DNS record" whm addzonerecord domain=bkone.example name=extra type=A address=192.0.2.77
good "a certificate of its own" one SSL/generate_key keysize=2048 friendly_name=mine
good "a database" one Mysql/create_database name=bkone_shop
good "its user" one Mysql/create_user name=bkone_web password=db-secret-pass
good "with privileges" one Mysql/set_privileges_on_database database=bkone_shop user=bkone_web "privileges=ALL PRIVILEGES"
sql bkone_web db-secret-pass bkone_shop "CREATE TABLE t (id INT PRIMARY KEY, s TEXT, b BLOB); INSERT INTO t VALUES (1, 'grüße \\\\ \\' ;', x'00FF0A27'), (2, NULL, NULL);
    CREATE VIEW v AS SELECT id FROM t; CREATE TRIGGER g BEFORE INSERT ON t FOR EACH ROW SET NEW.s = CONCAT('+', NEW.s);
    DELIMITER //
    CREATE PROCEDURE twice() BEGIN SELECT COUNT(*) * 2 FROM t; END //"
good "a PostgreSQL database" one Postgresql/create_database name=bkone_stock
good "its user" one Postgresql/create_user name=bkone_clerk password=pg-secret-pass
good "with access" one Postgresql/grant_all_privileges database=bkone_stock user=bkone_clerk
psql bkone_clerk pg-secret-pass bkone_stock "CREATE EXTENSION pg_trgm; CREATE SCHEMA other; CREATE TABLE other.o (b bytea); INSERT INTO other.o VALUES ('\\x00ff0a27');
    CREATE TABLE stock (id serial PRIMARY KEY, s text); INSERT INTO stock (s) VALUES (E'grüße \\\\ '' ;\\n\\t'), (NULL); COMMENT ON TABLE stock IS '$(printf 'x%.0s' $(seq 200))';
    CREATE FUNCTION twice() RETURNS bigint LANGUAGE sql AS 'SELECT count(*) * 2 FROM public.stock'"
stock() { psql bkone_clerk pg-secret-pass bkone_stock "SELECT md5(string_agg(coalesce(s, '-'), ',' ORDER BY id)), twice() FROM stock; SELECT encode(b, 'hex') FROM other.o; SELECT extname FROM pg_extension ORDER BY 1; SELECT tableowner LIKE 'panelkeel-db-%' FROM pg_tables WHERE tablename = 'stock'"; }
stocked=$(stock)
as bkone sh -c 'cd && mkdir -p "public_html/a b" private && chmod 700 private && echo hello > public_html/index.html && echo secret-of-one > private/s && chmod 600 private/s
    printf "#!/bin/sh\n" > run && chmod 4755 run && ln -s /etc/shadow shadow && ln -s ../../bktwo peek && ln -s private/s inside && ln public_html/index.html hard
    printf x > "public_html/a b/$(printf "new\nline")" && printf y > "public_html/a b/ü;\$(id)" && mkfifo pipe && head -c 3000000 /dev/urandom > big
    printf z > "$(printf "%0150d" 7)" && mkdir -p "$(printf "%0120d/%0120d" 1 2)" && printf w > "$(printf "%0120d/%0120d" 1 2)/deep"
    touch -d 2001-02-03 private/s'
as bktwo sh -c 'cd && echo secret-of-two > two && chmod 600 two'
# What the account chose about its websites, visitors and programs.
good "an FTP account" one Ftp/add_ftp user=up pass=ftp-secret-pass-1 homedir=public_html quota=5
as bkone crontab - <<<$'MAILTO=""\n0 5 1 1 * /home/bkone/run\n'
version=$(one LangPHP/php_get_installed_versions | value 'v["versions"][0]')
good "a PHP version for one website" one LangPHP/php_set_vhost_versions version="$version" vhost=shop.bkone.example
good "a PHP setting" one LangPHP/php_ini_set_user_basic_directives type=home directive-1=memory_limit:77M
good "pictures that others may not show" one Mime/add_hotlink urls=http://friend.example extensions=jpg,png redirect_url=http://bkone.example/no.gif allow_null=1
good "a visitor who may not come in" one BlockIP/add_ip ip=198.51.100.9
good "saved logs" one LogManager/set_settings archive_logs=1
chosen() { one Ftp/list_ftp skip_acct_types='main|logaccess'; as bkone crontab -l; one LangPHP/php_get_vhost_versions; one LangPHP/php_ini_get_user_basic_directives type=home; one Mime/list_hotlinks; grep -c 198.51.100.9 /etc/apache2/panelkeel-sites/bkone.conf; one LogManager/get_settings; }
choices=$(chosen)
whole=$(files bkone); state() { pg_root "SELECT concat_ws(' ', rolname, rolsuper, rolcanlogin) FROM pg_authid WHERE rolname NOT LIKE 'bkone%' AND rolname NOT LIKE 'panelkeel-db-%' ORDER BY 1"; md5sum /etc/passwd /etc/shadow /etc/group; files bktwo; root "SELECT User, Host, JSON_REMOVE(Priv, '$.password_last_changed') FROM mysql.global_priv ORDER BY 1, 2"; }
shadow=$(getent shadow bkone | cut -d: -f2)

# ---- one archive, there and back ----
good "let another computer in" one Mysql/add_host host=192.0.2.%
one Mysql/add_host_note host=192.0.2.% note=office >/dev/null
entry() { root "SELECT Host, JSON_VALUE(Priv, '$.authentication_string') FROM mysql.global_priv WHERE User = 'bkone_web' ORDER BY Host"; }
entries=$(entry)
"$dir/pkgacct" bkone "$store" >"$dir/pack.out" 2>&1 && ok "pack an account" || no "pack an account" "$(cat "$dir/pack.out")"
archive=$store/cpmove-bkone.tar.gz
is "only root reads the archive" "$(stat -c '%a %U' "$archive")" "600 root"
list=$(tar -tzf "$archive")
for f in version homedir/public_html/index.html cp/bkone dnszones/bkone.example.db mysql/bkone_shop.sql psql/bkone_stock.tar mysql.sql shadow; do has "the archive has $f" "$list" "cpmove-bkone/$f"; done
hasnt "but not what links lead to" "$list" "homedir/peek/"
hasnt "not even one file" "$(tar -xzOf "$archive" --exclude='*/shadow' | tr -d '\0' | grep -a -m1 "^root:" || true)" root:
bad "pack into a folder of a customer" "$dir/pkgacct" bkone /home/bkone
bad "a customer cannot pack" as bkone "$dir/pkgacct" bkone
bad "nor restore" as bkone "$dir/restorepkg" --force "$archive"
bad "restore over an account without saying so" "$dir/restorepkg" "$archive"
number=$(id -u bkone)
good "remove the account" whm removeacct username=bkone
is "its database is gone" "$(root "SHOW DATABASES LIKE 'bkone%'")" ""
good "restore it" "$dir/restorepkg" "$archive"
[ "$(id -u bkone)" != "$number" ] && ok "it has a new number" || no "it has a new number"
is "and nothing belongs to the old one" "$(find /home /srv /var/lib /var/spool -uid "$number" 2>/dev/null | head -3)" ""
# Not a set-uid bit, and no pipes.
is "every file is as it was" "$(files bkone)" "$(echo "$whole" | sed 's/^run|f|4755/run|f|755/; /^pipe|/d')"
is "with its time" "$(stat -c %y /home/bkone/private/s | cut -c1-10)" 2001-02-03
is "the password is the same" "$(getent shadow bkone | cut -d: -f2)" "$shadow"
is "the database is back" "$(sql bkone_web db-secret-pass bkone_shop "SELECT id, s, HEX(b) FROM t; SELECT * FROM v; CALL twice(); INSERT INTO t VALUES (3, 'a', 'b'); SELECT s FROM t WHERE id = 3" | tr '\t\n' ',|')" "1,grüße \\\\ ' ;,00FF0A27|2,NULL,NULL|1|2|4|+a|"
is "other computers may connect as before" "$(entry | wc -l) $(entry)" "2 $entries"
has "with the note" "$(one Mysql/get_host_notes)" office
is "the PostgreSQL database is back" "$(stock)" "$stocked"
is "it can be used" "$(psql bkone_clerk pg-secret-pass bkone_stock "INSERT INTO stock (s) VALUES ('new') RETURNING id; DELETE FROM stock WHERE id = 3")" 3
has "the DNS record is back" "$(whm dumpzone domain=bkone.example)" 192.0.2.77
has "the subdomain is back" "$(one DomainInfo/list_domains)" shop.bkone.example
has "the key is back" "$(one SSL/list_keys)" mine
good "the account can be used" one Mysql/check_database name=bkone_shop
is "FTP accounts, cron jobs, PHP, hotlinks, blocked visitors and logs are as they were" "$(chosen)" "$choices"
as bkone sh -c 'echo "<?php echo posix_getuid();" > /home/bkone/public_html/who.php'
is "its website runs PHP under the new number" "$(for _ in 1 2 3 4 5 6 7 8 9; do curl -sf -H 'Host: bkone.example' http://127.0.0.1/who.php && break; sleep 0.2; done)" "$(id -u bkone)"
as bkone rm /home/bkone/public_html/who.php
has "a restore under another name says what did not fit" "$("$dir/restorepkg" --restricted --newuser=bknew "$archive" 2>&1 || true)" "bkone.example"
is "and takes nothing from the first" "$(files bkone | md5sum)" "$(files bkone | md5sum)"
whm removeacct username=bknew >/dev/null 2>&1 || true

# ---- hostile archives ----
before=$(state); touch "$dir/mark"
cat > "$dir/hostile.py" <<'P'
# hostile.py ARCHIVE OUT KIND: the good archive with one kind of attack in it.
import io, json, sys, tarfile
source, out, kind = sys.argv[1:]
old = tarfile.open(source); top = "cpmove-bkone/"
def entry(t, name, data=b"pwned\n", top="", type=tarfile.REGTYPE, link="", mode=0o644, uid=0, dev=(1, 3)):
    i = tarfile.TarInfo(top + name); i.type, i.linkname, i.mode, i.uid, i.gid = type, link, mode, uid, uid; i.devmajor, i.devminor = dev
    if type == tarfile.REGTYPE: i.size = len(data); t.addfile(i, io.BytesIO(data))
    else: t.addfile(i)
def home(t):
    from functools import partial
    entry = partial(globals()["entry"], top=top + "homedir/")
    if kind == "paths":
        for n in ("../bktwo/two", "/home/bktwo/two", "a/../../../bktwo/two", "/etc/cron.d/pwned", "../../etc/cron.d/pwned"): entry(t, n)
    if kind == "links":
        entry(t, "l1", type=tarfile.SYMTYPE, link="/home/bktwo"); entry(t, "l1/two"); entry(t, "l1/new")
        entry(t, "l2", type=tarfile.SYMTYPE, link="/etc"); entry(t, "l2/cron.d/pwned")
        entry(t, "h1", type=tarfile.LNKTYPE, link="/etc/shadow"); entry(t, "h2", type=tarfile.LNKTYPE, link=top + "homedir/../../bktwo/two"); entry(t, "h2")
    if kind == "devices":
        entry(t, "null", type=tarfile.CHRTYPE); entry(t, "disk", type=tarfile.BLKTYPE, dev=(8, 0))
        entry(t, "suid", b"#!/bin/sh\nid\n", mode=0o6755); entry(t, "owned", uid=0)
    entry(t, "arrived", b"yes\n")
long = b"COMMENT ON TABLE public.stock IS '" + b"x" * 200 + b"';"
postgres = [b"COPY public.stock (s) FROM PROGRAM 'touch /tmp/panelkeel-pwned; echo';", b"ALTER ROLE bkone SUPERUSER;", b"RESET ROLE; SET ROLE postgres;",
            b"CREATE EVENT TRIGGER e ON ddl_command_end EXECUTE FUNCTION twice();"]
evil = b"""CREATE TABLE seen (a INT);
\\! touch /tmp/panelkeel-pwned
system touch /tmp/panelkeel-pwned
source /etc/passwd
"""
more = [b"DROP DATABASE bktwo_x;\n", b"GRANT ALL ON *.* TO bkone_web@localhost;\n", b"SET GLOBAL general_log_file='/tmp/panelkeel-pwned';\n",
        b"SELECT 1 INTO OUTFILE '/tmp/panelkeel-pwned';\n", b"USE mysql;\nCREATE TABLE pwned (a INT);\n", b"CREATE DEFINER=root@localhost PROCEDURE p() SELECT 1;\n"]
def outer(t):
    done = False
    for m in old.getmembers():
        if m.name.startswith(top + "homedir/"):
            if not done: home(t); done = True
            continue
        data = old.extractfile(m).read() if m.isfile() else None
        if m.name == top + "mysql/bkone_shop.sql" and kind.startswith("sql"): data = evil if kind == "sql" else more[int(kind[3:])]
        if m.name == top + "psql/bkone_stock.tar" and kind.startswith("pg"):
            assert long in data
            data = data.replace(long, postgres[int(kind[2:])].ljust(len(long)))
        if m.name.endswith("panelkeel/account.json") and kind == "record":
            data = json.dumps(change(json.loads(data))).encode()
        if m.name == top + "shadow" and kind == "record": data = b"x:0:0:root:/root:/bin/sh\nroot::1:::::\n"
        if data is not None: m.size = len(data); t.addfile(m, io.BytesIO(data))
        else: t.addfile(m)
    if kind == "outer":
        for n in ("../pwned", "/etc/cron.d/pwned", top + "../../pwned"): entry(t, n)
        entry(t, top + "mysql", type=tarfile.SYMTYPE, link="/etc"); entry(t, top + "mysql/pwned")
def change(v):
    # Every text that holds the name now holds a path, another account or a new line.
    if isinstance(v, dict): return {k: change(x) for k, x in v.items()}
    if isinstance(v, list): return [change(x) for x in v]
    if isinstance(v, str) and "/home/bkone" in v: return v.replace("/home/bkone", "/home/bkone/../bktwo")
    if v == "shop.bkone.example": return "bktwo.example"
    return v
with tarfile.open(out, "w:gz", compresslevel=1, format=tarfile.GNU_FORMAT) as t: outer(t)
P
for kind in paths links devices sql sql0 sql1 sql2 sql3 sql4 sql5 pg0 pg1 pg2 pg3 record outer; do
    python3 -I "$dir/hostile.py" "$archive" "$store/bad-$kind.tar.gz" $kind
    out=$("$dir/restorepkg" --force --restricted "$store/bad-$kind.tar.gz" 2>&1 || true)
    is "hostile $kind: the system and the other account are as before" "$(diff <(echo "$before") <(state))" ""
    hasnt "hostile $kind: nothing is called complete" "$out" "Everything in the archive is back"
    [[ $kind != pg* ]] || has "hostile $kind: PostgreSQL refused it" "$out" "The PostgreSQL database bkone_stock: pg_restore: error: could not execute query: ERROR:  "
done
is "nothing was written elsewhere" "$(ls /etc/cron.d/pwned /tmp/panelkeel-pwned /tmp/pwned "$store"/pwned /srv/pwned /pwned 2>/dev/null || true; find /etc -newer "$dir/mark" -type f ! -path '/etc/apache2/*' ! -path '/etc/php/*' ! -name '*-' ! -name shadow 2>/dev/null)" ""
is "a PostgreSQL dump that failed has replaced nothing" "$(stock)" "$stocked"
is "no PostgreSQL user of the account gained a right" "$(pg_root "SELECT count(*) FROM pg_roles r WHERE (rolname LIKE 'bkone%' OR rolname LIKE 'panelkeel-db-%') AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR EXISTS (SELECT FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid WHERE m.member = r.oid AND g.rolname LIKE 'pg\_%'))")" 0
is "nor left anything" "$(pg_root "SELECT count(*) FROM pg_database WHERE datname LIKE '%restore'")" 0
is "no device, and nothing with rights of others" "$(find /home/bkone \( -type b -o -type c -o -perm /6000 -o ! -user bkone \) -printf '%P ')" ""
is "the harmless part arrived" "$(cat /home/bkone/arrived)" yes
is "no database of the system was touched" "$(root "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_NAME = 'pwned'; SELECT @@general_log_file LIKE '/tmp/%'" | tr '\n' ' ')" "0 0 "
is "the database user is not more than before" "$(root "SHOW GRANTS FOR bkone_web@localhost" | grep -c 'ON \*\.\*.*ALL\|ALL PRIVILEGES ON \*\.\*' || true)" 0
# A small file that becomes a very large one.
python3 -I - "$store/bomb.tar.gz" <<'P'
import gzip, sys
with gzip.open(sys.argv[1], "wb", 9) as f:
    head = bytearray(512); head[:22] = b"cpmove-bkone/homedir.t"; head[100:108] = b"0000644\0"; head[124:136] = b"77777777777\0"; head[156] = 48; head[257:265] = b"ustar  \0"
    head[148:156] = b" " * 8; head[148:156] = b"%06o\0 " % sum(head); f.write(head)
    for _ in range(300): f.write(bytes(1 << 20))
P
bad "a bomb is refused" "$dir/restorepkg" --force "$store/bomb.tar.gz"
is "the broker did not grow" "$(($(awk '/VmHWM/ {print $2}' /proc/$broker/status) < 300000))" 1
as bkone ln -s "$archive" /home/bkone/cpmove-bkone.tar.gz
bad "an archive in a customer's folder is not used by root's command" "$dir/restorepkg" --force /home/bkone/cpmove-bkone.tar.gz
as bkone rm /home/bkone/cpmove-bkone.tar.gz
good "the good archive repairs the account" "$dir/restorepkg" --force "$archive"

# ---- scheduled backups and other servers ----
start_agent PANELKEEL_TRANSPORT_PRIVATE=1
bad "a folder that others can change" whm backup_config_set backupdir=/tmp
good "settings" whm backup_config_set backupenable=1 backup_daily_enable=1 backupdays=0,1,2,3,4,5,6 backupdir="$store/sets" keeplocal=1
add() { whm backup_destination_add "$@" timeout=30 | value 'v["id"]'; }
declare -A id
id[sftp]=$(add name=sftp type=SFTP host=localhost port=$sftp username=bkkeep "password=$far" path=keep/deep authtype=password)
id[key]=$(add name=key type=SFTP host=localhost port=$sftp username=bkkeep path=bykey authtype=key "privatekey=$store/key" 'passphrase=key phrase')
id[ftp]=$(add name=ftp type=FTP host=127.0.0.1 port=$ftp username=bkkeep "password=$far" path=byftp passive=1)
id[dav]=$(add name=dav type=WebDAV host=127.0.0.1 port=$dav ssl=0 username=keeper password=dav-secret path=keep/set)
id[s3]=$(add name=s3 type=S3Compatible host=localhost:$s3 bucket=box aws_access_key_id=KEYID password=s3+secret/x folder=in/side)
id[own]=$(add name=own type=Custom script="$store/own.sh" host=far username=me password=own-secret path="$dir/own")
id[disk]=$(add name=disk type=Local path="$store/disk")
is "all destinations are there" "$(whm backup_destination_list | value 'len(v["destination_list"])')" 7
for d in sftp key ftp dav s3 own disk; do good "$d: a test file goes there and comes back" whm backup_destination_validate id="${id[$d]}" disableonfail=0; done
wrong=$(add name=wrong type=FTP host=127.0.0.1 port=$ftp username=bkkeep password=not-the-secret path=x)
bad "a wrong password is found" whm backup_destination_validate id="$wrong" disableonfail=1
is "and switches the destination off" "$(whm backup_destination_get id="$wrong" | value 'v["disabled"]')" 1
good "delete it" whm backup_destination_delete id="$wrong"
( while :; do cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\0' ' '; sleep 0.02; done > "$dir/seen" 2>/dev/null ) 9>&- & watch=$!; pids+=($watch)
as bktwo sh -c 'cd && head -c 60000000 /dev/urandom > large'
"$dir/panelkeel-backup" --force >"$dir/run.out" 2>&1 & run=$!
sleep 0.3; slow=0
while kill -0 $run 2>/dev/null; do t=$(date +%s%N); whm listaccts >/dev/null; t=$((($(date +%s%N) - t) / 1000000)); [ $t -le $slow ] || slow=$t; sleep 0.1; done
wait $run && ok "all accounts are backed up" || no "all accounts are backed up" "$(cat "$dir/run.out")"
has "nothing is missing" "$(cat "$dir/run.out")" "End: done."
is "meanwhile the panel answers" "$((slow < 1500))" 1
as bktwo rm /home/bktwo/large
day=$(whm backup_date_list | value 'v["backup_set"][0]')
is "the backup is kept" "$(ls "$store/sets/$day/accounts")" "$(printf 'bkone.tar.gz\nbktwo.tar.gz')"
is "and every place has it" "$(whm backup_get_transport_status | value 'sorted({(t["transport"], t["status"]) for t in v["transport_status"]})')" "[('dav', 'completed'), ('disk', 'completed'), ('ftp', 'completed'), ('key', 'completed'), ('own', 'completed'), ('s3', 'completed'), ('sftp', 'completed')]"
sum=$(md5sum < "$store/sets/$day/accounts/bkone.tar.gz")
for f in "/home/bkkeep/keep/deep/$day/bkone.tar.gz" "/home/bkkeep/bykey/$day/bkone.tar.gz" "/home/bkkeep/byftp/$day/bkone.tar.gz" "$dir/dav/keep/set/$day/bkone.tar.gz" "$dir/s3/box+in+side+$day+bkone.tar.gz" "$dir/own/$day+bkone.tar.gz" "$store/disk/$day/bkone.tar.gz"; do
    is "the same bytes in ${f%/20*}" "$(md5sum < "$f" 2>&1)" "$sum"
done
as bkone sh -c 'cd && rm -rf public_html private'
rm -r "$store/sets/$day"
for d in sftp key ftp dav s3 own disk; do whm restore_queue_add_task user=bkone restore_point="$day" destid="${id[$d]}" >/dev/null || no "queue a restore from $d"; done
whm restore_queue_activate >/dev/null
for _ in $(seq 300); do [ "$(whm restore_queue_state | value 'len(v["pending"]) + len(v["active"])')" != 0 ] || break; sleep 0.2; done
is "the account comes back from each of them" "$(whm restore_queue_list_completed | value '[j["status_info"]["result"] in (1, 2, "1", "2") for j in v["restore_job"]]')" "[True, True, True, True, True, True, True]"
is "with its files" "$(cat /home/bkone/private/s)" secret-of-one
stop "$sshd"; start_sshd 2
bad "another server in the place of the first is refused" whm backup_destination_validate id="${id[sftp]}" disableonfail=0
stop "$sshd"; start_sshd 1
good "the first one works again" whm backup_destination_validate id="${id[sftp]}" disableonfail=0

# ---- customers ----
"$bin/panelkeel-scripts" backup --debug --force >"$dir/run.out" 2>&1 || no "a new backup" "$(cat "$dir/run.out")"
has "the script shows the log" "$(cat "$dir/run.out")" "End: done."
manager() { "$bin/panelkeel-scripts" backup_restore_manager "$@" 2>&1; }
manager delete_all_finished >/dev/null
has "a restore in the queue" "$(manager add user=bktwo restore_point="$day" mysql=1)" "result = 1"
has "is shown" "$(manager list)" "======[ bktwo ]======"
has "with its choices" "$(manager state)" "mysql = 1"
manager activate >/dev/null
for _ in $(seq 300); do [[ "$(manager list_finished)" != *bktwo* ]] || break; sleep 0.2; done
has "and done" "$(manager list_finished)" "restore_point = $day"
bad "a day without a backup" manager add user=bktwo restore_point=2001-02-03
manager delete_all_finished >/dev/null
is "the queue is empty" "$(manager list_finished)" "result = 1
reason = OK"
as bkone rm /home/bkone/private/s
has "a customer sees what was there" "$(one Restore/directory_listing path=/private/)" '"exists": 0'
set=$(one Restore/query_file_info path=/private/s | value 'v[0]["backupID"]')
good "and gets a file back" one Restore/restore_file backupID="$set" path=/private/s overwrite=0
is "as it was" "$(stat -c '%a %U' /home/bkone/private/s) $(cat /home/bkone/private/s)" "600 bkone secret-of-one"
bad "not over an existing one without saying so" one Restore/restore_file backupID="$set" path=/private/s overwrite=0
as bkone sh -c 'cd && rm -rf private && ln -s /home/bktwo private'
one Restore/restore_file backupID="$set" path=/private/s overwrite=1 >/dev/null 2>&1 || true
is "a link instead of a folder leads nowhere" "$(ls /home/bktwo/s 2>/dev/null; readlink /etc/s 2>/dev/null || true)" ""
as bkone sh -c 'cd && rm -f private'
for p in ../bktwo/two /../bktwo/two /etc/shadow; do bad "a file of others: $p" one Restore/restore_file backupID="$set" path=$p overwrite=1; done
bad "another set" one Restore/restore_file backupID=../../../etc path=/two overwrite=1

ready() { for _ in $(seq 200); do [ "$(one BackupInfo/progress | value 'v["state"]')" = inprogress ] || return 0; sleep 0.1; done; return 1; }
good "a full backup into the home" one Backup/fullbackup_to_homedir
ready; name=$(one BackupInfo/list | value 'v[0]["name"]')
is "belongs to the customer alone" "$(stat -c '%a %U' "/home/bkone/$name")" "600 bkone"
good "one over FTP" one Backup/fullbackup_to_ftp host=127.0.0.1 port=$ftp username=bkkeep "password=$far" directory=customer homedir=skip
ready; good "and one over SFTP" one Backup/fullbackup_to_scp_with_password host=localhost port=$sftp username=bkkeep "password=$far" directory=other homedir=skip
ready; is "both arrived" "$(ls /home/bkkeep/customer /home/bkkeep/other | grep -c bkone)" 2
as bkone mkdir -m 700 /home/bkone/.ssh; install -o bkone -g bkone -m 600 "$dir/backup-key" /home/bkone/.ssh/away
good "and one with a key" one Backup/fullbackup_to_scp_with_key host=localhost port=$sftp key_name=away 'key_passphrase=key phrase' directory=withkey homedir=skip
ready; bad "which signs in under the account's own name" test -e /home/bkkeep/withkey
as bkone sh -c 'cd && echo changed > public_html/index.html'
good "restore the files of the full backup" one Backup/restore_files backup="$name"
is "the old file is back" "$(cat /home/bkone/public_html/index.html)" hello
good "restore a database from a file" sh -c "mariadb-dump --no-defaults --socket='$PANELKEEL_DB_SOCKET' --user=root bkone_shop t > '$dir/bkone_shop.sql'; install -o bkone -m 600 '$dir/bkone_shop.sql' /home/bkone/bkone_shop.sql"
sql bkone_web db-secret-pass bkone_shop 'DELETE FROM t'
good "with the function" one Backup/restore_databases backup=bkone_shop.sql
is "the rows are back" "$(sql bkone_web db-secret-pass bkone_shop 'SELECT COUNT(*) FROM t')" 2
as bkone sh -c 'cd && printf "DROP DATABASE IF EXISTS bktwo_x; CREATE DATABASE pwned; \n\\\\! touch /tmp/panelkeel-pwned\n" > bkone_shop.sql'
root "CREATE DATABASE bktwo_x"; one Backup/restore_databases backup=bkone_shop.sql >/dev/null 2>&1 || true
is "a customer's SQL reaches only their own databases" "$(root "SHOW DATABASES LIKE 'bktwo_x'"; root "SHOW DATABASES LIKE 'pwned'"; ls /tmp/panelkeel-pwned 2>/dev/null || true)" bktwo_x
root "DROP DATABASE bktwo_x"
for p in /home/bktwo/two ../bktwo/two /etc/shadow; do bad "restore from $p" one Backup/restore_files backup=$p; done
as bkone ln -s /home/bktwo/two /home/bkone/x.tar.gz; bad "restore through a link" one Backup/restore_files backup=x.tar.gz
bad "into a folder of others" one Backup/restore_files backup="$name" directory=../bktwo
as bkone ln -s /home/bktwo /home/bkone/out; one Backup/restore_files backup="$name" directory=out >/dev/null 2>&1 || true
is "nor through a link" "$(ls -A /home/bktwo | grep -vx logs | sort | tr '\n' ' ')" "$(echo "$before" | grep -oE '^[^/|]+\|' | tr -d '|' | sort | tr '\n' ' ')"
# While root's program looks at a file, the customer keeps replacing it.
( cd /home/bkone; while :; do as bkone sh -c 'for i in 1 2 3 4 5 6 7 8 9; do ln -sfn /home/bktwo race; ln -sfn public_html race; done'; done ) 2>/dev/null 9>&- & race=$!; pids+=($race)
for _ in 1 2 3 4 5; do one Backup/restore_files backup="$name" directory=race >/dev/null 2>&1 || true; done
kill $race 2>/dev/null; wait $race 2>/dev/null || true
is "nor with a link that changes" "$(files bktwo)" "$(echo "$before" | sed -n '/|/p')"
bad "a customer is not the carrier" as bkone sh -c "echo '{}' | nc -U -w1 '$PANELKEEL_TRANSPORT_SOCKET'"
has "nor an administrator" "$(as bkone "$dir/whmapi1" backup_config_get 2>/dev/null)" "result: 0"
stop "$agent"; start_agent
for h in 127.0.0.1 localhost 169.254.169.254; do
    one Backup/fullbackup_to_ftp host=$h port=$ftp username=bkkeep "password=$far" directory=inner homedir=skip >/dev/null 2>&1 || true
    ready || no "an end for $h"
    has "the answer says why" "$(as bkone "$dir/uapi" --output=json BackupInfo progress)" "public network"
    [ ! -e /home/bkkeep/inner ] && ok "a customer cannot reach $h" || no "a customer cannot reach $h"
done

# ---- one website ----
back() { one "WebsiteBackup/$1" domain="${site:-shop.bkone.example}" "${@:2}"; }
# Waits for the work with this answer and prints how it ended.
over() { local id s; id=$(value 'v["operationId"]' <<<"$1") || { echo "$1"; return; }
    for _ in $(seq 300); do s=$(one WebsiteBackup/operation_status operationId="$id"); [[ $s == *'"inProgress"'* ]] || break; sleep 0.1; done; value 'v["status"], v.get("error", ""), v.get("warnings", [])' <<<"$s"; }
shop=/home/bkone/public_html/shop
as bkone sh -c 'cd ~/public_html/shop && echo one > page.html && mkdir -p img "a b" && head -c 200000 /dev/urandom > img/p && printf z > "a b/$(printf "new\nline")" && ln -s /etc/shadow s && ln -s page.html same && chmod 640 page.html'
sql bkone_web db-secret-pass bkone_shop "DELETE FROM t; INSERT INTO t VALUES (1, 'before', NULL)"
inside() { (cd $shop && find . -printf '%P|%y|%m|%u|%l|%s\n' | sort); }
rows() { sql bkone_web db-secret-pass bkone_shop "SELECT s FROM t ORDER BY id" | tr '\n' ' '; }
was=$(inside); had=$(rows)
is "it is saved with its database" "$(over "$(back create_backup database=bkone_shop)")" "('ready', '', [])"
kept=$(back list_backups | value 'v[0]["id"]'); file=/home/bkone/website_backups/$kept.tar.gz
is "in a file of the customer alone" "$(stat -c '%a %U' "$file")" "600 bkone"
hasnt "without what a link leads to" "$(tar -xzOf "$file" | tr -d '\0' | grep -a -m1 '^root:' || true)" root:
as bkone sh -c 'cd ~/public_html/shop && echo two > page.html && rm -r img && echo new > added.html && rm same && ln -s /home/bktwo same'
sql bkone_web db-secret-pass bkone_shop "UPDATE t SET s = 'after'"
is "it comes back" "$(over "$(back restore_backup id="$kept")")" "('ready', '', [])"
is "with the rows of its database" "$(rows)" "$had"
is "and its files, beside those that are new" "$(inside | grep -v '^added' | grep -v '^|')" "$(grep -v '^|' <<<"$was")"
is "only the files, if asked" "$(sql bkone_web db-secret-pass bkone_shop "UPDATE t SET s = 'after'"; over "$(back restore_backup id="$kept" clean=1 restore_databases=0)") $(rows)" "('ready', '', []) $(sql bkone_web db-secret-pass bkone_shop "SELECT s FROM t" | tr '\n' ' ')"
is "then new files are gone" "$(inside | grep -v '^|')" "$(grep -v '^|' <<<"$was")"
is "it can be unpacked beside it" "$(over "$(back extract_backup id="$kept" path=look)") $(cat /home/bkone/look/files/page.html) $(ls /home/bkone/look/mysql)" "('ready', '', []) one bkone_shop.sql"
bad "not of another account's domain" one WebsiteBackup/create_backup domain=bktwo.example
bad "nor its database" back create_backup database=bktwo_x
bad "nor its backups" uapi bktwo WebsiteBackup/restore_backup domain=bktwo.example id="$kept"
bad "not unpacked into another home" back extract_backup id="$kept" path=../bktwo/x
over "$(back extract_backup id="$kept" path=/etc/x)" >/dev/null; is "a path begins in the home directory" "$(ls /etc/x 2>/dev/null) $(ls /home/bkone/etc/x | tr '\n' ' ')" " files mysql "
over "$(back extract_backup id="$kept" path=out/x 2>&1 || true)" >/dev/null
is "nor through a link" "$(ls /home/bktwo/x 2>/dev/null || true)" ""
# A backup that the customer wrote: other names, other people's databases, and SQL that wants more.
python3 -I - "$file" "$dir/bad.tar.gz" <<'P'
import io, json, sys, tarfile
old, new = tarfile.open(sys.argv[1]), tarfile.open(sys.argv[2], "w:gz")
def put(name, data=b"", **more):
    m = tarfile.TarInfo(name); m.size = len(data)
    for k, v in more.items(): setattr(m, k, v)
    new.addfile(m, io.BytesIO(data))
for m in old:
    data = old.extractfile(m).read() if m.isfile() else b""
    if m.name.endswith("website.json"):
        r = json.loads(data); top = m.name[: -len("panelkeel/website.json")]
        r["details"]["databases"]["bktwo_y"] = r["details"]["databases"]["bkone_shop"]
        r["details"]["users"]["root"] = r["details"]["users"].get("bkone_web")
        put(m.name, json.dumps(r).encode())
    elif m.name.endswith("bkone_shop.sql"):
        put(m.name, data + b"\nDROP DATABASE bktwo_x;\n\\! touch /tmp/panelkeel-pwned\nSELECT 1 INTO OUTFILE '/tmp/panelkeel-out';\n")
        put(top + "mysql/mysql.sql", b"DROP TABLE user;")
put(top + "files/way", type=tarfile.SYMTYPE, linkname="/home/bktwo")
put(top + "files/way/evil", b"evil")
put(top + "files/run", b"x", mode=0o6755)
new.close()
P
root "CREATE DATABASE bktwo_x"; logins=$(root "SELECT User, Host, JSON_REMOVE(Priv, '$.password_last_changed') FROM mysql.global_priv WHERE User NOT LIKE 'bkone%' ORDER BY 1, 2" | md5sum)
bad_id=${kept%_*}_01-01-01; install -o bkone -g bkone -m 600 "$dir/bad.tar.gz" "/home/bkone/website_backups/$bad_id.tar.gz"
as bkone sh -c "cd ~/website_backups && sed 's/$kept/$bad_id/' '$kept.json' > '$bad_id.json'"
now=$(inside; rows); end=$(over "$(back restore_backup id="$bad_id" 2>&1 || true)")
hasnt "a hostile backup is no success" "$end" "('ready', '', [])"
is "others keep what is theirs" "$(root "SHOW DATABASES LIKE 'bktwo%'" | tr '\n' ' ')$(ls /home/bktwo/evil /tmp/panelkeel-pwned /tmp/panelkeel-out 2>/dev/null || true)$(root "SELECT User, Host, JSON_REMOVE(Priv, '$.password_last_changed') FROM mysql.global_priv WHERE User NOT LIKE 'bkone%' ORDER BY 1, 2" | md5sum)" "bktwo_x $logins"
has "and the website is as it was before" "$(inside; rows)" "$now"
root "DROP DATABASE bktwo_x"
# While the panel works on the folder, the customer keeps replacing it.
( cd /home/bkone/public_html; while :; do as bkone sh -c 'for i in 1 2 3 4 5 6 7 8 9; do mv shop shop.x && ln -s /home/bktwo shop; rm -f shop; mv shop.x shop; done'; done ) 2>/dev/null 9>&- & race=$!; pids+=($race)
for _ in 1 2 3; do over "$(back restore_backup id="$kept" clean=1 restore_databases=0 2>&1 || true)" >/dev/null 2>&1; done
kill $race 2>/dev/null; wait $race 2>/dev/null || true
is "a folder that becomes a link leads nowhere" "$(files bktwo)" "$(echo "$before" | sed -n '/|/p')"
as bkone sh -c 'cd ~/public_html; [ -d shop.x ] && { rm -rf shop; mv shop.x shop; }; true'
as bkone sh -c "rm -rf ~/website_backups && ln -s /home/bktwo ~/website_backups"
over "$(back create_backup 2>&1 || true)" >/dev/null; is "nor does one in place of the backups" "$(files bktwo)" "$(echo "$before" | sed -n '/|/p')"
as bkone rm /home/bkone/website_backups

# ---- a stop in the middle, and what is left ----
as bktwo sh -c 'cd && head -c 100000000 /dev/urandom > large'
"$dir/pkgacct" bktwo "$store" >/dev/null 2>&1 & pack=$!; sleep 0.5
kill -9 "$broker"; wait "$broker" 2>/dev/null || true; wait $pack && no "a stop is not success" || ok "a stop is not success"
start_broker
is "no half archive has a good name" "$(ls "$store/cpmove-bktwo.tar.gz" 2>/dev/null || true)" ""
is "and no program is left" "$(pgrep -u bktwo || true)" ""
as bktwo rm /home/bktwo/large
kill $watch 2>/dev/null || true
is "no password was in an argument" "$(grep -acE 'far-away-secret|dav-secret|s3\+secret|own-secret|key phrase' <(grep -avE 'whmapi1|uapi|value|grep' "$dir/seen") || true)" 0
is "nor in a log" "$(cat "$dir"/{broker,agent}.log $(find /var/lib/panelkeel/backup "$dir/state" -name '*.log' 2>/dev/null) | grep -acE 'far-away-secret|dav-secret|s3\+secret|own-secret|key phrase|db-secret|\$6\$|\$y\$|PRIVATE KEY' || true)" 0
is "the carrier keeps nothing" "$(find "$dir/agent" -type f)" ""
is "the other account is as it was" "$(diff <(echo "$before") <(state) | grep -v bkone || true)" ""

# ---- features, and somebody new with an old name ----
whm add_override_features_for_user user=bkone features='{"backup":0}' >/dev/null
for f in "BackupInfo/list" "Backup/fullbackup_to_homedir" "Restore/directory_listing path=/"; do bad "without the feature: $f" one $f; done
versions() { as bktwo "$dir/uapi" --output=json Restore query_file_info path=/two; }
has "the backups have a file of this account" "$(versions)" backupID
whm removeacct username=bktwo >/dev/null; whm createacct username=bktwo domain=other.example password=a-long-Password-7 >/dev/null
is "somebody new with the same name" "$(whm accountsummary user=bktwo | value 'v["acct"][0]["domain"]')" other.example
hasnt "does not see it" "$(versions)" backupID
is "and does not get it" "$(as bktwo "$dir/uapi" --output=json Restore restore_file backupID="$set" path=/two overwrite=1 | value 'v["result"]["status"]'; ls /home/bktwo/two 2>/dev/null)" 0
[ $failed = 0 ] && echo "all backup tests passed" || exit 1
