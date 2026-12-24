#!/bin/bash
# Moves REAL accounts between two whole servers on this machine, each with files, users, processes and a network of
# its own. Then the other server lies, and accounts attack the transfer from both sides.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/transfer.sh [target/debug]
# Needs mariadb-server, postgresql, apache2, PHP with mysql, what deploy/setup/50-mail.sh installs, iproute2 and overlayfs.
# PUPPETEER=folder, as for screens.sh, also tries the screens in Chrome. SHOTS=folder saves pictures of them.
# Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}"); here=$(realpath "$(dirname "$0")")
[ -x "$bin/panelkeel-web" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
for p in mariadbd apache2 php ip unshare nsenter curl; do command -v $p >/dev/null || { echo "$p is missing" >&2; exit 1; }; done
users="tfanna tfben tfcarl tfeve tfnew"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
declare -A first=() starter=()
finish() {
    local status=$? s
    for s in old new; do
        [ -n "${starter[$s]:-}" ] || continue
        [ $status = 0 ] || for f in broker transport web; do echo "--- $s $f"; tail -n 12 "$dir/$s/up/srv/data/$f.log"; done >&2 || true
        # Its end is the end of everything in that server.
        kill -9 "${first[$s]:-${starter[$s]}}" 2>/dev/null || true; wait "${starter[$s]}" 2>/dev/null || true
    done
    rm -rf "$dir"
}
trap finish EXIT

failed=0
ok() { echo "ok   $1${PANELKEEL_TEST_TIME:+ ($SECONDS)}"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:900}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
value() { python3 -I -c 'import json,sys; v=json.load(sys.stdin); print(eval(sys.argv[1], {"v": v}))' "$1"; }

# ---- two servers ----
old_ip=192.0.2.1 new_ip=198.51.100.7
declare -A address=([old]=$old_ip [new]=$new_ip)
start() {
    local s=$1 to="$dir/$1/up"
    mkdir -p "$to/opt/panelkeel" "$to/etc"; chmod 755 "$dir/$s" "$to"
    install -m 755 "$bin"/{panelkeel-broker,panelkeel-files,panelkeel-function,panelkeel-transport,panelkeel-web,panelkeel-gate,panelkeel-scripts,whmapi1,uapi} "$here/transfer-server.sh" "$to/opt/panelkeel/"
    cp "$here/../deploy/mariadb-panelkeel.cnf" "$to/opt/panelkeel/mariadb.cnf"
    printf '127.0.0.1 localhost\n%s old.example\n%s new.example\n' $old_ip $new_ip > "$to/etc/hosts"
    # `CURL_CA_BUNDLE` and proxies of this machine have no place there.
    cat > "$to/opt/panelkeel/env" <<ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin PANELKEEL_E2E=1 PANELKEEL_SHARED_IP=${address[$s]}
export PANELKEEL_SOCKET=/run/broker.sock PANELKEEL_USER_SOCKET=/run/user.sock PANELKEEL_TRANSPORT_SOCKET=/run/transport.sock
export PANELKEEL_STATE=/srv/state/state.json PANELKEEL_WEB_UID=$(id -u nobody) PANELKEEL_TRANSPORT_UID=$(id -u daemon)
export PANELKEEL_DB_SOCKET=/srv/data/run/db.sock PANELKEEL_PG_SOCKET=/srv/data/pgrun PANELKEEL_PG_PORT=5432
ENV
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin PANELKEEL_E2E=1 unshare --mount --pid --net --uts --ipc --fork --kill-child \
        bash "$here/transfer-server.sh" "$dir/$s" "$s" >"$dir/$s.log" 2>&1 9>&- & starter[$s]=$!
    for _ in $(seq 50); do first[$s]=$(pgrep -P "${starter[$s]}" || true); [ -z "${first[$s]}" ] || break; sleep 0.1; done
}
# on SERVER COMMAND...: as root there.
on() { local s=$1; shift; env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin nsenter --target "${first[$s]}" --mount --pid --net --uts --ipc --root --wdns=/ /bin/bash -c '. /opt/panelkeel/env; export HOME=/root; exec "$@"' _ "$@" 9>&-; }
as() { local s=$1 u=$2; shift 2; on "$s" bash -c 'u=$1; shift; cd "/home/$u"; HOME=/home/$u exec setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@"' _ "$u" "$@"; }
whm() { local s=$1; shift; on "$s" /opt/panelkeel/whmapi1 --output=json "$@" | python3 -I -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
uapi() { local s=$1 u=$2 f=$3; shift 3; as "$s" "$u" /opt/panelkeel/uapi --output=json "${f%/*}" "${f#*/}" "$@" | python3 -I -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"],ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
root_sql() { on "$1" mariadb --no-defaults --socket=/srv/data/run/db.sock --user=root --batch --skip-column-names -e "$2"; }
sql() { on "$1" mariadb --no-defaults --socket=/srv/data/run/db.sock --user="$2" --password="$3" --batch --skip-column-names "$4" -e "$5"; }
psql() { on "$1" env PGPASSWORD="$3" psql -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$2" -d "$4" -qAt -c "$5"; }
files() { on "$1" bash -c 'cd "/home/$1" && find . -path ./logs -prune -o -printf "%P|%y|%m|%l|" \( -type f -exec sh -c "md5sum < \"\$1\" | tr -d \"\\n\"" _ {} \; -o -true \) -printf "\n" | sort' _ "$2"; }
page() { on new curl -s --max-time 20 -H "Host: $2" "http://${address[$1]}$3"; }

start old; start new
for s in old new; do for _ in $(seq 400); do [ -e "/proc/${first[$s]}/root/run/ready" ] || ! kill -0 "${starter[$s]}" 2>/dev/null && break; sleep 0.1; done; done
for s in old new; do [ -e "/proc/${first[$s]}/root/run/ready" ] || { echo "$s did not start" >&2; tail -n 20 "$dir/$s.log" "$dir/$s/up/srv/data/"*.log >&2; exit 1; }; done
ip link add pk-old netns "${first[old]}" type veth peer name pk-new netns "${first[new]}"
on old sh -c "ip addr add $old_ip peer $new_ip dev pk-old; ip link set pk-old up"
on new sh -c "ip addr add $new_ip peer $old_ip dev pk-new; ip link set pk-new up"
for s in old new; do
    for _ in $(seq 100); do whm $s version >/dev/null 2>&1 && break; sleep 0.1; done
    whm $s backup_config_set backupdir=/srv/backups remote_restore_staging_dir=/srv/backups min_free_space=1 min_free_space_unit=MB >/dev/null
done
. "$here/transfer-checks.sh"
[ $failed = 0 ] && echo "all good" || { echo "some checks failed" >&2; exit 1; }
