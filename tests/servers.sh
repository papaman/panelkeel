#!/bin/bash
# Several servers together, for REAL: two complete servers in containers with systemd, made by the installer.
#   PANELKEEL_VERSION=0.0.2 cargo build --release
#   sudo PANELKEEL_E2E=1 tests/servers.sh
# Needs Docker. IMAGE, PREPARE and BUILT are as in install.sh.
# PUPPETEER and SHOTS are as in screens.sh; without PUPPETEER the screens are left out.
# ONLY=mail is the part about the mail of accounts alone.
# KEEP=1 leaves both servers. AGAIN=1 then uses them once more, with the programs of the last build.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
built=${BUILT:-target}/release image=${IMAGE:-ubuntu:24.04} name=panelkeel-servers-test
# The names of the system in the containers.
case $image in *alma* | *rocky*) family=redhat arch=$(uname -m) ;; *) family=debian arch=$(dpkg --print-architecture) ;; esac
. deploy/systems/$family.conf
box() { echo "$name-$1"; }
if [ -z "${AGAIN:-}" ]; then
    for s in one two; do ! docker container inspect "$(box $s)" >/dev/null 2>&1 || { echo "the container $(box $s) already exists" >&2; exit 1; }; done
fi
dir=$(mktemp -d)
finish() {
    local status=$?
    if [ -n "${KEEP:-}" ]; then echo "kept: $(box one) and $(box two)"; else
        docker rm -f "$(box one)" "$(box two)" >/dev/null 2>&1 || true; docker network rm $name >/dev/null 2>&1 || true
    fi
    rm -rf "$dir"; exit $status
}
trap finish EXIT
failed=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1: $(tail -c 1500 <<<"$2")"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "[$2] lacks [$3]"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "contains [$3]"; fi; }
# on SERVER SCRIPT [ARGUMENTS]: as root there. as SERVER USER SCRIPT [ARGUMENTS]: as a customer.
on() { local s=$1; shift; docker exec -i "$(box "$s")" bash -c "$1" _ "${@:2}"; }
as() { local s=$1 u=$2; shift 2; docker exec -i "$(box "$s")" setpriv --reuid "$u" --regid "$u" --clear-groups env HOME="/home/$u" bash -c "$1" _ "${@:2}"; }
raw() { local s=$1; shift; docker exec -i "$(box "$s")" whmapi1 --output=json "$@"; }
# The data, or the reason of a failure.
whm() { raw "$@" | python3 -I -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"],ensure_ascii=False) if a.get("data") is not None else m["reason"]); sys.exit(1-m["result"])'; }
field() { python3 -I -c "import json,sys; v=json.load(sys.stdin); print($1)"; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 why=$2 out; shift 2; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else has "$n" "$out" "$why"; fi; }
later() { local n=$1 want=$2 out; shift 2; for _ in $(seq 60); do out=$("$@" 2>&1 || true); [[ "$out" == *"$want"* ]] && break; sleep 0.5; done; has "$n" "$out" "$want"; }

if [ -z "${AGAIN:-}" ]; then
    echo "== Two servers"
    openssl genpkey -algorithm ed25519 -out "$dir/key" 2>/dev/null
    PANELKEEL_FAMILY=$family PANELKEEL_COMPRESSION=1 PANELKEEL_VERSION=0.0.2 PANELKEEL_SIGNING_KEY=$dir/key deploy/package.sh "$built" >/dev/null
    mkdir -p "$dir/image"; [ -z "${PREPARE:-}" ] || cp -r "$PREPARE" "$dir/image/prepare"
    mkdir -p "$dir/image/prepare"; [ -e "$dir/image/prepare/prepare.sh" ] || : > "$dir/image/prepare/prepare.sh"
    cat > "$dir/image/Dockerfile" <<END
FROM $image
COPY prepare /ct
RUN sh /ct/prepare.sh && if command -v dnf; then dnf install -y -q epel-release && dnf install -y -q --allowerasing systemd dbus iproute curl procps-ng findutils passwd util-linux bind-utils nmap-ncat openssh-clients swaks; else apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv dbus iproute2 curl dnsutils netcat-openbsd openssh-client swaks; fi >/dev/null && systemctl mask getty@tty1
CMD ["/sbin/init"]
END
    docker build -q -t $name "$dir/image" >/dev/null
    docker network create $name >/dev/null
    set_up() {
        local s=$1
        docker run -d --name "$(box "$s")" --hostname bare --network $name --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw $name >/dev/null
        for _ in $(seq 60); do [[ $(on "$s" 'systemctl is-system-running 2>/dev/null' || true) =~ running|degraded ]] && break; sleep 0.5; done
        # Docker mounts these files, and a mounted file cannot be replaced, unlike on a server.
        on "$s" 'for f in hostname hosts resolv.conf; do cat /etc/$f > /tmp/f; umount /etc/$f; cat /tmp/f > /etc/$f; done; rm /tmp/f'
        docker cp -q target/package/panelkeel-0.0.2-$arch.sh "$(box "$s")":/root/install.sh
        on "$s" 'printf "%s\n" mode=hosting hostname=$1.example.net nameserver1=ns1.example.net nameserver2=ns2.example.net admin_password=a-long-password-1 > /root/answers; chmod 600 /root/answers; sh /root/install.sh install --answers /root/answers' "$s" >"$dir/$s.log" 2>&1
    }
    set_up one & first=$!
    set_up two || { tail -n 30 "$dir/two.log"; exit 1; }
    wait $first || { tail -n 30 "$dir/one.log"; exit 1; }
else
    for s in one two; do
        for p in $(on $s 'ls /usr/libexec/panelkeel /usr/bin | grep -E "^(panelkeel|whmapi1|uapi)"; true'); do
            [ -f "$built/$p" ] || continue
            to=$(on $s 'for d in /usr/libexec/panelkeel /usr/bin; do [ ! -f $d/$1 ] || echo $d; done' "$p")
            docker cp -q "$built/$p" "$(box $s)":"$to/$p.new"; on $s 'mv -f "$1.new" "$1"' "$to/$p"
        done
        for unit in deploy/panelkeel-*.service; do docker cp -q "$unit" "$(box $s)":/usr/lib/systemd/system/; done
        docker cp -q deploy/mail/. "$(box $s)":/usr/share/panelkeel/deploy/mail/; docker cp -q deploy/setup/. "$(box $s)":/usr/share/panelkeel/deploy/setup/
        on $s 'systemctl daemon-reload; cd /usr/share/panelkeel; sh -e deploy/setup/50-mail.sh >/dev/null; systemctl restart panelkeel-broker panelkeel-transport panelkeel-web'
    done
fi
declare -A ip
for s in one two; do ip[$s]=$(on $s "hostname -I" | cut -d ' ' -f 1); done
for s in one two; do
    for t in one two; do on $s 'grep -q " $1.example.net" /etc/hosts || echo "$2 $1.example.net" >> /etc/hosts' $t "${ip[$t]}"; done
    later "server $s answers" '"version"' whm $s version
done
if [ "${ONLY:-}" = mail ]; then . tests/servers-mail.sh; else . tests/servers-checks.sh; fi
[ $failed = 0 ] && echo "all good" || { echo "some checks failed" >&2; exit 1; }
