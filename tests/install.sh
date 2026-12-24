#!/bin/bash
# Installs, updates, rolls back and removes the panel on a CLEAN system in a container with systemd.
#   PANELKEEL_VERSION=0.0.2 cargo build --release
#   PANELKEEL_VERSION=0.0.3 cargo build --release --target-dir target/next -p panelkeel-broker
#   sudo PANELKEEL_E2E=1 tests/install.sh
# For AlmaLinux and Rocky Linux it also needs rpmbuild: IMAGE=almalinux:10 tests/install.sh
# Needs Docker. IMAGE names another system. PREPARE is a folder with a script prepare.sh that runs
# in the image first, for machines that reach the internet only through a proxy.
# PEBBLE names Let's Encrypt's test server, see docs/parts/ssl.md. Without it that part is left out.
# KEEP=1 leaves the container for looking around.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
# BUILT is the folder with both builds, if they come from an older system.
built=${BUILT:-target}
image=${IMAGE:-ubuntu:24.04}
# The names of the system in the container, not of this one.
case $image in *alma* | *rocky*) family=redhat kind=rpm ;; *) family=debian kind=deb ;; esac
. deploy/systems/$family.conf
box=panelkeel-install-test
! docker container inspect $box >/dev/null 2>&1 || { echo "the container $box already exists" >&2; exit 1; }
dir=$(mktemp -d)
finish() {
    local status=$?
    if [ -n "${KEEP:-}" ]; then echo "kept: $box and $dir"; else docker rm -f $box >/dev/null 2>&1 || true; rm -rf "$dir"; fi
    exit $status
}
trap finish EXIT
if [ $kind = rpm ]; then trust=update-ca-trust authorities=/etc/pki/ca-trust/source/anchors; else trust=update-ca-certificates authorities=/usr/local/share/ca-certificates; fi
# Without the panel's own command.
put_package() { if [ $kind = rpm ]; then in_box rpm -U --oldpackage --replacepkgs "$1"; else in_box apt-get install -y -qq --allow-downgrades "$1"; fi >/dev/null 2>&1; }
failed=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1: $2"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "[${2: -1500}] lacks [$3]"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else bad "$1" "contains [$3]"; fi; }
in_box() { docker exec -i $box "$@"; }
sh_box() { docker exec -i $box sh -c "$1"; }
# Runs a command that has to fail.
refused() { local name=$1 why=$2 out; shift 2; if out=$(in_box "$@" 2>&1); then bad "$name" "accepted: $out"; else has "$name" "$out" "$why"; fi; }
api() { local f=$1; shift; in_box whmapi1 --output=json "$f" "$@"; }
field() { python3 -I -c "import json,sys; print(json.load(sys.stdin)$1)"; }

echo "== Building the packages"
openssl genpkey -algorithm ed25519 -out "$dir/key" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$dir/other" 2>/dev/null
package() { # version, folder with the programs, key
    PANELKEEL_FAMILY=$family PANELKEEL_COMPRESSION=1 PANELKEEL_VERSION=$1 PANELKEEL_SIGNING_KEY=$3 PANELKEEL_RELEASES=https://releases.example:8443 deploy/package.sh "$2" >/dev/null
    mkdir -p "$dir/files/$4"; mv target/package/panelkeel-"$1"-* "$dir/files/$4/"
}
mkdir "$dir/new" "$dir/broken"
programs=$(find $built/release -maxdepth 1 -type f -executable ! -name panelkeel-broker -printf '%f\n')
for p in $programs; do ln -s "$PWD/$built/release/$p" "$dir/new/$p"; ln -s "$PWD/$built/release/$p" "$dir/broken/$p"; done
ln -s "$PWD/$built/next/release/panelkeel-broker" "$dir/new/panelkeel-broker"
printf '#!/bin/sh\n# 0.0.4\nexit 1\n' > "$dir/broken/panelkeel-broker"
package 0.0.2 "$built/release" "$dir/key" old
package 0.0.3 "$dir/new" "$dir/key" new
package 0.0.3 "$dir/new" "$dir/other" stranger
package 0.0.4 "$dir/broken" "$dir/key" broken
mkdir "$dir/files/site"; cp -l "$dir"/files/{new,broken}/panelkeel-*.sh* "$dir/files/site/"
PANELKEEL_SIGNING_KEY=$dir/key deploy/releases.sh "$dir/files/site" release=0.0.3 edge=0.0.4 >/dev/null
arch=$(uname -m); [ $kind = rpm ] || case $arch in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
old=/files/old/panelkeel-0.0.2-$arch.sh new=/files/new/panelkeel-0.0.3-$arch.sh
lacks "without its end, the file does nothing" "$(head -c 20000 "$dir$old" | sh 2>&1 || true)" "Checking"

echo "== A clean system"
mkdir "$dir/image"; [ -z "${PREPARE:-}" ] || cp -r "$PREPARE" "$dir/image/prepare"
mkdir -p "$dir/image/prepare"; [ -e "$dir/image/prepare/prepare.sh" ] || : > "$dir/image/prepare/prepare.sh"
cat > "$dir/image/Dockerfile" <<EOF
FROM $image
COPY prepare /ct
RUN sh /ct/prepare.sh && if command -v dnf; then dnf install -y -q --allowerasing systemd dbus iproute curl procps-ng findutils passwd util-linux; else apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv dbus iproute2 curl; fi >/dev/null && systemctl mask getty@tty1
CMD ["/sbin/init"]
EOF
docker build -q -t $box "$dir/image" >/dev/null
docker run -d --name $box --hostname bare --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw -v "$dir/files:/files:ro" $box >/dev/null
for _ in $(seq 60); do [[ $(sh_box 'systemctl is-system-running 2>/dev/null' || true) =~ running|degraded ]] && break; sleep 0.5; done
# Docker mounts these files, and a mounted file cannot be replaced, unlike on a server.
sh_box 'for f in hostname hosts resolv.conf; do cat /etc/$f > /tmp/f; umount /etc/$f; cat /tmp/f > /etc/$f; done; rm /tmp/f'
address=$(sh_box 'hostname -I' | cut -d ' ' -f 1)

echo "== Checks before anything changes"
everything() { sh_box '{ dpkg-query -W || rpm -qa | sort; } 2>/dev/null | sha256sum; find /etc /usr /var/lib /home -newer /files/mark -type f ! -path "/var/lib/apt/*" ! -path "/var/lib/systemd/*" ! -path "/var/lib/dnf/*" ! -path "*/rpm/rpmdb*" 2>/dev/null; getent passwd | wc -l'; }
touch "$dir/files/mark"; sleep 1.1
before=$(everything)
sh_box 'setsid systemd-socket-activate -l 0.0.0.0:80 true >/dev/null 2>&1 & echo $! > /tmp/listener'; sleep 1
refused "a port in use stops it" "in use by another program: ports 80" sh $old --yes
sh_box 'kill $(cat /tmp/listener)'; sleep 0.5
printf 'hostname=host.example.net\nsurprise=1\n' > "$dir/files/bad1"
refused "an unknown setting stops it" 'unknown setting "surprise"' sh $old install --answers /files/bad1
printf 'admin_password=correct-horse-battery\n' > "$dir/files/bad2"; chmod 644 "$dir/files/bad2"
refused "a password that others can read stops it" "mode 600" sh $old install --answers /files/bad2
printf 'certificates=letsencrypt\n' > "$dir/files/bad3"
refused "certificates without consent stop it" "certificate_terms=accepted" sh $old install --answers /files/bad3
refused "nobody is there to answer" "add --yes" sh $old
refused "an address that is none" "not an IPv4 address" sh $old install --yes --address 300.1.1.1
sh_box "head -c -100 $old > /tmp/cut.sh"
is "all of that changed nothing" "$(everything)" "$before"

echo "== Installing without a person"
password='correct "horse" \ battery'
printf '%s\n' '# A comment' mode=hosting hostname=host.example.net nameserver1=ns1.example.net nameserver2=ns2.example.net "admin_password=$password" > "$dir/files/answers"
sh_box 'install -m 600 /files/answers /root/answers'
refused "a file that was cut off" "damaged" sh /tmp/cut.sh install --answers /root/answers
start=$SECONDS
out=$(in_box sh $old install --answers /root/answers 2>&1) || bad "installation" "$out"
echo "     took $((SECONDS - start)) seconds"
has "it says that it is done" "$out" "PanelKeel 0.0.2 is installed."
has "after the interruption it went on" "$out" "continuing an installation that was interrupted"
lacks "no address for signing in is printed that nobody will use" "$out" "cpsess"
is "every service runs" "$(sh_box 'systemctl is-active panelkeel-broker panelkeel-web panelkeel-runner panelkeel-guard panelkeel-webmail panelkeel-ftp panelkeel-transport panelkeel-apps panelkeel-terminal panelkeel-gate.socket panelkeel-watch.socket panelkeel-link.socket panelkeel-addresses '"$APACHE_SERVICE mariadb pdns $EXIM_SERVICE dovecot $SPAMD_SERVICE"' | sort -u; systemctl --failed --no-legend')" active
is "the server has its name" "$(sh_box 'hostname; cat /etc/hostname; grep -c " host.example.net host$" /etc/hosts; cat /etc/panelkeel-mail/hostname; '$EXIM' -bP primary_hostname' | tr '\n' ' ')" "host.example.net host.example.net 1 host.example.net primary_hostname = host.example.net "
is "and its name servers" "$(api get_nameserver_config | field '["data"]["nameservers"]')" "['ns1.example.net', 'ns2.example.net']"
basic() { curl -sk --noproxy '*' -o /dev/null -w '%{http_code}' -u "root:$1" "https://$address:2087/json-api/version?api.version=1"; }
is "the password works" "$(basic "$password")" 200
sh_box 'echo root:the-systems-password | chpasswd'
is "the system's password does not" "$(basic the-systems-password)" 403
lacks "no password in the logs" "$(sh_box 'cat /var/log/panelkeel-install.log /var/log/panelkeel*/* /var/log/apt/* /var/log/dnf* 2>/dev/null; journalctl --no-pager')" "horse"
is "secrets are closed to others" "$(sh_box 'stat -c "%a %U:%G" /var/lib/panelkeel /var/lib/panelkeel/state.json /etc/panelkeel/tls/panel.pem /var/log/panelkeel-install.log' | tr '\n' ' ')" "700 root:root 600 root:root 640 root:panelkeel-web 600 root:root "
refused "a second installation" "already installed" sh $old --yes

echo "== The one-time address"
link=$(in_box panelkeel link)
url=$(grep -o 'https://[^ ]*' <<<"$link")
shown=$(openssl s_client -connect "$address:2087" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2)
has "it comes with the fingerprint of the certificate" "$link" "$shown"
visit() { curl -sk --noproxy '*' -o /dev/null -w '%{http_code} %{redirect_url}' "$1"; }
[[ $(visit "$url") =~ ^303\ https://$address:2087/cpsess[0-9]+/setup$ ]] && ok "it leads to the setup guide" || bad "it leads to the setup guide" "$(visit "$url")"
is "and works once" "$(visit "$url")" "403 "
secret=$(sed 's/.*session=root:\([A-Za-z0-9]*\).*/\1/' <<<"$url")
lacks "it is in no log" "$(sh_box 'cat /var/log/panelkeel-install.log /var/log/panelkeel*/*; journalctl --no-pager')" "$secret"

echo "== An account"
api createacct username=boxone domain=boxone.example password=First-Secret-1 >/dev/null
# PHP, because it needs more of the panel than a file does.
sh_box 'rm -f /home/boxone/public_html/index.html; echo "<?php echo strrev(\"olleh\");" > /home/boxone/public_html/index.php; chown boxone:boxone /home/boxone/public_html/index.php'
site() { curl -s --noproxy '*' -m 5 --resolve "boxone.example:80:$address" http://boxone.example/ || true; }
zone() { python3 -I - "$address" <<'PY'
import socket, struct, sys
q = struct.pack(">6H", 7, 0, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p for p in (b"boxone", b"example")) + b"\0" + struct.pack(">2H", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(q, (sys.argv[1], 53))
try: a = s.recv(500); print(socket.inet_ntoa(a[-4:]) if a[7] else "none")
except OSError: print("no answer")
PY
}
is "its website" "$(site)" hello
is "its zone" "$(zone)" "$address"
is "its database" "$(sh_box 'uapi --user=boxone --output=json Mysql create_database name=boxone_shop' | field '["result"]["status"]')" 1
is "its own command" "$(sh_box 'setpriv --reuid boxone --regid boxone --clear-groups uapi --output=json Mysql list_databases' | field '["result"]["data"][0]["database"]')" boxone_shop
sh_box 'setpriv --reuid boxone --regid boxone --clear-groups sh -c "mkdir ~boxone/py; printf \"def application(e, s):\n    s(\\\"200 OK\\\", [])\n    return [b\\\"from python\\\"]\n\" > ~boxone/py/passenger_wsgi.py"'
sh_box 'uapi --user=boxone --output=json SubDomain addsubdomain domain=app rootdomain=boxone.example' >/dev/null
is "an app is registered" "$(sh_box 'uapi --user=boxone --output=json PassengerApps register_application name=py path=py domain=app.boxone.example' | tee "$dir/app" | field '["result"]["status"]')" 1 || cat "$dir/app"
app() { for _ in $(seq 20); do curl -s --noproxy '*' -m 5 --resolve "app.boxone.example:80:$address" http://app.boxone.example/ | grep "from python" && return; sleep 0.5; done; }
is "and answers" "$(app)" "from python"
lists=''
if [ $kind = deb ]; then
lists=panelkeel-lists
is "a mailing list" "$(sh_box 'uapi --user=boxone --output=json Email add_list list=news password=Third-Secret-1 domain=boxone.example' | tee "$dir/list" | field '["result"]["status"]')" 1 || cat "$dir/list"
is "starts the program for lists" "$(sh_box 'systemctl is-active panelkeel-lists')" active
else
    has "mailing lists are refused where the system has no program for them" "$(sh_box 'uapi --user=boxone --output=json Email add_list list=news password=Third-Secret-1 domain=boxone.example' | field '["result"]["errors"]')" "not installed on this server"
fi
has "FTP" "$(curl -s --noproxy '*' -m 9 -u 'boxone:First-Secret-1' "ftp://$address/public_html/" || true)" index.php
has "webmail" "$(curl -sk --noproxy '*' -m 9 "https://$address:2096/login/")" "Sign in to your mailbox"
has "a restricted shell" "$(sh_box 'whmapi1 modifyacct user=boxone HASSHELL=1 >/dev/null; su - boxone -c "ls /home; ls -d /etc/panelkeel 2>&1"')" "cannot access"
is "commands where old tools look for them" "$(sh_box '/usr/local/cpanel/bin/whmapi1 --output=json version | grep -c "\"result\":1"; ls /scripts/pkgacct')" "1
/scripts/pkgacct"
is "PostgreSQL" "$(sh_box 'uapi --user=boxone --output=json Postgresql create_database name=boxone_pg' | field '["result"]["status"]')" 1
is "the web tools' port" "$(curl -sk --noproxy '*' -m 5 -o /dev/null -w '%{http_code}' "https://$address:2085/" | grep -c '^[234]')" 1
is "its processes see nothing of the panel" "$(sh_box 'setpriv --reuid boxone --regid boxone --clear-groups sh -c "cat /var/lib/panelkeel/state.json /etc/panelkeel/tls/panel.pem /var/log/panelkeel-install.log; ls /var/lib/panelkeel; panelkeel link" 2>/dev/null' || true)" ""
echo "== Certificates of the server"
serial() { openssl s_client -connect "$address:$1" </dev/null 2>/dev/null | openssl x509 -noout -serial; }
ftp_shows() { openssl s_client -connect "$address:21" -starttls ftp </dev/null 2>/dev/null | openssl x509 -noout "$1"; }
first=$(serial 2087)
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=host.example.net -addext subjectAltName=DNS:host.example.net -keyout "$dir/k" -out "$dir/c" 2>/dev/null
for service in cpanel dovecot ftp; do
    python3 -I -c 'import json,sys; print(json.dumps({"service": sys.argv[1], "crt": open(sys.argv[2]).read(), "key": open(sys.argv[3]).read()}))' $service "$dir/c" "$dir/k" |
        in_box whmapi1 --output=json --input=json install_service_ssl_certificate | field '["metadata"]["reason"]'
done
sleep 6
[ "$(serial 2087)" != "$first" ] && ok "the panel uses a new certificate without a restart" || bad "new certificate" "still $first"
is "mail too" "$(serial 993) $(serial 465)" "$(openssl x509 -in "$dir/c" -noout -serial) $(openssl x509 -in "$dir/c" -noout -serial)"
is "and FTP" "$(ftp_shows -serial)" "$(openssl x509 -in "$dir/c" -noout -serial)"
is "a reset gives FTP one of its own again" "$(api reset_service_ssl_certificate service=ftp | field '["data"]["certificate_info"]["is_self_signed"]'; ftp_shows -serial | grep -c "$(openssl x509 -in "$dir/c" -noout -serial)")" "1
0"
before=$(sh_box 'sha256sum < /etc/panelkeel/ftp.pem')
sh_box 'install -d /run/systemd/system/panelkeel-ftp.service.d; printf "[Service]\nExecStart=\nExecStart=/bin/false\n" > /run/systemd/system/panelkeel-ftp.service.d/broken.conf; systemctl daemon-reload'
is "an FTP server that does not start again is reported" "$(api reset_service_ssl_certificate service=ftp | field '["metadata"]["result"]')" 0
is "and its certificate is the old one" "$(sh_box 'sha256sum < /etc/panelkeel/ftp.pem')" "$before"
sh_box 'rm -r /run/systemd/system/panelkeel-ftp.service.d; systemctl daemon-reload; systemctl reset-failed panelkeel-ftp; systemctl restart panelkeel-ftp'
now=$(serial 2087)
sh_box 'cp -p /etc/panelkeel/tls/panel.pem /root/good.pem; echo broken > /etc/panelkeel/tls/panel.pem'; sleep 6
is "a damaged file leaves the old one in use" "$(serial 2087)" "$now"
sh_box 'cat /root/good.pem > /etc/panelkeel/tls/panel.pem; rm /root/good.pem'
is "a new name that Exim refuses changes nothing" "$(sh_box 'echo nonsense >> /etc/panelkeel-mail/server.conf'; api sethostname hostname=other.example.net | field '["metadata"]["result"]'; sh_box 'hostname; cat /etc/panelkeel-mail/hostname; sed -i "/^nonsense$/d" /etc/panelkeel-mail/server.conf' | tr '\n' ' ')" "0
host.example.net host.example.net "
if [ -x "${PEBBLE:-}" ]; then
    mkdir "$dir/files/pebble"; cp "$PEBBLE" "$dir/files/pebble/pebble"
    openssl req -x509 -newkey rsa:2048 -nodes -days 9 -subj "/CN=test authority" -keyout "$dir/ca.key" -out "$dir/files/pebble/ca.pem" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout "$dir/files/pebble/key.pem" -out "$dir/csr" 2>/dev/null
    openssl x509 -req -in "$dir/csr" -CA "$dir/files/pebble/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial -days 9 -extfile <(echo subjectAltName=DNS:localhost) -out "$dir/files/pebble/cert.pem" 2>/dev/null
    chmod 644 "$dir/files/pebble/key.pem"
    echo '{"pebble":{"listenAddress":"127.0.0.1:14000","managementListenAddress":"127.0.0.1:15000","certificate":"/files/pebble/cert.pem","privateKey":"/files/pebble/key.pem","httpPort":80,"tlsPort":443}}' > "$dir/files/pebble/config.json"
    sh_box "cp /files/pebble/ca.pem $authorities/pebble.crt; $trust >/dev/null 2>&1; echo '$address host.example.net boxone.example www.boxone.example' >> /etc/hosts
        PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 setsid /files/pebble/pebble -config /files/pebble/config.json >/var/log/pebble.log 2>&1 &
        sleep 1; printf 'PANELKEEL_ACME_DIRECTORY=https://localhost:14000/dir\nPANELKEEL_ACME_TERMS=accepted\nPANELKEEL_ACME_CONTACT=\n' > /etc/panelkeel/autossl.env"
    # One that signed itself is replaced.
    sh_box 'systemctl restart panelkeel-autossl'
    issuer() { openssl s_client -connect "$address:$1" </dev/null 2>/dev/null | openssl x509 -noout -issuer; }
    for _ in $(seq 60); do [[ $(issuer 2087) == *Pebble* && $(issuer 993) == *Pebble* && $(ftp_shows -issuer) == *Pebble* ]] && break; sleep 1; done
    has "the panel gets a certificate from the authority" "$(issuer 2087)" Pebble
    has "and mail does" "$(issuer 993) $(issuer 465)" Pebble
    has "and FTP" "$(ftp_shows -issuer)" Pebble
    has "the one-time address then uses the name" "$(in_box panelkeel link)" "https://host.example.net:2087/"
fi

echo "== Updating"
refused "an older version" "not newer" panelkeel update $old
refused "a file from a stranger" "signature does not fit" panelkeel update "/files/stranger/panelkeel-0.0.3-$arch.sh"
sh_box "cp $new /root/unsigned.sh"
refused "a file without a signature" "no signature" panelkeel update --unsigned /root/unsigned.sh
is "still the old one" "$(in_box panelkeel version)" 0.0.2
sh_box "printf 'PANELKEEL_SHARED_IP=%s\n' $address | cmp -s - /dev/null; echo 'own setting' > /etc/panelkeel-mail/dkim/kept"
out=$(in_box panelkeel update $new 2>&1) || bad "update" "$out"
has "a new version" "$out" "PanelKeel 0.0.3 is installed."
is "everything goes on" "$(site) $(zone) $(basic "$password") $(sh_box 'hostname; systemctl is-active panelkeel-broker panelkeel-web '$EXIM_SERVICE' dovecot | sort -u' | tr '\n' ' ')" "hello $address 200 host.example.net active "
is "the app too" "$(app)" "from python"
# The state gets the new number with the first change.
api suspendacct user=boxone >/dev/null; api unsuspendacct user=boxone >/dev/null
has "the state knows its version" "$(sh_box 'cat /var/lib/panelkeel/state.json' | head -3)" "0.0.3"
if out=$(in_box panelkeel update "/files/broken/panelkeel-0.0.4-$arch.sh" 2>&1); then bad "a version that does not start" "accepted"; else has "a version that does not start is undone" "$out" "the update was undone"; fi
is "and everything goes on" "$(in_box panelkeel version) $(site) $(basic "$password") $(api listaccts | field '["data"]["acct"][0]["user"]')" "0.0.3 hello 200 boxone"

echo "== Repair, and updates from the screens"
# Certificates of a stand-in for the address of new versions. The panel accepts only encrypted ones.
sh_box 'openssl req -x509 -newkey rsa:2048 -nodes -days 5 -subj /CN=releases.example -addext subjectAltName=DNS:releases.example -keyout /root/site.pem -out '$authorities'/releases.crt 2>/dev/null
    cat '$authorities'/releases.crt >> /root/site.pem; '$trust' >/dev/null 2>&1; echo "127.0.0.1 releases.example" >> /etc/hosts
    cd /files/site; setsid python3 -I -c "import http.server, ssl
s = http.server.ThreadingHTTPServer((\"127.0.0.1\", 8443), http.server.SimpleHTTPRequestHandler)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(\"/root/site.pem\"); s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()" >/dev/null 2>&1 </dev/null &'
# The end of the newest job. The panel is away while it updates itself.
job() { for _ in $(seq 300); do
    out=$(api panelkeel_software_jobs 2>/dev/null | python3 -I -c 'import json,sys; j=json.load(sys.stdin)["data"]["jobs"][0]; print(j["active"], j["ok"], j["message"])' 2>/dev/null) && [[ "$out" == 0* ]] && { echo "${out#0 }"; return; }; sleep 1; done; echo "no end: $out"; }
sh_box 'rm /usr/libexec/panelkeel/panelkeel-gate /usr/share/panelkeel/deploy/setup/20-dns.sh; echo broken > '$APACHE_CONF'/panelkeel.conf'
is "a repair begins" "$(api start_cpanel_update mode=sync | field '["metadata"]["result"]')" 1
is "it ends" "$(job)" "1 "
is "what was lost is back" "$(sh_box 'ls /usr/libexec/panelkeel/panelkeel-gate /usr/share/panelkeel/deploy/setup/20-dns.sh | wc -l; '$APACHE_CONTROL' configtest 2>&1 | tail -1' | tr '\n' ' ')$(site)" "2 Syntax OK hello"
api panelkeel_set_updates tier=edge >/dev/null
is "a new version is seen" "$(api get_update_availability | field '["data"]["newest_version"]')" 0.0.4
api start_cpanel_update >/dev/null
is "one that does not start is undone" "$(job)" "0 The update was undone. The log says why."
is "and everything goes on" "$(in_box panelkeel version) $(site) $(basic "$password")" "0.0.3 hello 200"
api panelkeel_set_updates tier=release >/dev/null

echo "== Going back"
sh_box "rm -rf /var/lib/panelkeel/previous"
refused "without an earlier version" "no earlier version" panelkeel rollback --yes
sh_box 'cp -p /var/lib/panelkeel/state.json /root/state.json'; put_package /var/lib/panelkeel/package/panelkeel.$kind || true
sh_box "tail -n +\$(awk '/^__PACKAGE__\$/ { print NR + 1; exit }' $old) $old > /root/old.$kind"; put_package /root/old.$kind || true; sleep 2
has "an old program refuses a newer state" "$(sh_box 'journalctl -u panelkeel-broker --no-pager -n 20')" "newer than this one"
is "and leaves it alone" "$(sh_box 'cmp /root/state.json /var/lib/panelkeel/state.json && echo same')" same
# With the state of its own version again, then the way that an administrator goes.
sh_box 'sed -i "s/\"version\": \"0.0.3\"/\"version\": \"0.0.2\"/" /var/lib/panelkeel/state.json; cp /root/old.'$kind' /var/lib/panelkeel/package/panelkeel.'$kind'; systemctl reset-failed; systemctl restart panelkeel-broker panelkeel-web; sleep 1'
api start_cpanel_update >/dev/null
is "an update from the screens" "$(job)" "1 The panel has version 0.0.3 now."
is "is a real one" "$(in_box panelkeel version) $(site)" "0.0.3 hello"
api createacct username=boxtwo domain=boxtwo.example password=Second-Secret-1 >/dev/null
refused "it names accounts that would be forgotten" "boxtwo" panelkeel rollback --yes
api removeacct username=boxtwo >/dev/null
out=$(in_box panelkeel rollback --yes 2>&1) || bad "rollback" "$out"
has "back to the old version" "$out" "PanelKeel 0.0.2 is back."
is "with everything" "$(in_box panelkeel version) $(site) $(basic "$password") $(api listaccts | field '["data"]["acct"][0]["user"]')" "0.0.2 hello 200 boxone"

echo "== Removing"
out=$(in_box panelkeel remove --yes 2>&1) || bad "removal" "$out"
has "it says what stays" "$out" "boxone"
has "and what ends" "$out" "apps of customers"
is "website, zone, mail and files stay" "$(site) $(zone) $(sh_box 'systemctl is-active '$EXIM_SERVICE' dovecot mariadb | sort -u; ls /var/lib/mysql | grep -c boxone_shop; ls /usr/libexec/panelkeel' | tr '\n' ' ')" "hello $address active 1 jailshell panelkeel-gate panelkeel-verify "
is "the list and the shell work without the panel" "$(sh_box 'systemctl is-active '${lists:-panelkeel-gate.socket}'; su - boxone -c "echo shell"' | tr '\n' ' ')" "active shell "
sh_box 'systemctl restart '$APACHE_SERVICE' '$EXIM_SERVICE' dovecot pdns'
is "also after their restart" "$(site) $(zone)" "hello $address"
sh_box '{ apt-get purge -y -qq panelkeel || rpm -e panelkeel; } >/dev/null 2>&1; test -e /var/lib/panelkeel/state.json' && ok "a purge keeps the records while there are accounts" || bad "purge" "records are gone"
out=$(in_box sh $old install --yes 2>&1) || bad "installing again" "$out"
is "installing again brings everything back" "$(site) $(basic "$password") $(api listaccts | field '["data"]["acct"][0]["user"]')" "hello 200 boxone"
refused "deleting accounts needs all their names" "must name every account" panelkeel remove --yes --delete-accounts boxtwo
is "nothing was deleted" "$(site)" hello
out=$(in_box panelkeel remove --yes --delete-accounts boxone 2>&1) || bad "complete removal" "$out"
has "complete removal" "$out" "The panel is removed."
is "nothing of the panel is left" "$(sh_box 'ls -d /etc/panelkeel* /var/lib/panelkeel* /var/log/panelkeel '$APACHE_ROOT'/panelkeel-* /home/boxone /var/log/panelkeel-web /usr/share/panelkeel /usr/libexec/panelkeel /run/panelkeel* /usr/local/cpanel /var/cpanel /scripts /etc/systemd/system/panelkeel* /etc/systemd/system/*/panelkeel* 2>/dev/null; getent passwd boxone; getent passwd | grep ^panelkeel; grep -rl --exclude="*-" panelkeel /etc 2>/dev/null' || true)" ""
is "the other services run with their own settings" "$(sh_box 'systemctl is-active '$APACHE_SERVICE' mariadb '$EXIM_SERVICE' dovecot | sort -u; systemctl --failed --no-legend')" active
out=$(in_box sh $old install --yes 2>&1) && bad "a server with other services" accepted || has "now it is no clean server any more" "$out" "already installed: $([ $kind = rpm ] && echo dovecot || echo apache2)"

[ $failed = 0 ] && echo "all checks passed" || { echo "some checks failed"; exit 1; }
