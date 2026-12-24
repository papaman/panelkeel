# Read by external.sh and screens.sh: a stand-in OpenID provider at $issuer, with a certificate of its own.
# shellcheck shell=bash
# Needs $dir. Its client is "panel" with the secret "client-SECRET". The file $openid/now says who is signed in there.
export openid=$dir/openid issuer=https://127.0.0.1:20990/acme
mkdir "$openid"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 \
    -keyout "$openid/key.pem" -out "$openid/cert.pem" 2>/dev/null
openssl genrsa -out "$openid/other.pem" 2048 2>/dev/null
# is_now NAME [LIE]
is_now() { echo "{\"sub\": \"$1\", \"lie\": \"${2:-}\"}" > "$openid/now"; }
openid_stop() { [ -z "${openid_pid:-}" ] || kill "$openid_pid" 2>/dev/null || true; }
openid_start() {
    is_now ann
    python3 -I "$(dirname "${BASH_SOURCE[0]}")/openid-provider.py" "$openid" $issuer 2>"$dir/openid.log" 9>&- & openid_pid=$!
    for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/20990) 2>/dev/null && break; sleep 0.1; done
}
