# Started by openid.sh: a provider with one client. The file "now" says who is there, and how it lies.
import base64, hashlib, http.server, json, os, secrets, ssl, subprocess, sys, time, urllib.parse as u
dir, issuer = sys.argv[1:]
codes = {}
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
now = lambda: json.load(open(dir + "/now"))
n = subprocess.run(["openssl", "rsa", "-in", dir + "/key.pem", "-noout", "-modulus"], capture_output=True, text=True).stdout
n = bytes.fromhex(n.strip().split("=")[1])

def token(claims, lie):
    head = {"alg": "none" if lie == "none" else "RS256", "kid": "k", "typ": "JWT"}
    text = b64(json.dumps(head).encode()) + "." + b64(json.dumps(claims).encode())
    key = "/other.pem" if lie == "key" else "/key.pem"
    signed = subprocess.run(["openssl", "dgst", "-sha256", "-sign", dir + key], input=text.encode(), capture_output=True).stdout
    return text + "." + ("" if lie == "none" else b64(signed))

class H(http.server.BaseHTTPRequestHandler):
    def say(self, status, body=b"", **headers):
        self.send_response(status)
        for k, v in headers.items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def json(self, value, status=200): self.say(status, json.dumps(value).encode())
    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path.endswith("/.well-known/openid-configuration"):
            at = lambda p: issuer + "/" + p
            return self.json({"issuer": issuer, "authorization_endpoint": at("authorize"), "token_endpoint": at("token"), "jwks_uri": at("keys")})
        if path.endswith("/keys"):
            return self.json({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k", "n": b64(n), "e": "AQAB"}]})
        if path.endswith("/authorize"):
            q = dict(u.parse_qsl(query))
            assert q["client_id"] == "panel" and q["response_type"] == "code" and q["code_challenge_method"] == "S256"
            code = secrets.token_hex(16); codes[code] = q
            back = {"code": code, "state": q["state"]}
            return self.say(302, Location=q["redirect_uri"] + "?" + u.urlencode(back))
        self.say(404)
    def do_POST(self):
        form = dict(u.parse_qsl(self.rfile.read(int(self.headers["Content-Length"])).decode()))
        q, it = codes.pop(form.get("code"), None), now()
        client = self.headers.get("Authorization") == "Basic " + base64.b64encode(b"panel:client-SECRET").decode()
        proof = b64(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
        if not (client and q and q["redirect_uri"] == form.get("redirect_uri") and q["code_challenge"] == proof):
            return self.json({"error": "invalid_grant"}, 400)
        at = int(time.time())
        claims = {"iss": issuer, "sub": it["sub"], "aud": "panel", "exp": at + 300, "iat": at, "nonce": q["nonce"], "email": it["sub"] + "@acme.example"}
        lie = it.get("lie")
        if lie == "old": claims["exp"] = at - 3600
        if lie == "nonce": claims["nonce"] = "x"
        if lie == "aud": claims["aud"] = "another"
        self.json({"access_token": "ACCESS-SECRET", "token_type": "Bearer", "id_token": token(claims, lie)})
    def log_message(self, *a): pass

server = http.server.ThreadingHTTPServer(("127.0.0.1", 20990), H)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(dir + "/cert.pem", dir + "/key.pem")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
