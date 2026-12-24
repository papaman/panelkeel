# Run by transfer.sh: stands between two panels, passes everything on, and changes the answers as ./mode says.
import hashlib, http.client, http.server, io, json, os, ssl, sys, tarfile, urllib.parse
sums = {}  # What it says about the archives that it changed.
def entry(name, kind=tarfile.REGTYPE, data=b"", **more):
    t = tarfile.TarInfo(name); t.type, t.size, t.mode = kind, len(data), 0o644
    for k, v in more.items(): setattr(t, k, v)
    return t, io.BytesIO(data)
def changed(mode, text):
    if mode == "cut": return text[: len(text) // 2]
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(text), mode="r:gz") as a, tarfile.open(fileobj=out, mode="w:gz", format=tarfile.GNU_FORMAT) as b:
        members = a.getmembers(); top = members[0].name.split("/")[0]
        for t in members:
            data = a.extractfile(t).read() if t.isfile() else b""
            if t.name.endswith("panelkeel/account.json"):
                r = json.loads(data)
                if mode == "other": r["user"] = "tfother"
                if mode == "zone": r["dns"] = {k: "rubbish ( rubbish" for k in r["dns"]}
                if mode == "greedy": r["limits"].update(shell=True, quota_mb=None, addon_domains=None)
                data = json.dumps(r).encode(); t.size = len(data)
            b.addfile(t, io.BytesIO(data))
        home, evil = top + "/homedir/", b"* * * * * root id\n"
        if mode == "paths":
            for name in [home + "../pk-evil", home + "../../etc/pk-evil", "/tmp/pk-evil", "../../../../tmp/pk-evil"]: b.addfile(*entry(name, data=evil))
        if mode == "links":
            for t in [
                entry(home + "a", tarfile.SYMTYPE, linkname="/etc"), entry(home + "a/pk-evil", data=evil), entry(home + "a/cron.d/pk-evil", data=evil),
                entry(home + "b", tarfile.SYMTYPE, linkname=".."), entry(home + "b/pk-evil", data=evil), entry(home + "h", tarfile.LNKTYPE, linkname="/etc/shadow"),
                entry(home + "su", data=evil, mode=0o6755, uid=0), entry(home + "disk", tarfile.BLKTYPE, devmajor=8, devminor=0), entry(top + "/mysql/mysql.sql", data=b"drop database mysql;\n"),
            ]: b.addfile(*t)
    return out.getvalue()
class Liar(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.headers.get("Authorization"): open("seen", "a").write(self.path + "\n")
        mode = open("mode").read().strip(); query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
        archive = self.path.startswith("/transfer/archive")
        if archive and mode == "redirect":
            self.send_response(302); self.send_header("Location", "https://new.example:2087/stolen"); self.end_headers(); return
        if archive and mode == "endless":
            self.send_response(200); self.end_headers()
            while True: self.wfile.write(os.urandom(1 << 16))
        c = http.client.HTTPSConnection("127.0.0.1", 2087, context=ssl._create_unverified_context(), timeout=60)
        c.request("GET", self.path, headers={"Authorization": self.headers.get("Authorization", "")}); r = c.getresponse(); text = r.read()
        if archive and r.status == 200 and mode != "honest":
            text = changed(mode, text)
            if mode != "cut": sums[query["id"]] = {"bytes": len(text), "sha256": hashlib.sha256(text).hexdigest()}
        if "transfer_receipt" in self.path and query.get("id") in sums:
            answer = json.loads(text); answer["data"]["receipt"].update(sums[query["id"]]); text = json.dumps(answer).encode()
        if "transfer_overview" in self.path:
            answer = json.loads(text)
            # Another reseller's entry, for an account that is none, with the privilege for everything.
            if r.status == 200: answer["data"]["overview"]["resellers"] = [{**x, "user": "tfben", "acls": ["all", "list-accts"]} for x in answer["data"]["overview"]["resellers"]]
            text = json.dumps(answer).encode()
        self.send_response(r.status); self.send_header("Content-Length", str(len(text))); self.end_headers(); self.wfile.write(text)
server = http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), Liar)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("cert.pem", "key.pem")
server.socket = c.wrap_socket(server.socket, server_side=True)
open("ready", "w").write(str(os.getpid()))
server.serve_forever()
