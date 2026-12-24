"""A stand-in for pear.php.net with two small packages. Clients reach it as their proxy. Writes its port to FOLDER/port."""
import http.server, io, os, sys, tarfile
from urllib.parse import urlsplit

folder = sys.argv[1]
os.makedirs(folder, exist_ok=True)
CHANNEL = "<c>pear.php.net</c>"
PACKAGES = {"Keel_One": ("one", None), "Keel_Two": ("two", "Keel_One")}


def package(name):
    word, needs = PACKAGES[name]
    first = f"require_once '{needs.replace('_', '/')}.php'; echo ' ';" if needs else ""
    code = f"<?php {first} const {name} = '{word}'; echo '{word}';" if not needs else f"<?php {first} const {name} = '{word}';"
    more = f"<package><name>{needs}</name><channel>pear.php.net</channel></package>" if needs else ""
    file = name.replace("_", "/") + ".php"
    about = f"""<?xml version="1.0"?><package version="2.0" xmlns="http://pear.php.net/dtd/package-2.0"><name>{name}</name><channel>pear.php.net</channel>
<summary>Says {word}</summary><description>Says {word}</description><lead><name>A</name><user>a</user><email>a@example.com</email><active>yes</active></lead>
<date>2026-01-01</date><version><release>1.0.0</release><api>1.0.0</api></version><stability><release>stable</release><api>stable</api></stability>
<license>MIT</license><notes>x</notes><contents><dir name="/"><file name="{file}" role="php"/></dir></contents>
<dependencies><required><php><min>5.0</min></php><pearinstaller><min>1.4.0</min></pearinstaller>{more}</required></dependencies><phprelease/></package>"""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for path, text in (("package.xml", about), (f"{name}-1.0.0/{file}", code)):
            info = tarfile.TarInfo(path)
            info.size = len(text)
            tar.addfile(info, io.BytesIO(text.encode()))
    return out.getvalue()


def deps(name):
    needs = PACKAGES[name][1]
    more = f's:7:"package";a:2:{{s:4:"name";s:{len(needs)}:"{needs}";s:7:"channel";s:12:"pear.php.net";}}' if needs else ""
    return (f'a:1:{{s:8:"required";a:{3 if needs else 2}:{{s:3:"php";a:1:{{s:3:"min";s:3:"5.0";}}'
            f's:13:"pearinstaller";a:1:{{s:3:"min";s:5:"1.4.0";}}{more}}}}}')


def answers():
    yield "/channel.xml", ('<channel version="1.0" xmlns="http://pear.php.net/channel-1.0"><name>pear.php.net</name><summary>Stand-in</summary><suggestedalias>pear</suggestedalias>'
                           '<servers><primary><rest><baseurl type="REST1.0">http://pear.php.net/rest/</baseurl><baseurl type="REST1.1">http://pear.php.net/rest/</baseurl></rest></primary></servers></channel>')
    yield "/rest/p/packages.xml", f"<a>{CHANNEL}" + "".join(f"<p>{n}</p>" for n in PACKAGES) + "</a>"
    yield "/rest/c/categories.xml", '<a><ch>pear.php.net</ch><c xlink:href="/rest/c/All/info.xml">All</c></a>'
    info = ""
    for name, (word, _) in PACKAGES.items():
        low = name.lower()
        about = f'<p><n>{name}</n>{CHANNEL}<ca xlink:href="/rest/c/All">All</ca><l>MIT</l><s>Says {word}</s><d>Says {word}</d><r xlink:href="/rest/r/{low}"/></p>'
        releases = f"<a><p>{name}</p>{CHANNEL}<r><v>1.0.0</v><s>stable</s></r></a>"
        info += f"<pi>{about}{releases}<deps><v>1.0.0</v><d>{deps(name)}</d></deps></pi>"
        yield f"/rest/p/{low}/info.xml", about
        yield f"/rest/r/{low}/allreleases.xml", releases
        yield f"/rest/r/{low}/allreleases2.xml", releases.replace("<s>stable", "<m>5.0</m><s>stable")
        yield f"/rest/r/{low}/1.0.0.xml", (f'<r><p xlink:href="/rest/p/{low}">{name}</p>{CHANNEL}<v>1.0.0</v><st>stable</st><l>MIT</l><m>a</m><s>Says {word}</s><d>x</d>'
                                         f"<da>2026-01-01 00:00:00</da><n>x</n><f>500</f><g>http://pear.php.net/get/{name}-1.0.0</g><x xlink:href=\"package.1.0.0.xml\"/></r>")
        yield f"/rest/r/{low}/deps.1.0.0.txt", deps(name)
        yield f"/get/{name}-1.0.0.tgz", package(name)
    yield "/rest/c/All/packagesinfo.xml", f"<f>{info}</f>"


PAGES = {p: t if isinstance(t, bytes) else ('<?xml version="1.0"?>' * p.endswith(".xml") + t).encode() for p, t in answers()}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = PAGES.get(urlsplit(self.path).path)
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/xml" if self.path.endswith(".xml") else "application/octet-stream")
        self.send_header("Content-Length", str(len(body or b"")))
        self.end_headers()
        self.wfile.write(body or b"")


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(f"{folder}/port", "w") as f:
    f.write(str(server.server_address[1]))
server.serve_forever()
