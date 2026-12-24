#!/bin/sh
# Writes the signed list of versions that the servers read. Nothing is uploaded.
#   PANELKEEL_SIGNING_KEY=release.key deploy/releases.sh FOLDER TIER=VERSION...
# such as: deploy/releases.sh out edge=0.3.0 current=0.3.0 release=0.2.1
# FOLDER holds the installer files of these versions with their signatures, as deploy/package.sh
# makes them. Then publish the whole folder, the list last, at the address that the packages were
# built with (PANELKEEL_RELEASES). A server takes only a list that is not older than the last one.
set -eu
umask 022
folder=${1:?name the folder with the installer files}; shift
[ $# -gt 0 ] || { echo "name the version of each tier, such as release=0.2.1" >&2; exit 2; }
[ -n "${PANELKEEL_SIGNING_KEY:-}" ] || { echo "PANELKEEL_SIGNING_KEY must name the key" >&2; exit 2; }
python3 -I - "$folder" "$@" <<'PY'
import hashlib, json, os, pathlib, re, sys, time
folder, tiers = pathlib.Path(sys.argv[1]), {}
for word in sys.argv[2:]:
    tier, _, version = word.partition("=")
    if tier not in ("lts", "stable", "release", "current", "edge"):
        sys.exit(f"{tier} is no tier: lts, stable, release, current, edge")
    files = {}
    for file in folder.glob(f"panelkeel-{version}-*.sh"):
        if not file.with_name(file.name + ".sig").exists():
            sys.exit(f"{file.name} has no signature")
        processor = re.fullmatch(r"([a-z0-9_]+)\.sh", file.name.removeprefix(f"panelkeel-{version}-"))
        if processor:
            files[processor[1]] = {"name": file.name, "sha256": hashlib.sha256(file.read_bytes()).hexdigest()}
    if not files:
        sys.exit(f"there is no installer file of version {version} in {folder}")
    tiers[tier] = {"version": version, "files": files}
new = folder / "releases.json.new"
new.write_text(json.dumps({"written": int(time.time()), "tiers": tiers}, indent=1) + "\n")
PY
# Both under their names only when both are there.
openssl pkeyutl -sign -inkey "$PANELKEEL_SIGNING_KEY" -rawin -in "$folder/releases.json.new" -out "$folder/releases.json.sig.new"
mv "$folder/releases.json.sig.new" "$folder/releases.json.sig"
mv "$folder/releases.json.new" "$folder/releases.json"
echo "$folder/releases.json"
