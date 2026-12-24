#!/bin/sh
# Adds, renews and removes versions of Node.js for customers' web applications. They come from nodejs.org.
#   node.sh add 24       the newest 24; also to renew it, which applications get at their next start
#   node.sh add lts      the two newest with long support
#   node.sh remove 22    applications that use it no longer start until their owners choose another
#   node.sh list
set -eu
umask 022
folder=/usr/lib/panelkeel-node
from=https://nodejs.org/dist
usage() { sed -n '3,6s/^# *//p' "$0" >&2; exit 1; }
is_number() { case $1 in '' | *[!0-9]* | ????*) return 1 ;; esac; }
get() { curl -fsSL --proto '=https' --connect-timeout 15 --max-time 600 "$@"; }

add() {
    case $(uname -m) in x86_64) arch=x64 ;; aarch64) arch=arm64 ;; *) echo "nodejs.org has no builds for this processor" >&2; exit 1 ;; esac
    work=$(mktemp -d "$folder/.new.XXXXXX"); trap 'rm -rf "$work"' EXIT
    get -o "$work/sums" "$from/latest-v$1.x/SHASUMS256.txt" || { echo "nodejs.org has no version $1, or does not answer" >&2; exit 1; }
    archive=$(sed -n "s/^[0-9a-f]\{64\}  \(node-v$1\.[0-9.]*-linux-$arch\.tar\.gz\)$/\1/p" "$work/sums")
    [ -n "$archive" ] || { echo "version $1 has no build for this processor" >&2; exit 1; }
    get -o "$work/$archive" "$from/latest-v$1.x/$archive"
    (cd "$work" && grep -F "  $archive" sums | sha256sum -c --quiet)
    mkdir "$work/node"
    tar -xzf "$work/$archive" -C "$work/node" --strip-components=1 --no-same-owner --no-same-permissions
    # The other package managers, without running any script of a package. Newer versions of pnpm need one.
    env PATH="$work/node/bin:/usr/bin:/bin" HOME="$work" npm install --global --prefix "$work/node" --ignore-scripts --no-fund --no-audit --no-update-notifier --silent yarn@1 pnpm@10 ||
        echo "yarn and pnpm could not be added, only npm is there" >&2
    chown -R root:root "$work/node"; chmod -R u=rwX,go=rX "$work/node"
    [ "$("$work/node/bin/node" --version | cut -d. -f1)" = "v$1" ] || { echo "version $1 does not run here" >&2; exit 1; }
    # Applications that run keep the old files open.
    [ ! -e "$folder/$1" ] || mv "$folder/$1" "$work/old"
    mv "$work/node" "$folder/$1"
    rm -rf "$work"; trap - EXIT
    echo "Node.js $("$folder/$1/bin/node" --version) is ready."
}

command=${1:-}; version=${2:-}
[ "$command" = list ] || [ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
case $command in
add)
    install -d "$folder"
    if [ "$version" = lts ]; then
        list=$(get "$from/index.json" | python3 -I -c '
import json, sys
all = sorted({int(v["version"][1:].split(".")[0]) for v in json.load(sys.stdin) if v["lts"]})
print(*all[-2:])')
        for v in $list; do add "$v"; done
    else
        is_number "$version" || usage
        add "$version"
    fi ;;
remove)
    is_number "$version" || usage
    [ -e "$folder/$version" ] || { echo "version $version was not added with this command" >&2; exit 1; }
    rm -rf "${folder:?}/$version" ;;
list) for d in "$folder"/[0-9]*/bin/node; do [ ! -x "$d" ] || "$d" --version; done ;;
*) usage ;;
esac
