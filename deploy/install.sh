#!/bin/sh
# Installs a local build on a TEST machine. Run as root from the repository,
# after: cargo build --release
set -eu
cd "$(dirname "$0")/.."
address=${1:?usage: install.sh PUBLIC_IP}
deploy/package.sh
set -- target/package/panelkeel-*.sh
if dpkg-query -W -f '${db:Status-Status}' panelkeel 2>/dev/null | grep -qx installed; then
    # The same version again, while the code changes.
    apt-get install -y -qq --reinstall --allow-downgrades ./target/package/*.deb
    exec panelkeel configure
fi
exec sh "$1" install --yes --address "$address"
