# For the other scripts: source this with $dir set, before the broker starts. Gives apt a small source
# of our own instead of the machine's, so that installing and updating can be tried without the internet.
# The packages are real ones; software_stop removes them.
own_php=$(ls /etc/php | sort -V | head -n 1)
software_source() {
    local repo=$dir/packages name version more
    mkdir -p "$repo" "$dir/apt/lists/partial" "$dir/apt/cache/archives/partial" "$dir/software"
    while read -r name version more; do
        rm -rf "$dir/deb"; mkdir -p "$dir/deb/DEBIAN" "$dir/deb/usr/share/$name"
        echo "$version" > "$dir/deb/usr/share/$name/version"
        printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: test <test@example.com>\nDescription: %s\n' "$name" "$version" "$more" > "$dir/deb/DEBIAN/control"
        dpkg-deb --root-owner-group --build "$dir/deb" "$repo/${name}_$version.deb" >/dev/null
    done <<PACKAGES
panelkeel-demo 1 A tool for tests <img src=x onerror=window.pwned=1>
panelkeel-demo 2 A tool for tests <img src=x onerror=window.pwned=1>
panelkeel-other 1 Another tool for tests
php$own_php-demo 1 An extension for tests
PACKAGES
    dpkg -i "$repo/panelkeel-demo_1.deb" >/dev/null
    ( cd "$repo"; for f in *.deb; do
        dpkg-deb -f "$f"; printf 'Filename: ./%s\nSize: %s\nSHA256: %s\n\n' "$f" "$(stat -c %s "$f")" "$(sha256sum < "$f" | cut -d ' ' -f 1)"
    done > Packages )
    echo "deb [trusted=yes] file:$repo ./" > "$dir/apt/sources.list"
    printf 'Dir::Etc::sourcelist "%s";\nDir::Etc::sourceparts "-";\nDir::State::lists "%s";\nDir::Cache "%s";\n' \
        "$dir/apt/sources.list" "$dir/apt/lists" "$dir/apt/cache" > "$dir/apt/apt.conf"
    export APT_CONFIG=$dir/apt/apt.conf PANELKEEL_SOFTWARE=$dir/software PANELKEEL_SHARE=$dir/share
    apt-get update -qq
    mkdir "$dir/share"; cp -r "$here/../deploy" "$dir/share/"
}
software_stop() { dpkg --purge panelkeel-demo panelkeel-other "php$own_php-demo" >/dev/null 2>&1 || true; }
