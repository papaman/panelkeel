# Read by terminal.sh and customer-screens.sh: the services that run what customers want to run, as their units start them.
# shellcheck shell=bash
# Needs $bin, $dir and $pids. Call it before panel_start. Sets $made_user if it made the user of the services.
apps_start() {
    getent passwd panelkeel-apps >/dev/null || { useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-apps; made_user=1; }
    install -D -m 755 "$bin/jailshell" /usr/libexec/panelkeel/jailshell
    grep -qx /usr/libexec/panelkeel/jailshell /etc/shells || echo /usr/libexec/panelkeel/jailshell >>/etc/shells
    install -d -m 700 -o panelkeel-apps "$dir/terminals" "$dir/apps" "$dir/log-terminals"
    install -m 755 "$bin/panelkeel-apps" "$dir/"
    mkdir "$dir/files"; cp "$(dirname "${BASH_SOURCE[0]}")"/../crates/apps/files/* "$dir/files/"
    export PANELKEEL_TERMINAL_SOCKET=$dir/terminals/terminal.sock PANELKEEL_APPS_SOCKET=$dir/apps/runner.sock PANELKEEL_APPS_SITES=$dir/apps/sites
    local caps=-all,+setuid,+setgid,+kill
    # A program that a script starts beside itself ignores Ctrl+C, and so would everything that it starts.
    local as=(env --default-signal setpriv --reuid panelkeel-apps --bounding-set $caps --inh-caps $caps --ambient-caps $caps --no-new-privs)
    PANELKEEL_LOG_DIR=$dir/log-terminals "${as[@]}" --regid panelkeel-apps --clear-groups "$dir/panelkeel-apps" terminals 2>"$dir/terminals.log" 9>&- & pids+=($!)
    PANELKEEL_APPS_FILES=$dir/files "${as[@]}" --regid panelkeel-apps --groups "$(getent group www-data | cut -d: -f3)" "$dir/panelkeel-apps" 2>"$dir/apps.log" 9>&- & pids+=($!)
}
