#!/bin/bash
# Starts a REAL systemd on a throwaway copy of this machine, runs one command in it, and ends it.
# The copy is a layer in memory: nothing that happens in it reaches this machine, and it has no way to the internet.
# Its network: eth0 198.51.100.10/24, and at the other end 198.51.100.1 in the network namespace "outside".
#   PANELKEEL_E2E=1 tests/with-systemd.sh COMMAND [ARGUMENTS]
# The repository is at the same place in the copy, and cannot be changed from there.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
[ $# -gt 0 ] || { echo "which command?" >&2; exit 1; }
for program in unshare nsenter ip python3 /usr/lib/systemd/systemd; do command -v $program >/dev/null || { echo "$program is missing" >&2; exit 1; }; done
top=$(realpath "$(dirname "$0")/..")
dir=$(mktemp -d /run/panelkeel-copy.XXXXXX)
mount -t tmpfs copy "$dir"; mkdir "$dir"/{upper,work,root}; mkdir -p /run/netns
init=; starter=
finish() {
    # The first process of the copy takes all others with it.
    [ -z "$init" ] || kill -KILL "$init" 2>/dev/null || true
    [ -z "$starter" ] || wait "$starter" 2>/dev/null || true
    umount -l "$dir"; rmdir "$dir"
}
trap finish EXIT
cat > "$dir/start" <<'START'
set -e
dir=$1 top=$2 root=$1/root
mount -t overlay copy -o "lowerdir=/,upperdir=$dir/upper,workdir=$dir/work" "$root"
mount -t proc proc "$root/proc"; mount -t sysfs sys "$root/sys"; mount -t cgroup2 cgroup "$root/sys/fs/cgroup"
mount --rbind /dev "$root/dev"; mount -t tmpfs run "$root/run"; mount -t tmpfs tmp "$root/tmp"
mkdir -p "$root/run/lock"
mount --bind "$top" "$root$top"; mount -o remount,bind,ro "$root$top"
# These would wait for hardware or for the network, or are none of the panel's business.
for unit in docker containerd postgresql redis-server systemd-networkd-wait-online systemd-udevd systemd-resolved getty@tty1 \
    apt-daily.timer apt-daily-upgrade.timer; do
    case $unit in *.timer) ;; *) unit=$unit.service ;; esac
    ln -sf /dev/null "$root/etc/systemd/system/$unit"
done
# Its own, so that the name of the namespace stays out of this machine.
mount -t tmpfs netns /run/netns
ip netns add outside
ip link set lo up; ip link add eth0 type veth peer name eth0 netns outside
ip addr add 198.51.100.10/24 dev eth0; ip link set eth0 up; ip route add default via 198.51.100.1
ip -n outside addr add 198.51.100.1/24 dev eth0; ip -n outside link set eth0 up; ip -n outside link set lo up
echo server.example.com > "$root/etc/hostname"; hostname server.example.com
# Programs look their own name up, and the copy reaches no name server.
printf '127.0.0.1 localhost\n127.0.1.1 server.example.com server\n' > "$root/etc/hosts"
printf 'nameserver 198.51.100.1\noptions timeout:1 attempts:1\n' > "$root/etc/resolv.conf"
mkdir -p "$root/run/netns"; touch "$root/run/netns/outside"; mount --bind /run/netns/outside "$root/run/netns/outside"
# A changed root, unlike this, would keep every program from making namespaces, and the restricted shell needs them.
cd "$root"; mkdir -p .before; pivot_root . .before
exec chroot . /bin/sh -c 'umount -l /.before; rmdir /.before; exec "$@"' sh env -i container=docker PATH=/usr/sbin:/usr/bin:/sbin:/bin /usr/lib/systemd/systemd --system --log-level=warning --log-target=console
START
unshare --mount --pid --fork --uts --ipc --net --cgroup --propagation private bash "$dir/start" "$dir" "$top" > "$dir/log" 2>&1 &
starter=$!
for _ in $(seq 50); do init=$(pgrep -P "$starter" | head -n 1) || true; [ -z "$init" ] || break; sleep 0.1; done
[ -n "$init" ] || { cat "$dir/log" >&2; exit 1; }
inside() { nsenter -t "$init" -m -p -u -i -n -C -r -w env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root PANELKEEL_E2E=1 "$@"; }
for _ in $(seq 300); do
    state=$(inside systemctl is-system-running 2>/dev/null || true)
    case $state in running | degraded) break ;; esac
    kill -0 "$starter" 2>/dev/null || break
    sleep 0.2
done
case $state in running | degraded) ;; *) echo "systemd did not start: $state" >&2; tail -n 30 "$dir/log" >&2; exit 1 ;; esac
status=0
inside "$@" || status=$?
[ $status = 0 ] || [ -z "${SHOW_CONSOLE:-}" ] || tail -n 50 "$dir/log" >&2
exit $status
