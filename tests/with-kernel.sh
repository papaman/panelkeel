#!/bin/bash
# Runs one command on a throwaway copy of this machine with a kernel of the distribution, in an emulator.
# For machines whose own kernel lacks something, such as IPv6 in some cloud containers. About ten times slower.
#   PANELKEEL_E2E=1 tests/with-kernel.sh COMMAND [ARGUMENTS]
# Needs qemu-system-x86, busybox-static, kmod, cpio, zstd and linux-image-virtual. The copy is a layer in memory
# and has no network. Files that need more memory than MEMORY (6G) do not fit.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
[ $# -gt 0 ] || { echo "which command?" >&2; exit 1; }
for program in qemu-system-x86_64 busybox modprobe cpio zstd; do command -v $program >/dev/null || { echo "$program is missing" >&2; exit 1; }; done
kernel=$(find /boot -name 'vmlinuz-*' | sort -V | tail -n 1); version=${kernel#/boot/vmlinuz-}
[ -d "/lib/modules/$version" ] || { echo "install linux-image-virtual" >&2; exit 1; }
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
mkdir -p "$dir"/start/{bin,modules,proc,sys,dev,below,copy,root}
cp "$(command -v busybox)" "$dir/start/bin/"
n=100
for file in $(modprobe -S "$version" --show-depends -a 9pnet_virtio 9p overlay | awk '$1 == "insmod" && !seen[$2]++ {print $2}'); do
    n=$((n + 1)); name=$(basename "$file" .zst)
    case $file in *.zst) zstd -qdc "$file" ;; *) cat "$file" ;; esac > "$dir/start/modules/$n-$name"
done
cat > "$dir/start/command" <<COMMAND
# The other line is the console, where the system writes its own messages.
exec > /dev/ttyS0 2>&1
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root PANELKEEL_E2E=1
ip link set lo up; cd $(printf %q "$PWD")
$(printf '%q ' "$@") < /dev/null
echo "the command ended with \$?"
echo o > /proc/sysrq-trigger; { sleep 60; } 2> /dev/null
COMMAND
cat > "$dir/start/init" <<'START'
#!/bin/busybox sh
b=/bin/busybox
$b mount -t proc proc /proc; $b mount -t sysfs sys /sys; $b mount -t devtmpfs dev /dev
echo 3 > /proc/sys/kernel/printk
for m in /modules/*; do $b insmod $m; done
$b mount -t 9p -o trans=virtio,version=9p2000.L,msize=512000,cache=loose,ro below /below
$b mount -t tmpfs -o size=90% copy /copy; $b mkdir /copy/upper /copy/work
$b mount -t overlay -o lowerdir=/below,upperdir=/copy/upper,workdir=/copy/work copy /root
for d in proc sys dev; do $b mount --move /$d /root/$d; done
$b mkdir -p /root/dev/pts /root/dev/shm
$b mount -t devpts devpts /root/dev/pts; $b mount -t tmpfs shm /root/dev/shm; $b mount -t tmpfs run /root/run
$b mount -t cgroup2 cgroup /root/sys/fs/cgroup
$b mkdir -p /root/run/lock
$b mv /command /root/run/command
# The kernel looks for modprobe in this root, so the first process must really move there.
exec $b switch_root /root /usr/bin/bash /run/command
START
chmod +x "$dir/start/init"
(cd "$dir/start"; find . | cpio -o -H newc --quiet) > "$dir/initrd"
qemu-system-x86_64 -machine q35 -cpu max -accel tcg,thread=multi -smp "$(nproc)" -m "${MEMORY:-6G}" -display none -no-reboot \
    -kernel "$kernel" -initrd "$dir/initrd" -append "console=ttyS1 quiet panic=-1 mitigations=off" \
    -fsdev local,id=below,path=/,security_model=none,readonly=on,multidevs=remap \
    -device virtio-9p-pci,fsdev=below,mount_tag=below -device virtio-rng-pci -nic none -serial stdio -serial null -monitor none < /dev/null |
    tr -d '\r' | tee "$dir/out" | grep --line-buffered -v '^the command ended with '
status=$(sed -n 's/^the command ended with //p' "$dir/out" | tail -n 1)
exit "${status:-1}"
