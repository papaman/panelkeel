//! Reads load, memory, disks and processes from the kernel's files.

use panelkeel_proto::server::{Disk, Health, Memory, NeedsReboot, Process};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long the use of the processor is measured.
const SAMPLE: Duration = Duration::from_millis(500);
/// Processes shown for the processor, and as many for the memory.
const TOP: usize = 15;

/// The number after a name, in files such as /proc/meminfo.
fn value(text: &str, name: &str) -> u64 {
    let line = text.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix([':', ' ']));
    line.and_then(|l| l.split_whitespace().next()?.parse().ok()).unwrap_or(0)
}

pub fn memory() -> Memory {
    memory_in(&fs::read_to_string("/proc/meminfo").unwrap_or_default())
}

fn memory_in(text: &str) -> Memory {
    Memory {
        total: value(text, "MemTotal"),
        available: value(text, "MemAvailable"),
        swap_total: value(text, "SwapTotal"),
        swap_free: value(text, "SwapFree"),
    }
}

pub fn out_of_memory() -> u64 {
    value(&fs::read_to_string("/proc/vmstat").unwrap_or_default(), "oom_kill")
}

pub fn processors() -> u32 {
    std::thread::available_parallelism().map_or(1, |n| n.get() as u32)
}

/// Processor time in ticks, memory in pages, and the name.
fn stat(text: &str) -> Option<(u64, u64, String)> {
    // The name is in brackets and can hold brackets and spaces itself.
    let (start, end) = (text.find('(')?, text.rfind(')')?);
    let fields: Vec<&str> = text.get(end + 1..)?.split_whitespace().collect();
    let number = |at: usize| fields.get(at)?.parse::<u64>().ok();
    Some((number(11)? + number(12)?, number(21)?, text.get(start + 1..end)?.to_owned()))
}

fn sample() -> HashMap<u32, (u64, u64, String, u32)> {
    let one = |e: fs::DirEntry| {
        let pid = e.file_name().to_str()?.parse().ok()?;
        let (ticks, pages, name) = stat(&fs::read_to_string(e.path().join("stat")).ok()?)?;
        Some((pid, (ticks, pages, name, e.metadata().ok()?.uid())))
    };
    fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(one).collect()
}

pub fn health(load: [f64; 3]) -> Health {
    let (before, started) = (sample(), Instant::now());
    std::thread::sleep(SAMPLE);
    let (after, seconds) = (sample(), started.elapsed().as_secs_f64());
    let users = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let users: HashMap<u32, &str> = users
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            Some((f.nth(2)?.parse().ok()?, l.split(':').next()?))
        })
        .collect();
    let ticks = rustix::param::clock_ticks_per_second() as f64;
    let page = rustix::param::page_size() as u64 / 1024;
    let process_count = after.len() as u32;
    let mut all: Vec<Process> = after
        .into_iter()
        .map(|(pid, (now, pages, name, uid))| {
            // One that was not there before used all of its time since.
            let used = now.saturating_sub(before.get(&pid).filter(|b| b.2 == name).map_or(0, |b| b.0));
            let cpu_percent = (used as f64 / ticks / seconds * 1000.0).round() / 10.0;
            let user = users.get(&uid).map_or_else(|| uid.to_string(), |u| u.to_string());
            Process { pid, user, name, cpu_percent, memory_kb: pages * page }
        })
        .collect();
    all.sort_by_key(|p| std::cmp::Reverse(p.memory_kb));
    let mut processes: Vec<Process> = all.drain(..TOP.min(all.len())).collect();
    all.sort_by(|a, b| b.cpu_percent.total_cmp(&a.cpu_percent));
    processes.extend(all.into_iter().take(TOP).filter(|p| p.cpu_percent > 0.0));
    processes.sort_by(|a, b| b.cpu_percent.total_cmp(&a.cpu_percent).then(b.memory_kb.cmp(&a.memory_kb)));
    let uptime = fs::read_to_string("/proc/uptime").unwrap_or_default();
    Health {
        load,
        processors: processors(),
        memory: memory(),
        uptime: uptime.split('.').next().and_then(|t| t.parse().ok()).unwrap_or(0),
        process_count,
        out_of_memory: out_of_memory(),
        processes,
    }
}

/// Device, place and kind of each file system that can fill up.
fn places(mounts: &str) -> Vec<(String, String, String)> {
    let mut found: BTreeMap<String, (String, String)> = BTreeMap::new();
    for line in mounts.lines() {
        let Some((left, right)) = line.split_once(" - ") else { continue };
        let mut right = right.split(' ');
        let (Some(place), Some(kind), Some(source)) = (left.split(' ').nth(4), right.next(), right.next()) else {
            continue;
        };
        let device = source.starts_with("/dev/") && !source.starts_with("/dev/loop") || kind == "zfs";
        // These are always full.
        if ["squashfs", "iso9660", "erofs"].contains(&kind) || !device && place != "/" {
            continue;
        }
        let place = plain(place);
        // Parts of a file system can be mounted again elsewhere. The shortest place says most.
        let shortest = found.get(source).is_none_or(|(p, _)| place.len() < p.len());
        if shortest {
            found.insert(source.into(), (place, kind.into()));
        }
    }
    let mut all: Vec<_> = found.into_iter().map(|(device, (place, kind))| (device, place, kind)).collect();
    all.sort_by(|a, b| a.1.cmp(&b.1));
    all
}

/// Undoes the kernel's way to write spaces.
fn plain(text: &str) -> String {
    [("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")]
        .iter()
        .fold(text.to_owned(), |t, (from, to)| t.replace(from, to))
}

pub fn disks() -> io::Result<Vec<Disk>> {
    let one = |(device, mount, kind): (String, String, String)| {
        let s = rustix::fs::statvfs(&mount).ok()?;
        let kilobytes = |blocks: u64| (blocks as u128 * s.f_frsize as u128 / 1024) as u64;
        Some(Disk {
            device,
            mount,
            kind,
            total: kilobytes(s.f_blocks),
            used: kilobytes(s.f_blocks.saturating_sub(s.f_bfree)),
            available: kilobytes(s.f_bavail),
            inodes: s.f_files,
            inodes_used: s.f_files.saturating_sub(s.f_ffree),
        })
    };
    Ok(places(&fs::read_to_string("/proc/self/mountinfo")?).into_iter().filter_map(one).collect())
}

/// Numbers in a version count as numbers: 6.8.0-100 is newer than 6.8.0-90.
fn version_key(text: &str) -> Vec<(u64, String)> {
    let mut parts = vec![];
    for part in text.split(['.', '-', '_', '+', '~']) {
        let end = part.bytes().take_while(u8::is_ascii_digit).count();
        parts.push((part[..end].parse().unwrap_or(0), part[end..].to_owned()));
    }
    parts
}

/// The newest installed kernel, if it is newer than the one that runs. Kernels of
/// another flavour do not count, and neither does a machine that gets its kernel from outside.
fn newer_kernel(running: &str, installed: &[String]) -> Option<String> {
    let flavour =
        |v: &str| v.rsplit('-').next().filter(|f| !f.starts_with(|c: char| c.is_ascii_digit())).map(str::to_owned);
    if !installed.iter().any(|v| v == running) {
        return None;
    }
    let same = installed.iter().filter(|v| flavour(v) == flavour(running));
    let newest = same.max_by_key(|v| version_key(v))?;
    (version_key(newest) > version_key(running)).then(|| newest.clone())
}

pub fn needs_reboot() -> NeedsReboot {
    let running = rustix::system::uname().release().to_string_lossy().into_owned();
    let installed: Vec<String> = fs::read_dir("/boot")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.strip_prefix("vmlinuz-").map(str::to_owned))
        .filter(|v| !v.contains("rescue"))
        .collect();
    let names = fs::read_to_string("/run/reboot-required.pkgs").unwrap_or_default();
    let mut packages: Vec<String> = names.lines().map(str::to_owned).collect();
    packages.sort();
    packages.dedup();
    let kernel = newer_kernel(&running, &installed).map(|new| (running, new));
    let other = Path::new("/run/reboot-required").exists() && packages.is_empty() && kernel.is_none();
    NeedsReboot { kernel, packages: packages.into_iter().map(|p| (p, String::new())).collect(), other }
}

/// The names of time zones that the system has files for.
pub fn zones() -> Vec<String> {
    let table = fs::read_to_string("/usr/share/zoneinfo/zone.tab").unwrap_or_default();
    let mut all: Vec<String> = zones_in(&table);
    all.retain(|z| zone_file(z).is_some());
    all
}

fn zones_in(table: &str) -> Vec<String> {
    let lines = table.lines().filter(|l| !l.starts_with('#'));
    let mut all: Vec<String> = lines.filter_map(|l| l.split('\t').nth(2)).map(str::to_owned).collect();
    all.push("UTC".into());
    all.sort();
    all
}

/// The file of a time zone, if the name is one.
pub fn zone_file(name: &str) -> Option<PathBuf> {
    let sound = |p: &str| {
        !p.is_empty()
            && !p.starts_with(['.', '-'])
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-_".contains(&b))
    };
    let path = Path::new("/usr/share/zoneinfo").join(name);
    (name.len() < 64 && name.split('/').all(sound) && fs::read(&path).is_ok_and(|t| t.starts_with(b"TZif")))
        .then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_come_from_the_right_lines() {
        let text = "MemTotal:       16312312 kB\nMemFree: 1 kB\nMemAvailable:   8000000 kB\nSwapTotal: 0 kB\n";
        let m = memory_in(text);
        assert_eq!((m.total, m.available, m.swap_total, m.swap_free), (16312312, 8000000, 0, 0));
        assert_eq!(value("oom_kill_x 9\noom_kill 3\n", "oom_kill"), 3);
    }

    #[test]
    fn a_process_can_have_any_name() {
        let line = "12 (a) b (c) S 1 12 12 0 -1 4194304 1 0 0 0 30 12 0 0 20 0 1 0 5 1000 250 18446744073709551615";
        assert_eq!(stat(line), Some((42, 250, "a) b (c".into())));
        assert_eq!(stat("12"), None);
        assert_eq!(stat(")("), None);
    }

    #[test]
    fn each_file_system_counts_once_and_images_do_not() {
        let mounts = "22 1 8:1 / / rw shared:1 - ext4 /dev/sda1 rw\n\
                      23 22 8:1 /var/tmp/x /tmp rw - ext4 /dev/sda1 rw\n\
                      24 22 8:2 / /srv/my\\040files rw - xfs /dev/sda2 rw\n\
                      25 22 7:0 / /snap/x/1 ro - squashfs /dev/loop0 ro\n\
                      26 22 0:5 / /proc rw - proc proc rw\n\
                      27 22 0:30 / /pool rw - zfs tank/pool rw\n\
                      broken line\n";
        let found: Vec<_> = places(mounts).into_iter().map(|(_, place, _)| place).collect();
        assert_eq!(found, ["/", "/pool", "/srv/my files"]);
        assert_eq!(places("22 1 0:40 / / rw - overlay overlay rw").len(), 1);
    }

    #[test]
    fn a_reboot_is_needed_only_for_a_newer_kernel_of_the_same_kind() {
        let all = |v: &[&str]| v.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let new = |running: &str, installed: &[&str]| newer_kernel(running, &all(installed));
        assert_eq!(new("6.8.0-90-generic", &["6.8.0-90-generic", "6.8.0-100-generic"]).unwrap(), "6.8.0-100-generic");
        assert_eq!(new("6.8.0-100-generic", &["6.8.0-90-generic", "6.8.0-100-generic"]), None);
        assert_eq!(new("6.8.0-90-generic", &["6.8.0-90-generic", "6.11.0-1-cloud"]), None);
        assert_eq!(new("6.18.44-other", &["6.8.0-90-generic"]), None);
    }

    #[test]
    fn a_time_zone_is_never_another_file() {
        assert!(zone_file("Europe/Athens").is_some() && zone_file("UTC").is_some());
        for bad in
            ["", "Europe", "../../../etc/passwd", "/etc/passwd", "Europe/../UTC", "zone.tab", "-x", "Europe//Athens"]
        {
            assert!(zone_file(bad).is_none(), "{bad}");
        }
        assert_eq!(zones_in("# x\nGR\t+3758+02343\tEurope/Athens\n"), ["Europe/Athens", "UTC"]);
    }

    #[test]
    fn this_machine_is_readable() {
        let h = health([0.0; 3]);
        assert!(h.memory.total > h.memory.available && h.memory.available > 0 && h.uptime > 0);
        assert!(h.processes.iter().any(|p| p.memory_kb > 0) && h.process_count as usize >= h.processes.len());
        let disks = disks().unwrap();
        assert!(disks.iter().any(|d| d.mount == "/" && d.total >= d.used && d.percent() <= 100), "{disks:?}");
    }
}
