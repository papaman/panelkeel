//! Names, users and places that differ between Linux distributions.
//!
//! They are in `deploy/systems/*.conf`, which the setup scripts read too, so that nothing else
//! needs a case for each system. The files are part of the programs: what they say cannot be
//! changed on a server.

use std::sync::LazyLock;

/// One field for each line of the files, with the name in small letters.
macro_rules! places {
    ($($name:ident)*) => {
        #[derive(Debug)]
        pub struct Places { $(pub $name: &'static str,)* }

        impl Places {
            fn read(text: &'static str) -> Self {
                Self { $($name: value(text, stringify!($name)),)* }
            }
            #[cfg(test)]
            const NAMES: &[&str] = &[$(stringify!($name)),*];
        }
    };
}

places! {
    family
    apache_service apache_user apache_root apache_conf apache_modules apache_logs apache_pid apache_program
    apache_control waf_rules waf_setup
    exim exim_service exim_user exim_root exim_conf exim_spool exim_logs exim_pid exim_tls
    spamd_service spamd_user spamd_options spamd_variable spamd_root
    mariadb_conf mariadb_socket phpmyadmin phpmyadmin_conf nameserver_conf clamd_socket clamd_service
    ftp_folders ssh_service nobody_group authorities
}

const DEBIAN: &str = include_str!("../../../deploy/systems/debian.conf");
const RED_HAT: &str = include_str!("../../../deploy/systems/redhat.conf");

fn value(text: &'static str, name: &str) -> &'static str {
    let key = name.to_uppercase();
    // The test below makes sure that every file has every line.
    text.lines().find_map(|l| l.strip_prefix(&*key)?.strip_prefix('=')).unwrap_or_default()
}

/// Which file fits what `/etc/os-release` says. The same rule is in `deploy/system.sh`.
fn choose(release: &str) -> &'static str {
    let ids = release.lines().filter_map(|l| l.strip_prefix("ID=").or_else(|| l.strip_prefix("ID_LIKE=")));
    let red_hat = ids.flat_map(|v| v.trim_matches(['"', '\'']).split(' ')).any(|id| ["rhel", "fedora"].contains(&id));
    if red_hat { RED_HAT } else { DEBIAN }
}

static HERE: LazyLock<Places> =
    LazyLock::new(|| Places::read(choose(&std::fs::read_to_string("/etc/os-release").unwrap_or_default())));

/// Those of this server.
pub fn here() -> &'static Places {
    &HERE
}

impl Places {
    pub fn is_red_hat(&self) -> bool {
        self.family == "redhat"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_system_has_every_line_once_and_no_other() {
        for text in [DEBIAN, RED_HAT] {
            let lines: Vec<_> = text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
            let mut keys: Vec<_> = lines.iter().map(|l| l.split('=').next().unwrap().to_lowercase()).collect();
            let mut names = Places::NAMES.to_vec();
            keys.sort();
            names.sort();
            assert_eq!(keys, names);
            // The shell reads them as they are.
            let plain = |c: char| c.is_ascii_alphanumeric() || "/_.@-=".contains(c);
            assert!(lines.iter().all(|l| l.chars().all(plain) && !l.ends_with('=')), "{lines:?}");
        }
    }

    #[test]
    fn the_system_says_which() {
        let family = |t: &str| Places::read(choose(t)).family;
        assert_eq!(family("NAME=x\nID=ubuntu\nID_LIKE=debian\n"), "debian");
        assert_eq!(family("ID=debian\n"), "debian");
        assert_eq!(family("ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n"), "redhat");
        assert_eq!(family("ID=fedora\n"), "redhat");
        assert_eq!(family(""), "debian");
    }
}
