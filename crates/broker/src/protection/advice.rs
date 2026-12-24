//! Looks at the server's settings, and says what could be safer.

use crate::{Failure, Inner, internal, system};
use panelkeel_proto::protection::{Advice, Level};
use panelkeel_proto::server::NeedsReboot;
use std::time::Duration;

/// Two weeks without new signatures: something is wrong with their download.
const OLD: Duration = Duration::from_secs(14 * 86400);

struct List(Vec<Advice>);

impl List {
    /// One finding: good, or a problem and what to do.
    fn add(&mut self, module: &str, key: &str, good: bool, [yes, no, how]: [&str; 3], otherwise: Level) {
        self.0.push(Advice {
            module: format!("PanelKeel::{module}"),
            key: key.into(),
            level: if good { Level::Good } else { otherwise },
            summary: if good { yes } else { no }.into(),
            suggestion: if good { None } else { Some(how.into()) },
        });
    }
}

pub(super) fn all<S: system::System>(inner: &Inner<S>, reboot: &NeedsReboot) -> Result<Vec<Advice>, Failure> {
    use Level::{Bad, Info, Warn};
    let found = inner.system.hardening().map_err(internal("read the settings"))?;
    let state = &inner.store.state;
    let (s, h) = (state.security.facts(), &state.protection.hardening);
    let mut list = List(vec![]);
    if found.ssh {
        list.add(
            "SSH",
            "SSH_password_sign_in",
            !found.ssh_passwords,
            [
                "SSH accepts only keys.",
                "SSH accepts passwords, which can be guessed.",
                "Add an SSH key for root, then turn off password sign-in over SSH.",
            ],
            if found.ssh_root_password { Bad } else { Warn },
        );
    }
    list.add(
        "SignIn",
        "Guard_on",
        s.guard,
        [
            "Addresses that guess passwords are blocked.",
            "Nobody stops guessing of passwords.",
            "Turn on the protection against password guessing.",
        ],
        Bad,
    );
    list.add(
        "SignIn",
        "Root_two_factor",
        s.root_two_factor,
        [
            "Root signs in to this panel with a second factor.",
            "Root signs in to this panel with a password alone.",
            "Set up two-factor sign-in for root.",
        ],
        Warn,
    );
    list.add(
        "SignIn",
        "Root_addresses",
        !h.root_from.is_empty(),
        [
            "Root can sign in to this panel only from chosen addresses.",
            "Root can sign in to this panel from every address.",
            "If you always come from the same networks, allow only those.",
        ],
        Info,
    );
    list.add(
        "Passwords",
        "Minimum_strength",
        s.minimum_strength >= 50,
        [
            "Weak passwords are refused.",
            "Customers can choose weak passwords.",
            "Set the minimum strength of passwords to 65 or more.",
        ],
        Warn,
    );
    let firewall = inner.system.waf_ready();
    list.add(
        "WebFirewall",
        "ModSecurity_on",
        firewall && s.rules,
        [
            "The web application firewall runs with rules.",
            "The web application firewall does not protect the websites.",
            "Install ModSecurity, and turn on a set of rules.",
        ],
        Bad,
    );
    if inner.system.viruses_installed() {
        list.add(
            "ClamAV",
            "ClamAV_running",
            inner.system.viruses_ready(),
            [
                "The virus scanner runs.",
                "The virus scanner is installed, but does not run.",
                &format!("Start the service “{}”, and look at its log.", panelkeel_places::here().clamd_service),
            ],
            Bad,
        );
        list.add(
            "ClamAV",
            "ClamAV_signatures",
            inner.system.signatures_age().is_some_and(|a| a < OLD),
            [
                "The virus scanner knows recent viruses.",
                "The virus scanner's signatures are missing, or older than two weeks.",
                "Look at the service “clamav-freshclam”, which downloads them.",
            ],
            Bad,
        );
    } else {
        list.add(
            "ClamAV",
            "ClamAV_not_installed",
            false,
            ["", "The virus scanner is not installed.", "Install it if the server has at least 3 GB of memory."],
            Info,
        );
    }
    list.add(
        "Shell",
        "Full_shells",
        s.full_shells == 0,
        [
            "Every customer with a shell sees only their own files.",
            "Some customers have a shell that sees the whole server.",
            "Give those accounts the restricted shell.",
        ],
        Warn,
    );
    list.add(
        "Shell",
        "Shell_limits",
        h.limits,
        [
            "Customers' shells have limits.",
            "A customer's shell can start processes until the server stops.",
            "Turn on the limits for shells.",
        ],
        Info,
    );
    list.add(
        "Shell",
        "Compilers",
        h.no_compilers,
        [
            "Customers cannot run compilers.",
            "Customers can run compilers, which attackers use to build their tools.",
            "Turn off compilers for customers who do not need them.",
        ],
        Info,
    );
    list.add(
        "Updates",
        "Restart_needed",
        reboot.kernel.is_none() && reboot.packages.is_empty() && !reboot.other,
        [
            "Every update of the system is in use.",
            "Updates were installed that count only after a restart.",
            "Restart the server at a quiet time.",
        ],
        Warn,
    );
    Ok(list.0)
}
