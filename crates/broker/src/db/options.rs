//! The database server's settings that an administrator may change, and advice about them.

use super::{Fault, failed};
use crate::sites::Changes;
use crate::system::run;
use crate::{Inner, reject, system};
use panelkeel_proto::Failure;
use panelkeel_proto::db::{Advice, CurrentSetting, Reply, Setting};
use std::collections::BTreeMap;
use std::path::Path;

/// Settings for size and speed, and the address to listen on. Others can load
/// programs, open files or undo what separates the accounts, so this stays a
/// list of what is allowed.
const ALLOWED: &[&str] = &[
    "bind-address",
    "character-set-server",
    "collation-server",
    "connect_timeout",
    "event_scheduler",
    "innodb_buffer_pool_size",
    "innodb_flush_log_at_trx_commit",
    "innodb_log_buffer_size",
    "innodb_log_file_size",
    "innodb_sort_buffer_size",
    "interactive_timeout",
    "join_buffer_size",
    "key_buffer_size",
    "long_query_time",
    "max_allowed_packet",
    "max_connections",
    "max_heap_table_size",
    "max_user_connections",
    "net_read_timeout",
    "net_write_timeout",
    "performance_schema",
    "query_cache_limit",
    "query_cache_size",
    "query_cache_type",
    "read_buffer_size",
    "read_rnd_buffer_size",
    "slow_query_log",
    "sort_buffer_size",
    "sql_mode",
    "table_definition_cache",
    "table_open_cache",
    "thread_cache_size",
    "tmp_table_size",
    "wait_timeout",
];

/// The server itself takes “many” as a number that ends with an M.
const WORDS: &[&str] = &[
    "bind-address",
    "character-set-server",
    "collation-server",
    "event_scheduler",
    "performance_schema",
    "query_cache_type",
    "slow_query_log",
    "sql_mode",
];

fn fits(name: &str, value: &str) -> bool {
    if WORDS.contains(&name) {
        return (1..=200).contains(&value.len())
            && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._,:*-".contains(&b));
    }
    let number = value.strip_suffix(['K', 'M', 'G', 'k', 'm', 'g']).unwrap_or(value);
    number.len() <= 20 && number.starts_with(|c: char| c.is_ascii_digit()) && number.parse::<f64>().is_ok()
}

/// The server treats a dash and an underscore in a name as the same.
fn known(name: &str) -> Option<&'static str> {
    let plain = |n: &str| n.to_ascii_lowercase().replace('-', "_");
    ALLOWED.iter().find(|a| plain(a) == plain(name)).copied()
}

impl<S: system::System> Inner<S> {
    pub(super) fn change_settings(&mut self, changes: Vec<Setting>) -> Result<Reply, Failure> {
        if changes.is_empty() {
            return reject("Give at least one setting.");
        }
        let before = self.db().settings.clone();
        let mut after = before.clone();
        for c in changes {
            if !["mysqld", "mariadb", "mariadbd", "server"].contains(&c.section.as_str()) {
                return reject("Only settings of the server can be changed: use the section “mysqld”.");
            }
            let Some(name) = known(&c.name) else {
                return reject(format!("The setting “{}” cannot be changed here.", c.name.escape_debug()));
            };
            match c.value {
                _ if c.remove => {
                    after.remove(name);
                }
                Some(v) if fits(name, &v) => {
                    after.insert(name.into(), v);
                }
                _ => return reject(format!("The value of “{name}” is missing or not valid.")),
            }
        }
        let in_use = self.system.db_settings(&after).map_err(failed("use the settings"))?;
        if let Err(e) = self.save_db(|s| s.settings = after) {
            super::undo("the settings", self.system.db_settings(&before).map(|_| ()));
            return Err(crate::internal("save the settings")(e));
        }
        Ok(Reply::SettingsChanged { in_use })
    }
}

/// After the file with the panel's own settings, so that these win.
fn path() -> String {
    std::env::var("PANELKEEL_DB_SETTINGS")
        .unwrap_or_else(|_| format!("{}/95-panelkeel-changed.cnf", panelkeel_places::here().mariadb_conf))
}

/// The test reads the file alone: it finds unknown names and values of the wrong kind.
pub(super) fn write(
    settings: &BTreeMap<String, String>,
    answers: impl Fn() -> Result<(), Fault>,
) -> Result<bool, Fault> {
    let path = path();
    let mut text =
        String::from("# Written by the panel, from update_sql_config. Changes here are overwritten.\n[mariadbd]\n");
    for (name, value) in settings {
        text += &format!("{name} = {value}\n");
    }
    let mut changes = Changes::default();
    let mut restarted = false;
    let restart = || -> Result<bool, Fault> {
        if !Path::new("/run/systemd/system").exists() {
            return Ok(false);
        }
        run("systemctl", ["restart", "mariadb"], None)?;
        answers().map(|()| true)
    };
    let test = format!("--defaults-file={path}");
    let result = changes.set(Path::new(&path), Some(&text)).map_err(Fault::from).and_then(|changed| {
        if !changed {
            return Ok(true);
        }
        run("mariadbd", [test.as_str(), "--user=mysql", "--verbose", "--help"], None).map_err(|e| {
            let why = e.to_string();
            let line = why.lines().find(|l| l.contains("[ERROR]")).and_then(|l| l.split_once("[ERROR] "));
            Fault::Say(format!("The database server does not accept these settings. {}", line.map_or("", |(_, t)| t)))
        })?;
        restarted = true;
        restart()
    });
    if result.is_err() {
        changes.undo();
        if restarted && let Err(e) = restart() {
            panelkeel_log::error!("the database server does not start with its old settings either: {}", e.into_io());
        }
    }
    result
}

/// A setting that this version of the server does not have is left out.
pub(super) fn current(status: &BTreeMap<String, String>, changed: &BTreeMap<String, String>) -> Vec<CurrentSetting> {
    let value = |name: &str| status.get(&name.replace('-', "_")).cloned();
    let one = |name: &&str| {
        Some(CurrentSetting { name: (*name).into(), value: value(name)?, changed: changed.contains_key(*name) })
    };
    ALLOWED.iter().filter_map(one).collect()
}

/// Three rules that can be explained. Undocumented: which advice there is.
pub(super) fn advice(status: &BTreeMap<String, String>) -> Vec<Advice> {
    let get = |n: &str| status.get(n).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let mut out = vec![];
    let mut add = |name: &str, value: String, reason: String| {
        out.push(Advice { name: name.into(), value, reason });
    };
    let (memory, data, pool) = (get("memory"), get("data"), get("innodb_buffer_pool_size"));
    // A quarter, because this server also runs websites and mail.
    let wanted = data.next_power_of_two().min(memory / 4) >> 20;
    if data > pool && wanted > (pool >> 20) {
        add(
            "innodb_buffer_pool_size",
            format!("{wanted}M"),
            format!("The databases have {} MB, but only {} MB of them fit into memory.", data >> 20, pool >> 20),
        );
    }
    let (used, most) = (get("max_used_connections"), get("max_connections"));
    if most > 0 && used * 10 >= most * 9 {
        add(
            "max_connections",
            (most * 3 / 2).to_string(),
            format!("Up to {used} of {most} possible connections were open at once."),
        );
    }
    let (disk, all) = (get("created_tmp_disk_tables"), get("created_tmp_tables"));
    let size = get("tmp_table_size").min(get("max_heap_table_size"));
    if all > 1000 && disk * 4 > all && size < 128 << 20 {
        for name in ["tmp_table_size", "max_heap_table_size"] {
            add(
                name,
                format!("{}M", (size >> 20).max(16) * 2),
                format!("{disk} of {all} temporary tables did not fit into memory."),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advice_has_a_reason_and_stays_within_the_memory() {
        let gb = 1u64 << 30;
        let status =
            |all: &[(&str, u64)]| all.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<BTreeMap<_, _>>();
        let small = status(&[("memory", 4 * gb), ("data", 10 * gb), ("innodb_buffer_pool_size", 128 << 20)]);
        assert_eq!(advice(&small)[0].value, "1024M");
        assert!(
            advice(&status(&[("memory", 4 * gb), ("data", 1 << 20), ("innodb_buffer_pool_size", 128 << 20)]))
                .is_empty()
        );
        assert_eq!(advice(&status(&[("max_connections", 100), ("max_used_connections", 95)]))[0].value, "150");
        assert!(advice(&status(&[])).is_empty());
    }

    #[test]
    fn numbers_are_numbers() {
        assert!(fits("max_connections", "151") && fits("long_query_time", "0.5") && fits("key_buffer_size", "64M"));
        assert!(fits("sql_mode", "STRICT_TRANS_TABLES,ANSI") && fits("bind-address", "::"));
        for bad in ["many", "", "M", "1 000", "1\nplugin-load=x", "inf", "-1"] {
            assert!(!fits("max_connections", bad), "{bad}");
        }
        assert!(!fits("sql_mode", "") && !fits("sql_mode", "x\nplugin-load=y"));
    }

    #[test]
    fn names_are_known_in_both_spellings() {
        assert_eq!(known("bind_address"), Some("bind-address"));
        assert_eq!(known("MAX-connections"), Some("max_connections"));
        for bad in
            ["plugin-load", "init_file", "symbolic-links", "secure_file_priv", "datadir", "loose_max_connections"]
        {
            assert_eq!(known(bad), None, "{bad}");
        }
    }
}
