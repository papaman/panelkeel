//! Dovecot 2.4 has other names than 2.3 for what the panel tells it about a mailbox or a certificate.
//! The rest of the difference is in `deploy/mail/dovecot.conf` and `dovecot-2.4.conf`.

use std::sync::LazyLock;

/// The panel's setup chose the configuration that fits the program. That of 2.4 begins with its version.
static NEW: LazyLock<bool> = LazyLock::new(|| {
    let text = std::fs::read_to_string(crate::mailserver::DOVECOT).unwrap_or_default();
    text.lines().any(|l| l.starts_with("dovecot_config_version"))
});

/// Fields of a mailbox in the file “users”. No bytes mean no limit.
pub(super) fn place_and_quota(folder: &str, bytes: u64) -> String {
    place_and_quota_for(*NEW, folder, bytes)
}

fn place_and_quota_for(new: bool, folder: &str, bytes: u64) -> String {
    if new {
        format!("userdb_mail_driver=maildir userdb_mail_path={folder} userdb_quota_storage_size={bytes}B")
    } else {
        format!("userdb_mail=maildir:{folder} userdb_quota_rule=*:bytes={bytes}")
    }
}

/// Fields that run these rules for each message before the account's own.
pub(super) fn first_rules(file: &str) -> String {
    first_rules_for(*NEW, file)
}

fn first_rules_for(new: bool, file: &str) -> String {
    if new {
        format!(
            " userdb_sieve_script=panel userdb_sieve_script/panel/type=before userdb_sieve_script/panel/path={file}"
        )
    } else {
        format!(" userdb_sieve_before={file}")
    }
}

/// The block for a name with its own certificate, which is in `PLACE.crt` and `PLACE.key`.
pub(super) fn certificate(name: &str, place: &str) -> String {
    certificate_for(*NEW, name, place)
}

fn certificate_for(new: bool, name: &str, place: &str) -> String {
    let [certificate, key] = if new {
        [format!("ssl_server_cert_file = {place}.crt"), format!("ssl_server_key_file = {place}.key")]
    } else {
        [format!("ssl_cert = <{place}.crt"), format!("ssl_key = <{place}.key")]
    };
    format!("local_name {name} {{\n    {certificate}\n    {key}\n}}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_versions_get_their_own_names() {
        assert_eq!(place_and_quota_for(false, "/h/mail", 5), "userdb_mail=maildir:/h/mail userdb_quota_rule=*:bytes=5");
        let new = place_and_quota_for(true, "/h/mail", 5);
        assert_eq!(new, "userdb_mail_driver=maildir userdb_mail_path=/h/mail userdb_quota_storage_size=5B");
        assert_eq!(first_rules_for(false, "/x"), " userdb_sieve_before=/x");
        assert!(first_rules_for(true, "/x").contains("userdb_sieve_script/panel/path=/x"));
        assert!(certificate_for(false, "a.example", "/c/a").contains("    ssl_cert = </c/a.crt\n"));
        assert!(certificate_for(true, "a.example", "/c/a").contains("    ssl_server_key_file = /c/a.key\n"));
    }
}
