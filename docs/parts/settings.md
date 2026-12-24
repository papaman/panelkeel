# Settings of the whole server

Named values that change how the panel works, with the names that other tools already know.

## What works

`get_tweaksetting` and `set_tweaksetting`. The state file keeps only values that differ from the documented default. Only root, or a token with every privilege, can read or change them.

| Setting | Read by | Meaning |
|---|---|---|
| `allowparkhostnamedomainsubdomains` | domains | Customers may add names below the server's own name |
| `api_shell` | features | Resellers with the feature `api_shell` may try API functions in the browser |
| `create_account_spf`, `create_account_dkim`, `create_account_dmarc` | mail | Records that a new account gets. DMARC needs both of the others |
| `emailarchive` | mail | Whether customers may keep copies of all mail |
| `exim_retention_days` | delivery | How many days back delivery reports go, 10 at most |
| `smtpmailgidonly` | mailserver | Only the mail server may connect to port 25 elsewhere |
| `chkservd_check_interval`, `tcp_check_failure_threshold`, `skip_chkservd_recovery_notify` | server | How often services are checked, when a silent one is restarted, whether its return is reported |
| `skipdiskusage`, `system_diskusage_warn_percent`, `system_diskusage_critical_percent` | server | Messages about full disks |
| `skipoomcheck` | server | Messages about full memory |
| `ADDR6` (module `Basic`) | ipv6 | The IPv6 address that accounts can share. Must be on this server; accounts that use it follow a change |
| `ipv6_listen` | ipv6 | The panel's own ports answer over IPv6 too. Restarts the web service |
| `CONTACTEMAIL` (module `Basic`) | server | Who gets the messages |
| `allowresellershostnamedomainsubdomains` | domains | The same for accounts that resellers create |
| `allowparkonothers`, `allowwhmparkonothers` | domains | Names below another account's domain, for customers and for everybody else. The domain itself stays with its account |
| `blockcommondomains` | domains | Customers cannot add well-known domains: our own list, and one name in each line of `/var/cpanel/commondomains` |
| `publichtmlsubsonly` | domains | Folders of new websites are in `public_html`. One chosen elsewhere is moved there, as documented; the answer shows where. Restored accounts keep their folders |
| `default_pkg_quota`, `default_pkg_bwlimit`, `default_pkg_max_emailacct_quota` | resellers | Limits of a new package when a caller who may not give unlimited ones names none |
| `skipdiskcheck`, `emailusers_diskusage_{warn,critical,full}_percent`, `…_contact_admin` | personal | When customers hear about their disk space, and whether their reseller or the administrator does too |
| `emailusersbandwidthexceed`, `…70` to `…99` | personal | The same for traffic. The end of the traffic is always reported |
| `skipbwlimitcheck` | stats | No website stops because of its traffic |
| `default_archive-logs`, `default_remove-old-archived-logs`, `web_log_retention_days` | stats | Saved visitor logs of accounts that chose nothing |
| `anonymize_ips_in_rotated_logs` | stats | Hides the end of the addresses in saved logs |
| `maxemailsperhour` | mail | The most that any account sends. The smaller of this and the package's limit counts |
| `email_send_limits_defer_cutoff` | mail | Mail above the hourly limit waits in the queue up to this percentage, then it is refused |
| `email_send_limits_max_defer_fail_percentage`, `email_send_limits_min_defer_fail_to_trigger_protection` | delivery | An account pauses while this share of its last hour's mail failed or waits. The package's `MAX_DEFER_FAIL_PERCENTAGE` works the same way |
| `email_outbound_spam_detect_enable`, `…_threshold`, `…_action` | delivery | Who writes to more different addresses in an hour: a message, and mail that waits or is refused until somebody allows it again |
| `emailsperdaynotify` | delivery | A message when an account has more recipients in a day |
| `defaultmailaction` | mail | Mail for unknown addresses of new accounts and new domains |
| `email_account_quota_default_selected`, `email_account_quota_userdefined_default_value` | mail | Size of a mailbox when the caller names none |
| `skipspamassassin`, `skipspambox`, `skipmailman`, `skipboxtrapper`, `skiproundcube` | mail | Switch off the spam filter, the spam folder, mailing lists, the quarantine for unknown senders, webmail. What accounts chose is kept |
| `exim-retrytime` | mailserver | Minutes until the next try, from 5 to 120 |
| `cookieipvalidation` | session | `strict`: a session stays with its address. `loose`: with its /24 or, undocumented, /48. `disabled` |
| `account_login_access` | session | Who opens an account without its password: `owner_root`, `owner` or `user` (nobody) |
| `log_successful_logins`, `allow_login_autocomplete`, `logout_redirect_url` | session | A line in the panel's log; what browsers fill in; the page after signing out |
| `file_upload_max_bytes` | web | Largest upload, in **megabytes**, as documented |
| `empty_trash_days` | files | Empties the file managers' trash once a day, as each account's user |
| `force_short_prefix` | db | New databases and users get a prefix of 8 letters |
| `modsec_keep_hits` | security | Days that the firewall's log is shown. The log itself goes with the web server's |
| `notify_expiring_certificates`, `allowcpsslinstall` | ssl | Messages about the end of a certificate; whether customers install any |
| `ionice_cpbackup`, `ionice_userbackup` | backup | The place of backups in the queue for the disk |
| `skipnotifyacctbackupfailure` | backup | No message when a backup has errors |

**Fixed.** 32 more names describe what this server always does, such as `mailserver` (`dovecot`) or `requiressl` (`1`). They can be read, and set to the value they have; another one is refused with the reason. **Without a sense here.** About 75 are refused with the reason, for example because the panel does not run on PHP. Both lists are in `crates/broker/src/settings/others.rs`.

The administrator changes them on the screen "Server settings". It takes the list from our own function `panelkeel_settings`.

## What does not

- **Every other name is refused**, also the documented ones that are not built yet, such as `loadthreshold`, `cycle_hours` or `copy_default_error_documents`. A caller must not believe that a setting had an effect when nothing reads it.
- No file with the values for other programs.
- The hourly limit counts per account, not per domain. The checks of who sends too much read the mail log every ten minutes, so they come up to ten minutes late. After a restart of the panel a sender can be reported a second time.
- `create_account_*` decide for new accounts. If `createacct` asks for a record that the setting turns off, its answer says that it was not applied.

## Add a setting

In the part that reads it:

1. A constant with the documented name, its type and its documented default, and a list: `pub const SETTINGS: &[Key] = &[…]`. Name the list once in `tables` in `crates/broker/src/settings.rs`.
2. Read it with `state.settings.flag(&KEY)`, `number`, `decimal` or `text`.
3. If a file or a service depends on it, add a line to `changed` in the same file. If that fails, the old value comes back.
4. Add a row to the table above, a text under `settings` in `crates/web/ui/text/en.json`, and a test that shows its effect.

`tests/settings.sh` proves on a real machine what the mail server, the web service and the files do with them, and that customers and resellers cannot change any.

## Decisions

- **One table made of the parts' own lists**, so that each part keeps its settings beside the code that reads them, and nobody can set what nothing reads.
- **The defaults are the documented ones**, also where the panel did something else before: saved visitor logs are on, and customers hear about their traffic at 80 % and at the end only.
- **Checked when it is set, not when it is read.** A value that another version of the panel wrote and that does not fit counts as the default.
