# Commands and scripts

What can be done from the server's command line. Everything goes through the same functions as over HTTPS, so rules and logs are the same.

## Commands

| Command | Who | What |
|---|---|---|
| `whmapi1 FUNCTION [key=value …]` | root | API 1 |
| `uapi [--user=NAME] MODULE FUNCTION [key=value …]` | root for any account, a customer for their own | UAPI |
| `cpapi2 [--user=NAME] MODULE FUNCTION [key=value …]` | the same | The older API 2 |
| `panelkeel-log` | root | [The log](log.md) |

`--output=yaml|json|jsonpretty` for all three. `uapi` and `cpapi2` also take parameters as JSON on standard input (`--input=json`), which keeps passwords out of the process list.

## API 2

247 of the 343 documented functions, for tools that still call them. Most call the UAPI function for the same thing and change only the form of the answer. `api2_filter`, `api2_sort`, `api2_paginate` and `api2_columns` work.

| Subject | Modules |
|---|---|
| Mail | `Email` (58 of 60), `EmailTrack`, `BoxTrapper`, `SPFUI` (6 of 10), `WebmailApps` |
| Databases | `MysqlFE`, `Postgres`, `DBmap` |
| Domains and DNS | `SubDomain`, `AddonDomain`, `Park`, `DomainLookup`, `ZoneEdit` (8 of 9), `DnsLookup`, `Net/dnszone` |
| Certificates and keys | `SSL`, `SSLInfo`, `SSH` (7 of 8), `Gpg` |
| Files | `Fileman` (14 of 17), `Ftp`, `WebDisk`, `Htaccess`, `Mime`, `DiskUsage`, `Encoding`, `FSTest`, `HttpUtils`, `UserHttpUtils`, `Backups` |
| Account and settings | `CustInfo`, `Passwd`, `PasswdStrength`, `Locale`, `SetLang`, `NVData`, `PHPINI`, `Cron`, `DenyIp`, `Themes`, `Resellers`, `Contactus/isenabled`, `News`, `Rand` |
| Figures | `Stats` (9 of 10), `StatsBar/stat` |

Not built:

| Functions | Why |
|---|---|
| `Branding` (25), `UI` (5), `CSVImport` (9), `Fileman/getdiractions`, `getfileactions`, `SPFUI/count_settings`, `entries_complete`, `list_settings`, `load_current_values`, `StatsBar` (3) | They draw or remember the state of old screens |
| `RoR` (13), `LangMods` (14), `LVEInfo` | The software behind them is not here |
| `SourceIPCheck` (8), `ForcePassword` (2) | Security questions do not exist here; an administrator asks for a new password with API 1 |
| `Fileman/uploadfiles` | The web service takes files only at UAPI's `Fileman/upload_files` |
| `Stats/listrawlogs` | It lists addresses for downloads that do not exist here. `LogManager/list_archives` has the archives |
| `Email/tracefilter`, `clearpopcache` | The first is not given the message to try; the second has no cache to clear |
| `Contactus/sendcontact` | There is no contact form. `isenabled` says so |
| `ZoneEdit/get_zone_record`, `DiskCounter`, `Net/traceroute`, `SSH/converttoppk`, `LeechProtect/setup`, `ImageManager/thumbnail` | Outdated, not described well enough, or a program that the server does not have |

`DiskUsage/buildcache` and `clearcache` say that nothing was done: the figures are always read fresh.

## Scripts

For root only, at the documented places in `/usr/local/cpanel/scripts` (also `/scripts`) and `/usr/local/cpanel/bin`. Each has `--help`, ends with 0 on success and with 1 on failure.

| Script | Not as documented |
|---|---|
| `scripts/wwwacct` | An address of its own is refused. Name servers of the registrar, and switching off the spam filter or folder, have no effect; the script says so |
| `scripts/suspendacct` | `--leave-ftp-accts-enabled` is refused |
| `scripts/unsuspendacct`, `scripts/removeacct` | |
| `scripts/modify_accounts`, `scripts/modify_packages` | The theme is saved and shown, but there is only one look |
| `scripts/enable_spf_dkim_globally`, `bin/spf_installer`, `bin/swapip` | |
| `scripts/update_existing_mail_quotas_for_account` | |
| `bin/autossl_check` | Returns when the check has started |
| `scripts/restartsrv_SERVICE`, 30 names | `--stop` is refused, because the panel would start the service again. `--graceful` and `--reload` restart in full and say so |
| `bin/backup` | `--allow-override` is refused |
| `bin/backup_restore_manager` | `give_ip=1` is refused. `list` shows what waits and what is in work |
| `scripts/transfer_accounts_as_root`, `scripts/transfer_account_as_user` | Over HTTPS only, so `--sshkey` is refused. The other server must run this panel. An unknown certificate needs `--session=tls_fingerprint=…` |
| `bin/view_transfer` | |
| `scripts/mass_change_php_setting`, `scripts/show_php_settings` | |
| `scripts/php_fpm_config` | `--convert_all` does nothing: every website uses PHP-FPM |
| `scripts/rebuildhttpdconf` | Loads the files at once. `--preview` and `--nolock` are refused |
| `bin/rebuild_phpconf` | Handlers, `--no-restart` and `--no-users` are refused |
| `scripts/manage_greylisting` | `--init`, `--reset`, `--export_to` and `--update_common_mail_providers` are refused |
| `scripts/modsec_vendor` | |
| `scripts/cleandns` | |

`pkgacct`, `restorepkg` and `backup` are described in [backups](backup.md), `hook` and the scripts for plugins in [hooks](hooks.md) and [plugins](plugins.md). The commands `whmapi1`, `uapi` and `cpapi2` are also in `/usr/local/cpanel/bin`.

Documented scripts that are left out:

| Scripts | Why |
|---|---|
| `upcp`, `upcp-running`, `update-packages`, `check_cpanel_pkgs`, `check_plugin_pkgs`, `find_and_fix_rpm_issues`, `find_outdated_services`, `ea4_fresh_install` | Updates: a part of their own. Packages come from the operating system |
| `dnssec-cluster-keys`, `sync_child_accounts`, `balance_linked_node_quotas`, `copy_user_mail_as_…`, `remote_log_transfer` | For several servers that work as one |
| `manage_mysql_profiles`, `auto-adjust-mysql-limits`, `build_mysql_conf`, `check_users_my_cnf`, `securemysql` | Database servers: a part of their own |
| `dbmaptool`, `rebuild_dbmap`, `dbstoregrants` | The panel keeps the owners of databases itself; taking over a foreign database needs a function first |
| `servicedomains` | There are no addresses such as mail.example.com for the panel's services |
| `convert_accesshash_to_token` | There are no access hashes, only tokens |
| `convert_mdbox_to_maildir`, `convert_maildir_to_mdbox`, `remove_dovecot_index_files`, `rescan_user_dovecot_fts`, `install_dovecot_fts` and others for mailboxes | One format, and no search index of its own |
| `setupftpserver`, `setupmailserver` | One server each, chosen at the installation. `configureservice` switches it |
| `set-tls-settings` | The mail servers share one setting, the oldest TLS version: `panelkeel_set_mail_server_options` |
| `fix_dns_zone_ttls` | The panel writes every record with a valid time. `panelkeel_set_zone_ttl` changes it |
| `setup_greylist_db`, `build_maxemails_config`, `backups_clean_metadata_for_missing_backups`, `backups_create_metadata` | Nothing to prepare: settings and lists apply at once |
| `check_security_advice_changes`, `checkallsslcerts`, `log_retention`, `clean_user_php_sessions` | The panel has no function behind them yet |
| `backups_list_user_files` | Needs a search through archives; customers have `Restore/directory_listing` |
| `webapp_cleanup.pl` | Our web applications use other folders, and there is no function to clean them |
| `cpuser_port_authority`, `try-later`, `is_script_stuck`, `secureit`, `securetmp`, `snapshot_prep`, `post_snapshot`, `vps_optimizer` | Tools for the inside of another system |
| `addpop`, `delpop`, `whmlogin`, `updateuserdomains`, `set_hostname`, `setupnameserver`, `maintenance`, `runweblogs` and others | They have no public description. Nothing here guesses what they do |

## Files

| File | Purpose |
|---|---|
| `/usr/libexec/panelkeel/panelkeel-scripts` | All scripts. `--list` prints their places |
| `deploy/setup/90-commands.sh` | Makes the links. A file there that is not a link stays |

## Decisions

- **One program for all scripts**, which goes by the name it is called with. Each script reads its arguments and calls API functions.
- **A wrong argument stops the script before it changes anything.** `wwwacct` depends on the place of each argument, so a shifted value would otherwise become another limit. Unknown options are errors.
- **`wwwacct` takes limits that are left out or empty from the package.** The documentation says “unlimited” for some, which would lift the limits of a package. It creates the account first and changes the limits second. If the second step fails, the script says that the account exists.
- **`wwwacct … -` reads the password from standard input**, because every user can see arguments. Then it is not printed either. Our addition.
- **`suspendacct --force` on a suspended account** opens it for a moment and suspends it again. This is the only way to change the reason.
- **SPF records of customers are not lost.** `enable_spf_dkim_globally` adds this server to a record that exists and keeps its end. The documentation says only that it is updated.
- **`rebuildhttpdconf` and `php_fpm_config --rebuild`** set the PHP version to what it is, which writes the files of the account again, tests them and loads them. Changes by hand are lost.
- **Passwords of other servers** are read from standard input, and refused as arguments. At a terminal they are not shown.
- **`NVData` keeps its values in the account's files**, as anything else that belongs to the customer.
- **`swapip` changes a zone in one step**, or not at all. It counts records. Undocumented.
- **`whmapi1` stays root's.** The original also lets resellers use it. A reseller's website runs as the same user, so a fault in it would open all of the reseller's customers. Resellers use API tokens.

Test: `cargo build --workspace && sudo PANELKEEL_E2E=1 tests/commands.sh`. Needs what `deploy/setup/50-mail.sh` installs, and refuses to run where `/usr/local/cpanel` or `/scripts` exists. The scripts of other parts are tried in `tests/php.sh`, `server.sh`, `protection.sh`, `backup.sh` and `transfer.sh`.
