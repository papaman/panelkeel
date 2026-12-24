# Mail server settings

What the mail servers accept and refuse, for the whole server. Mailboxes and messages are in [mail](mail.md).

## What works

- **Options** of Exim, Dovecot and the spam filter: TLS version, connections, sizes, checks of incoming mail, lists of spammers in DNS, sending through another server. `panelkeel_mail_server_options`, `panelkeel_set_mail_server_options`, `panelkeel_reset_mail_server_options`, `panelkeel_mail_server_text`. They are our own functions, because the documentation has none for this
- **Checks:** `validate_current_installed_exim_config`, `validate_exim_configuration_syntax` (also for a text that the caller sends), `exim_configuration_check`, `remove_in_progress_exim_config_edit`
- **Blocked mail** by country and by domain: `block_incoming_email_from_*`, `unblock_*`, `list_blocked_incoming_email_*`
- **The spam filter's processes:** `save_spamd_config`, and our own `panelkeel_spam_service`
- `generate_mobileconfig`: settings for iPhones and Macs
- Port 25 of other servers is closed to programs of accounts, with nftables. The setting `smtpmailgidonly` opens it
- Screens "Mail server settings", "Blocked mail" and "Mail routing"

## Files

| File | Purpose |
|---|---|
| `/etc/panelkeel-mail/options.conf`, `dovecot-options.conf` | The options, read by the fixed configurations from `deploy/mail` |
| `/etc/panelkeel-mail/blocked-hosts`, `trusted-hosts`, `blocked-domains`, `blocked-networks/` | Whom Exim refuses, or trusts. Read for every connection |
| `/etc/default/spamd` | Processes of the spam filter. The earlier file is kept as `spamd.before-panel` |
| `/usr/share/GeoIP/GeoIP*.dat` | Countries of addresses, from the package `geoip-database` |
| nftables: table `inet panelkeel_smtp` | Who may connect to port 25 elsewhere |

## Decisions

- **Options, not a free editor.** An editor for Exim's configuration can run programs as root and read all mail, so a mistake there is worse than a missing option. Each option has a type and limits, and there is no text that Exim would interpret.
- **Both servers test a change before they get it.** If one refuses it or does not reload, the old files come back and the answer says why.
- **Countries never block this server itself.** Large mail services send from many countries: the screen says so.
- **`*` in a blocked domain** stands for one or more parts in front. `*.example.com` does not block `example.com`. Undocumented.
- **Port 25 is closed by default.** A hacked website would send past all limits and records, and get the server listed. Programs that sign in elsewhere use ports 587 and 465, which stay open.
- **The password for another server** is written to a file that only Exim reads, and no function shows it.
- The spam filter listens for this server only: `allowedips` other than 127.0.0.1 are refused, and so is another `pidfile`.

## Limits

- **Limits of an account** (`accounts` in `/etc/panelkeel-mail`): above `perhour` a message is accepted with `control = queue` and goes out with the next look at the queue, above `most` it is refused. `paused` comes from `crates/broker/src/delivery/senders.rs`, which reads the log every ten minutes (`PANELKEEL_SENDERS_SECONDS`).

- `validate_exim_configuration_syntax` refuses `section`: our configuration has no such sections.
- Profiles from `generate_mobileconfig` are not signed, so the phone shows a warning. They always use encryption, whatever `use_ssl` says, and contain no password.
- Countries are as old as the package `geoip-database`.
- Not built: an editor for Exim's text, changing the mailbox format (it is always Maildir), rewriting senders (SRS).

## Tests

`tests/mailserver.sh` changes real servers, asks them as a stranger from other countries, breaks files on purpose, and attacks them from an account. The firewall and restarts are tested in a copy of the machine with systemd.
