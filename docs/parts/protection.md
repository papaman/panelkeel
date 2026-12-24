# Protection

What keeps spam, viruses and attackers out, beyond [sign-ins and shells](security.md): greylisting, a quarantine for unknown senders, a virus scanner, rules of other providers for the web application firewall, advice, and settings that leave less to attack.

## What works

| Protection | Who decides | Default |
|---|---|---|
| Greylisting: mail from unknown servers has to try again | the administrator; each customer can turn it off for a domain (feature `greylist`) | off, because it delays mail |
| Mail from unknown senders waits until they confirm that they wrote it | each customer for a mailbox (feature `boxtrapper`) | off |
| Virus scanner for incoming mail | the administrator | on, if ClamAV is there |
| Virus scanner for a customer's files | each customer (feature `clamavconnector_scan`), in the places that the administrator allows | everything |
| Sets of rules from other providers | the administrator | only the OWASP rules |
| Networks from which root may sign in | the administrator | everywhere |
| SSH only with keys, compilers for chosen accounts only, traceroute for root only, limits for shells | the administrator | off |
| Who may reach which port | the administrator | no rules |

- API 1: 15 functions `*cpgreylist*`, the `modsec_*` functions about vendors and `modsec_report_rule`, `fetch_security_advice`, `allow_all_whm_root_access`, `restrict_whm_root_access`, `get_countries_with_known_ip_ranges`.
- UAPI: `cPGreyList`, `ClamScanner`, `BoxTrapper`. API 2: `BoxTrapper::accountmanagelist`.
- Ours, because the documentation has only screens for them; they may change: `panelkeel_virus_settings`, `panelkeel_set_virus_settings`, `panelkeel_set_scan_paths`, `panelkeel_hardening`, `panelkeel_set_hardening`, `panelkeel_set_administrator`, `panelkeel_port_rules`, `panelkeel_set_port_rules`, and `PanelKeelViruses` in UAPI.

All of it has [screens](screens.md).

## Greylisting

Exim asks `panelkeel-greylist` about every recipient of a domain that takes part. It remembers the sending network (a /24, or a /64 of IPv6), the sender and the recipient. Unknown ones are told to try again; after 5 minutes they come in, and for three days they do not wait again. All times are settings.

- **Never waits:** mail from people who sign in, from trusted addresses, from trusted providers, and from servers that the sender's domain names in its SPF record (can be turned off).
- **If the program does not answer in time, the mail comes in.** Spam is better than lost mail.
- **Large providers** send from too many addresses to try again from the same one. Their public SPF records are read once a day. **The list of 14 providers and their domains is from our own knowledge, not from a source.** If a record cannot be read, the last addresses stay.
- What it remembers is on disk every 30 seconds, and lost if the server fails in between: then some mail waits twice.

## Unknown senders

Exim hands a message for such a mailbox to `panelkeel-verify`, which runs as the account and never as root. Known senders pass at once. For the others the message waits in the account's own files, and the sender gets a question. An answer, or a decision on the screen, delivers it.

- **Order of the lists:** ignore, allow, block. A rule is `from`, `to` or `subject` and a regular expression without look-around, so that no rule can take endless time. Up to 5000 rules for a mailbox.
- **No questions** to programs, lists, empty senders and mail with a spam score of 5 or more, and at most one a day for each sender and 200 a day for each mailbox. Otherwise the server would send mail to people whose address was forged. Such mail waits all the same.
- **The questions leave with an empty envelope sender**, so that they cannot start a loop.
- **People who get mail from the mailbox are known from then on** (can be turned off). For this the message has to go out over this server.
- Mail with a spam score below the setting does not wait. The default is -2.5.
- At most 5000 messages wait in a mailbox. More stay in the queue of the mail server, which tries again.
- If the program fails, mail stays with Exim, which tries again. If it is gone, mail comes in at once. It stays when the panel is removed and accounts are not.
- Turning it off leaves what already waits. Removing the mailbox removes it too.
- Copies for other addresses are for mail from allowed senders only.
- An answer of the API names every message that a decision was about. Where the documentation gives no form for something, the code says "undocumented".

## Virus scanner

`deploy/setup/62-viruses.sh` installs ClamAV only on a server with about 3 GB of memory or more, because the signatures take about 1.5 GB. `sh /usr/share/panelkeel/deploy/setup/62-viruses.sh force` installs it anyway.

- **A program that has become the customer reads the files** and sends their contents. Neither root nor the scanner opens anything in a home folder by its name.
- **Scans take turns**, a few seconds each, so that they use one processor at most and go on after a restart.
- **Files over 25 MB are not scanned.** The result says how many. At most 1000 finds are kept for each scan.
- Quarantine is `~/.panelkeel/quarantine`, where no web server reaches. Only files that the last scan named can be moved or deleted this way.
- **If the scanner does not answer, mail comes in**, and Exim's log says so.
- **The scanner is not in Exim's group**, as is usual, because it could then read all mail and the keys that sign it. It may read only the folder with the message that is being judged.
- Every account may ask the scanner, but not stop it. Older versions of ClamAV cannot forbid that; the setup turns off what the installed one allows to, and where stopping cannot be turned off (AlmaLinux and Rocky Linux), systemd starts the scanner again after 5 seconds. A customer there can repeat it, and nothing can be scanned in the gaps.

## Rules of other providers

A provider publishes a description (`meta_NAME.yaml`) with the address of an archive and its checksum. The administrator gives its address, sees what it is, and adds it.

- **Only HTTPS**, also for the archive. `panelkeel-watch` fetches both without rights; the broker checks sizes, names and the checksum, and unpacks into a new folder.
- **Rules that run programs, read other files or load Lua are refused**, as for the administrator's own, because Apache reads them as root. A provider that needs them cannot be used.
- Apache tests the whole configuration before a set or an update is used. If it refuses, the old version stays.
- **Updates are on for a new set** and looked for once a day (the default is undocumented).
- The OWASP rules come from the distribution's package. They can be turned off, not removed.
- `modsec_report_rule` sends to the provider only with `send=1`; otherwise it returns what it would send.

## Settings of the server

- **Networks for root** count for signing in with a password. API tokens have limits of their own, and open sessions stay open (undocumented). A refused address gets the same answer as a wrong password. A list without the caller's own address is refused.
- **Compilers** belong to the group `panelkeel-compilers`, with `dpkg-statoverride`, so that updates of the system keep it. Some packages of Node.js and Python need a compiler when they are installed.
- **Limits for shells**: 200 processes, 4096 open files, no core files, for sign-ins over SSH and cron jobs. Processes of the account's website count too.
- **Ports**: an own nftables table before all others, for new connections only. The first rule that fits decides, and without one nothing changes. Rules that would close the panel or SSH for the caller are refused.
- `panelkeel-rescue` on the console removes the networks for root and all port rules.
- Removing the panel without accounts takes all of these settings back, except who can become root.
- A change of several settings is undone as a whole if one of them fails.

## Advice

13 checks of what the server is set to now, each with what to do. It does not look into customers' files, and does not look for outdated websites. Texts and module names are our own.

## What does not work

- `get_countries_with_known_ip_ranges` answers with an empty list, because there is no database of countries here. Rules by country are refused.
- Security questions at sign-in: not built. [Two-factor sign-in](security.md) protects better.
- `~user` addresses of websites are always off here, so there is no switch.
- The settings for greylisting and scans are not in an account's [backup](backup.md).
- **Never tested: the systemd units, the first download of real signatures, real providers of rules, and mail from real large providers.** The test uses signatures and a provider of its own.

## Files

| File | Purpose |
|---|---|
| `/etc/panelkeel/greylist.json` | Settings and trusted addresses for `panelkeel-greylist` |
| `/run/panelkeel-greylist.sock` | Only Exim and root can ask |
| `/var/lib/panelkeel-greylist` | What it remembers |
| `/etc/panelkeel-mail/greylist`, `/etc/panelkeel-mail/viruses` | For Exim: which domains take part, whether mail is scanned |
| `/etc/panelkeel-mail/verify` | For Exim: which mailboxes let unknown mail wait |
| `~/etc/DOMAIN/MAILBOX/boxtrapper`, `~/etc/boxtrapper` for the main mailbox | Settings, lists, texts, waiting messages and logs of a mailbox. They are in the account's backup |
| `/etc/clamav/clamd.conf` | The old one is beside it as `clamd.conf.before-panel` |
| `/etc/ssh/sshd_config.d/01-panelkeel-passwords.conf` | SSH only with keys |
| `/etc/security/limits.d/90-panelkeel.conf` | Limits for shells |
| nftables table `inet panelkeel_access` | Rules for ports. No other rule is touched |
| `~/.clamavconnector.disinfection.log` | What a scan did with the customer's files |

Proof: `sudo PANELKEEL_E2E=1 tests/protection.sh`, on a machine without systemd. It sends mail from other addresses to a real Exim, scans with a real ClamAV, asks real websites, and attacks each part from another account. `tests/waiting.sh` does the same for unknown senders.
