# Mail

Exim takes and sends mail, Dovecot stores it and lets people read it, SpamAssassin judges it. Every account has a main mailbox under its own name, and as many mailboxes, forwarders, automatic answers and filters as its package allows.

## What works

- For customers: `Email` (mailboxes, quotas, suspension, forwarders, default address, domain forwarders, automatic answers, filters, spam settings, mail exchangers, manual mail servers, held mail, settings for mail programs), `EmailAuth`, `Mailboxes`, `SpamAssassin`
- For the administrator: `set_manual_mx_redirects`, `unset_manual_mx_redirects`, `updateuserdomains`, `list_pops_for`, `suspend_outgoing_email`, `hold_outgoing_email`, `release_outgoing_email` and their opposites, `fetch_mail_queue`, the main mailbox's forwarders, the DKIM, SPF and DMARC functions, folders and their messages
- Screens for all of it on both ports, except what [screens](screens.md) names
- `browse_mailbox`, the main mailbox's folders and their messages, names and scores of the spam tests, archives
- For the administrator, our own `panelkeel_mail_routing`, `panelkeel_set_mail_routing` and `panelkeel_repair_mail_permissions`
- [Webmail](webmail.md) on port 2096, [delivery reports](delivery.md), [settings of the servers](mailserver.md)
- Ports 25, 465, 587, 143, 993, 110 and 995. Signing in needs encryption, except from the server itself for reading mail
- A new account gets DKIM, SPF and DMARC records in its zone. `createacct` can choose them, and says what it did not apply

If `deploy/setup/50-mail.sh` has not run, reading works, changes are refused, and accounts are made without mail. Accounts that are older than the mail server get a mail record at the broker's next start, but their DNS records only when somebody asks for them.

On a server without IPv6 in the kernel, the setup makes both programs listen on IPv4 only. Otherwise neither would start.

## Files

| File | Purpose |
|---|---|
| `/var/lib/panelkeel/state.json` | The stored truth, including password hashes and DKIM keys |
| `/etc/exim4/exim4.conf`, `/etc/dovecot/dovecot.conf`, `/etc/spamassassin/90-panel.cf` | Fixed settings from `deploy/mail`. They do not change with an account |
| `/etc/userdomains`, `/etc/localdomains`, `/etc/secondarymx` | Whose domain it is, and whether its mail stays here |
| `/etc/valiases/<domain>`, `/etc/vdomainaliases/<domain>`, `/etc/vfilters/<domain>` | Forwarders, forwarded domains, the account's filters |
| `/etc/manualmx` | Domains whose mail goes to another server. `/etc/panelkeel-mail/redirects` names those that the administrator set |
| `/etc/panelkeel-mail` | Limits, mailboxes, sign-ins, answers, mailbox filters, DKIM keys, spam settings, certificate |
| `/var/spool/panelkeel-mail/<account>` | Who already got an automatic answer. Belongs to the account |
| `~/mail`, `~/mail/<domain>/<name>` | Messages, as Maildir. Belong to the account |
| `/etc/panelkeel-mail/archives`, `~/mail/archive/<domain>/<direction>.<day>` | Which domains keep copies, and the copies |

The broker writes all files from the whole record and replaces each at once. If one cannot be written, the others get their old contents back and nothing is saved. Exim reads the files for every message, so it needs no reload.

## Decisions

- **Nothing of one account runs as another or as root.** Programs, filters and answers run as the account; Dovecot's processes too. A link in a mail directory therefore leads only where the account may go anyway.
- **The sender is checked.** Mail from an account needs an envelope sender, `From` and `Sender` that do not belong to another account of this server. Addresses elsewhere are allowed in the header.
- **Filters are text that we write**, never text from the caller, and Exim checks each one before it is saved. They may save only below `~/mail`, and cannot read files, run lookups or write logs.
- **Automatic answers** go out once per sender and interval, never to lists, machines or mail with a spam score of 5 or more.
- **`:fail:` and `:blackhole:`** must be an address's only destination, and not beside a mailbox. A mailbox with forwarders keeps a copy. A forwarded domain replaces only the default address.
- **A suspended account** keeps receiving and forwarding mail, but nobody can sign in or send, and its programs, filters and answers rest.
- **Held mail** stays in Exim's queue. Releasing lets a message go only if nothing else holds it, at the next run of the queue: every five minutes. Removing an account deletes its waiting mail.
- **DKIM** signs only after the record is in the zone. SPF defaults to `v=spf1 +a +mx +ip4:ADDRESS ~all`, DMARC to `v=DMARC1; p=none;`.
- **Filters are tried as system filters** (`exim4 -bF`) before they are stored. The other test knows no "refuse", so such filters could not be stored until December 2026.
- **SpamAssassin does not learn**, because one account's mail would decide about another's. Changing the account's score clears the scores of its mailboxes.
- **Public DNS decides about mail that begins here.** Nobody checks that a customer owns a domain, so whoever added `gmail.com` would get what the others write to it. Mail from accounts, their programs and forwarders between accounts therefore goes to the domain's public mail server if that is another machine, whatever the routing says, and counts as mail to outside. It stays here if the public server is this one, or if the domain has none. If DNS fails, it waits. Mail from strangers always stays here, or adding a domain would open a relay. **During a move to this server, mail from here goes to the old host until DNS changes.** The same holds if a filter service stands in front of the domain. An account's own IP address behind NAT is not recognised, only the shared one.
- **All mail for a domain can go to another server** (`set_manual_mx_redirects`), whatever its DNS says. The administrator can choose this for any domain, also with a server inside the network, and that ends what the owner chose. A customer can choose it for own domains whose mail comes here, and only with a server that has a public address; this is checked again at each delivery. Public DNS still decides first about mail that begins here (see above), so nobody can take the mail for `gmail.com`. The domain's mailboxes, forwarders and spam filter then see nothing, and the other server may refuse addresses that this one accepted. A name that does not answer makes mail wait.
- **`updateuserdomains`** writes all files of the mail servers again, because they are made from one record.
- **Mail follows the domains.** Aliases and addon domains get the same records as the main domain. Subdomains can have mail too, but records only on request, because they would fill the zone above them. When a domain is removed, its mailboxes and settings go, but the messages stay in `~/mail`. If the mail server cannot follow a change of domains, the change stays and the answer says so.
- **Archives** (`set_archiving_configuration`) hold one copy of each message for each domain and direction, made before any filter. The account itself writes and deletes them, so a link in the way leads nowhere new. 0 days or fewer keep them for ever, which is undocumented; an empty value ends it and leaves what is there. If a copy cannot be written, the message arrives anyway and the copy waits. Mail programs that sign in with the account's own name find them below `archive`, not in the list of folders until they ask. The setting `emailarchive` switches all of it off.
- **Repairing permissions** works as the account: directories 0700, files 0600, no links. Files of somebody else are counted and left alone, because only root could change them, and root does not write in a home directory.
- **Dovecot reads its files once a second at most.** Sessions are therefore ended a second after a password change or suspension, and mail for a mailbox that it does not know yet waits up to 15 minutes instead of being refused.
- **bcrypt hashes are refused** for mailboxes, because the panel could not check them.
- **The administrator's functions need the `all` privilege.** Which one they need is undocumented.

## Limits

- An account's mail can be on another server of yours: see [servers](servers.md#mail-of-an-account-on-another-server).
- Greylisting, the quarantine for unknown senders and the virus scanner are in [protection](protection.md).
- Wrong passwords count together with those for the panel and SSH: see [security](security.md). Without its setup, nothing stops guessing.
- The rejection of SPF failures is left to SpamAssassin's score. Forwarded mail keeps its sender (no SRS), so strict receivers may refuse it.
- A message for recipients of several accounts is judged by the default spam settings.
- The checks of DKIM, SPF and DMARC look at this server's own zones. Only `validate_current_ptrs` asks [public DNS](dns.md#questions-to-public-dns).
- Mail programs may use the server's name or a domain of the account. A domain with a certificate from an authority shows its own ([certificates](ssl.md#certificates-for-mail)); every other name gets `/etc/panelkeel-mail/tls.crt`, which is self-signed until it is replaced.
- Text is UTF-8 only; other character sets are refused.
- If mail routing cannot be refreshed after a change in DNS, the broker's log says so and the next change repairs it.

## Not built

Names of folders in UTF-8 on disk (`set_utf8_mailbox_names 1`), an index for searching (`fts_rescan_mailbox`; both are refused), another mailbox format than Maildir, SRS, other distributions than Debian and Ubuntu.

## Tests

`tests/mail.sh` (servers started by `tests/mail-servers.sh`, as for the screens' test) runs all three servers on 127.0.0.1 with high ports, and sends mail for other servers to a small server of its own. It covers delivery, every kind of forwarder, filters, answers, spam, signatures (checked with `openssl`), held mail, undo, suspension and removal, and about 50 attacks by one account on another. The broker runs with an imitation of its unit's limits: no network, only Unix, netlink and internet sockets, `MemoryDenyWriteExecute`.

`tests/archive.sh` does the same for archives and permissions, `tests/mail-screens.sh` for the screens about mail.

**Not tested:** systemd, the public ports, delivery to real mail servers, and SpamAssassin's checks over the network.
