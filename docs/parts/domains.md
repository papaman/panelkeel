# Domains and disk limits

An account can have subdomains, addon domains, aliases (parked domains) and redirects, within its package.

## What works

| Interface | Functions |
|---|---|
| UAPI `SubDomain` | `addsubdomain`, `delsubdomain`, `changedocroot`, `listsubdomains`, `getreservedsubdomains`, `validregex` |
| UAPI `AddonDomain`, `Park` | `addaddondomain`, `deladdondomain`, `listaddondomains`; `park`, `unpark`, `listparkeddomains` |
| UAPI `DomainInfo`, `DomainLookup` | `list_domains`, `domains_data`, `single_domain_data`, `primary_domain`, `main_domain_builtin_subdomain_aliases`; `countbasedomains`, `getbasedomains`, `getdocroot`, `getdocroots` |
| UAPI `Domain` | `rename_domain` ([below](#another-name-for-a-domain)), `is_temporary_domain`, `temporary_domain_is_disabled` |
| UAPI `Mime`, `Quota` | `add_redirect`, `delete_redirect`, `get_redirect`, `list_redirects`; `get_quota_info`, `get_local_quota_info` |
| API 2 | 19 functions of `SubDomain`, `AddonDomain`, `Park` and `DomainLookup`, see [commands](commands.md), also through API 1's `cpanel` (its default version) |
| API 1 | `convert_addon_*` ([below](#an-addon-domain-becomes-an-account)), `create_subdomain`, `create_parked_domain_for_user`, `delete_domain`, `set_primary_domain_docroot`, `get_domain_info`, `domainuserdata`, `getdomainowner`, `modifyacct`, `editquota`, `quota_enabled` |

A website is the main domain with its aliases, or a subdomain with the addon domains on it. Each has its own document root, Apache site, logs and [certificate](ssl.md). All use the account's PHP pool. An addon domain or alias gets its own [DNS zone](dns.md); a subdomain gets addresses in the zone of its parent. Suspension covers every website.

Wildcard subdomains (`*.example.com`) work, but get no automatic certificate.

## Rules

- **A domain exists once on the server.** Nobody can take a name below another account's domain, and customers cannot take one above it either. [Settings](settings.md) can allow names below another account's domain, and keep customers from well-known ones. DNS zones and new accounts use the same rule.
- Customers cannot take the server's own name or its name servers, names around them, or public suffixes such as `co.uk` (a list inside the program).
- **A customer must show it owns a new domain** (alias or addon domain). It owns the domain when the domain already points to this server (an A/AAAA record among the server's own addresses, or a name server among the server's or the reseller's), or when `_panelkeel-verify.<domain>` holds a TXT record equal to a token only this server can make (HMAC-SHA256 of a per-server secret over `<account>:<domain>`, shown in the refusal). The token lets an account move a domain in while it still points to the old server. An administrator and WHMCS add domains without this check, and so the main domain of a new account is never checked. Two server settings switch the check off: `allowremotedomains` for a domain that points elsewhere, `allowunregistereddomains` for one that is in no public DNS; both are off by default. See "How ownership is checked" below.
- **Document roots** are folders in the home directory, new ones inside `public_html` unless `publichtmlsubsonly` is off, of letters, digits, `-`, `_` and `.`. The account's own user makes them, never root. Folders are never deleted.
- **Links:** Apache follows a link only if it and its target have the same owner, also for the document root and the folders above it. Apache checks this just before it opens a file, not in one step, so its documentation does not call it a security limit. Home directories closed to other accounts are the second barrier, but the web server's own user can enter them.
- **`.htaccess`** files above the document root have no effect.
- **Redirects** are written into the site, after certificate challenges. A target is taken literally. Those that a customer writes in `.htaccess` work, but are not listed.
- **Parameters without effect** are named in the answer: `force` of `addaddondomain` and `park`, `disallowdot` of `deladdondomain`, `return_temporary_domain`.
- At most 500 domains and 200 redirects for each account. New websites are refused when Apache's limit of open files is near, because Apache ends if it cannot open every log. `deploy/setup/10-web.sh` raises that limit to 65536.

## Differences and undocumented points

- Every subdomain counts for `maxsub`, also one made for an addon domain.
- `www.` is removed from the name of an alias or addon domain, because it is always included.
- An addon domain gets no FTP account. `create_temporary_domain` is refused.
- `deladdondomain` also removes the subdomain, unless other domains use it. `unpark` and `delete_domain` keep it.
- `list_redirects` shows the real domain, where the documentation always shows `ALL`.
- `domains_data` and `single_domain_data` leave out values for CGI folders, suPHP, mod_userdir and the log format, because nothing here answers to them.
- Search expressions have no look-around.
- The form of a failed API 2 call is only partly documented; ours has `error`, `event.result` 0 and a row with `result` 0 and `reason`.
- `modifyacct` changes limits, shell, language, theme, contact address, main domain and user name ([accounts](accounts.md)). Every other parameter is refused by name, and then nothing is changed.

## An addon domain becomes an account

`convert_addon_list_addon_domains`, `convert_addon_fetch_domain_details`, `convert_addon_initiate_conversion`, `convert_addon_list_conversions`, `convert_addon_get_conversion_status`, `convert_addon_fetch_conversion_details`, our own `panelkeel_convert_addon_choices` (what stands in the way, and the databases to choose from), and the screen “Turn a domain into an account”. The caller needs `rearrange-accts` and `create-acct`; resellers reach only the accounts that they own.

It is a job of the broker, one at a time (`crates/broker/src/backup/convert.rs`), made of the same parts as a [restore](backup.md):

- **Moves:** the domain, its DNS records and dynamic names, certificate, redirects, PHP version, mailboxes with their passwords, forwarders, automatic answers, filters and mail records. Chosen databases and database users move under their old names, so websites find them; each user keeps only the privileges on databases that are in the same account afterwards.
- **Is copied:** the document root, the messages, and chosen databases under a new name. The old ones stay, so nothing is lost if the result is not as expected.
- **Stays behind, and the screen says so:** FTP accounts of the domain (they end), statistics, and the records of WordPress, repositories and apps.
- **Is refused:** a domain with subdomains, mailing lists or a [web application](webapps.md), with a signed zone (its DS record at the registrar would lead nowhere), in a suspended account, or with a zone of another owner; a package that cannot hold its mailboxes and databases.

The new account has the same owner and contact address, and a random password. Files go from one home directory to the other through two `tar`, each as its own account, so root opens none and the old account's links and unreadable files give nothing away.

**If the account cannot be made**, everything goes back to the old one, also if it has more than its limits allow by now. **If the panel stops in the middle**, the next start puts the domain back, or goes on if the new account is there already. What moves is kept in the state file until then.

Undocumented: waiting jobs count as `IN PROGRESS` where only three states are documented; a time that has not come is 0; `pkgname` is `default` if it is missing; the number of the job is in the reason of the answer.

## Another name for a domain

`Domain/rename_domain`, and “Rename” on the customers' screen, give the main domain, an addon domain or an alias another name. It is the same change that an administrator makes with `modifyacct` ([accounts](accounts.md)), for one domain: names below it, mailboxes with their messages, zones, redirects, statistics and the web disk follow. A power cut leaves all of the old names or all of the new ones.

- **The new domain needs the same proof** as one that is added. Another account's domain, a public suffix and the server's names are refused.
- **The files stay in their folder.** Documented is a new folder with the new name; `docroot` is refused instead, because programs have the path in their settings.
- The feature is that of the kind of domain (`addondomains`, `parkeddomains`). The main domain needs none, and only the account's owner can change it, no team user. A billing system does not hear about it.
- The account is suspended for some seconds. The owner's session goes on; those of mailboxes and team users end.
- Refused with web applications or mailing lists, as for `modifyacct`.

## Disk limits

The package's quota is enforced by the kernel with user quotas on ext2, ext3, ext4 and xfs. It is set at creation, on a change of package, by `editquota` and `modifyacct`, and at every start of the broker, and cleared with the account.

It needs a mount option on the file system of `/home`. The panel never changes mounts. Without support nothing fails, but `createacct`, `editquota` and the broker's log say that the limit has no effect, and `quota_enabled` returns 0.

To switch it on for ext4 with `/home` on its own file system (try it on a test machine first, and have a backup):

1. `apt-get install quota`. Cloud images can also need the package `linux-modules-extra-$(uname -r)`.
2. In `/etc/fstab`, add `usrquota` to the options of that file system.
3. In a rescue system or with `/home` unmounted: `tune2fs -O quota /dev/DEVICE`.
4. Mount it again or restart. If `quotaon -p /home` says off, run `quotaon /home`.
5. `systemctl restart panelkeel-broker`, then `whmapi1 quota_enabled`.

With step 3 the kernel switches quotas on by itself, so Ubuntu's `quotaon.service` reports a failure (`File exists`) at every start. That is harmless.

If `/home` is part of the root file system, step 3 needs a rescue system. For xfs, use the option `uquota`; a root file system on xfs needs `rootflags=uquota` for the kernel.

The limit counts every file that the account's user owns on that file system. Databases are not included.

## How ownership is checked

The broker has no network, so it asks the unprivileged helper `panelkeel-watch` ([server](server.md)) what public DNS says: the A/AAAA addresses and name servers of the domain, and the `_panelkeel-verify.<domain>` TXT record. It asks before taking the state lock, because the question waits on the network, and the add then re-checks everything else under the lock.

The helper resolves the name itself, from the root servers down, so it reads what the public hierarchy delegates, not what a name server made on this server was told to answer. It never reads `/etc/resolv.conf`, never sends a packet to a non-public address (a stranger's glue could point at our own network), and never reads record data from this server's own addresses (the broker passes them, so a NATed public address counts too). A domain hosted here therefore cannot prove itself by its own A or TXT record; it is proven by the delegation the parent gives, or by the token. Two environment variables, set only by the tests, relax this: `PANELKEEL_DNS_ROOTS` points at a stand-in root, `PANELKEEL_DNS_ALLOW_PRIVATE` allows private addresses.

The per-server secret lives in the state file (`verify_secret`, made on first start). The token is `HMAC-SHA256(secret, "<account>:<bare-domain>")` in hex, so nothing per domain is stored and nothing expires.

Files and services: `crates/watch/src/dns.rs` (the resolver), `panelkeel_proto::watch::{Question::Records, Records}` (the question and answer), `crates/broker/src/domains.rs` (`owns`, `verify_token`, `our_addresses`, `look_up`), `crates/broker/src/lib.rs` (`Panel::run`, which asks off the lock). The settings are `allowremotedomains` and `allowunregistereddomains` (module `Main`).

## Tests

`sudo PANELKEEL_E2E=1 tests/domains.sh` runs two accounts against real Apache and PHP: every kind of domain over HTTP and HTTPS, attacks with names, folders, links and redirects, suspension, undo, an older state file, and removal. Its "Ownership" part starts a stand-in of the public DNS (`tests/watch.sh`) and, as a real customer with its own API token, proves that a domain pointing here is allowed, a remote one needs the token, an unregistered one needs the setting, and a record made on this server does not count. `tests/convert.sh` turns an addon domain into an account with real web, mail, database and name servers, attacks that from two accounts and a reseller, and stops the panel in the middle. `tests/ssl.sh` gets certificates for a subdomain and an addon domain from Pebble, and `tests/dns.sh` asks PowerDNS for their addresses.

The development machine's kernel has no quota support. On Ubuntu 24.04 with systemd and quotas on ext4, the kernel stopped an account at its limit, also after a restart (23 December 2026).

Not built: dedicated FTP accounts.
