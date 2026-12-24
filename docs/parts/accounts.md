# Accounts and packages

Everything about accounts and packages beyond the everyday functions. Code: `crates/broker/src/accounts*`, `crates/admin/src/{accounts,packages,quota}.rs`, `crates/web/src/brand.rs`. Tests: `crates/broker/src/accounts/tests.rs`, `crates/admin/tests/accounts.rs`, `sudo PANELKEEL_E2E=1 tests/accounts.sh` (every screen in a browser too, unless `SCREENS=no`), `tests/renaming.sh` (new names, with the broker killed in the middle).

## What works

- **One account's own settings.** `createacct` applies every limit, home directory, user number, address, language and theme that it is given, saves them as a package (`savepkg`, `pkgname`; the account then has that package), replaces a DNS zone that belongs to nobody (`forcedns`) and gives account enhancements.
- **Changes.** `modifyacct`, and `massmodifyacct` for many. Beside the limits: backups, first day, DKIM, SPF, DMARC, spam filter, outgoing mail, quotas of existing mailboxes, enhancements, settings of package extensions. Nothing is changed if one of the settings cannot be changed.
- **Package extensions.** Files of other programs in `/var/cpanel/packages/extensions`: `NAME` with `KEY=value` lines and the label in `_NAME`, and `NAME.tt2` with the form. Only files that root alone can change count. Their settings are parameters of `addpkg`, `editpkg`, `addpkgext` and `modifyacct`, and stand beside the panel's own in answers.
- **Account enhancements.** Defined with functions or by a plugin's `install.json`; given to accounts by root, or by resellers within a limit for each id.
- **Forced password change.** After a sign-in with the password nothing else works until it is changed. Administrators who opened the account, and tokens, go on.
- **Tokens.** Changing one, finding one by its value. `accesshash` makes a new token with all privileges each time; it cannot show the old one, because only a hash is kept.
- **Look of the customers' screens.** Colours, logos, icon, links for help and documentation, public contact, news. A reseller's customers see the reseller's, the others root's. The sign-in page keeps the original look, because it does not know yet whose customer it is.
- **Demo accounts.** Whoever signs in sees everything and changes nothing. FTP, mail, shell and tokens are closed; the websites stay open.
- **Pages of closed websites:** no website here, suspended, no traffic left. Root and resellers write their own HTML with `[% contact.name %]` and similar words.
- **Letters** to the contact address of all customers, one's own customers, or all resellers. The names are shown before anything is sent.
- **Logs to download:** visitors of a website, FTP transfers of an account. `list_accounts_retention` says how long saved logs stay.
- **Root's password:** the one for the panel alone, or the server's own.
- **Many accounts at once**: package, owner, backups, outgoing mail, first day, shell. Each account is changed by itself, and the screen names those that could not be.
- **Saved preferences** of who uses server management: `personalization_*`, `*_scoped_userdata`. Up to 256 kB for each user.
- **Moving a home directory** to another disk mounted at `/home2`, `/home3` and so on (`panelkeel_move_home`).
- **Several calls at once:** `batch`, up to 500.

- **Another main domain or user name** for an existing account, with `modifyacct` and `massmodifyacct` (`domain` or `DNS`, `newuser`, `rename_database_objects`). See below.

## What does not

- Refused: resellers without a domain, temporary domains, mailbox formats other than maildir, other servers for mail, theme styles, notification settings of an account.
- Named as without effect: `cgi` (kept, but websites run no such programs yet), `frontpage`, `useregns`, digest sign-in, `db_pass_update` (database users have passwords of their own), `retain-service-proxies`.
- Not built: `cors_proxy_get` (it would let every reseller fetch addresses from inside the network), `get_remote_access_hash` (it asks for another server's root password), digest sign-in functions.
- Webmail has a look of its own. Settings for it are kept and the answer says that they have no effect.

- Demo accounts cannot be resellers. A saved list of privileges can be changed, not deleted: no function for that is documented.
- There is one theme, so nothing manages themes. No NGINX, so no log of it. No separate pages for “moved” and redirects, because nothing here uses them.
- Saved logs of websites stay 30 days. There is no setting for it.

## New names for an account

The website, certificates, DNS zone, mail folders and addresses, FTP logins, cron jobs, statistics, logs, webmail, apps, databases, the web disk, calendars, team users with their sign-in, dynamic DNS names, mail archives, waiting mail, the system's user and the home directory follow. Subdomains of the old main domain become subdomains of the new one. Aliases and addon domains keep their names. Document folders stay where they are.

- **The account is suspended meanwhile**, and a journal in the state file says how far the change came. If it is cut off before the state has the new names, the next start of the broker undoes it; after that, it is finished. What cannot be ended at once is tried again every minute. A failure gives everything its old names back. The new names of folders are on the disk before the state has them, because `/home` is often a disk of its own: after a power cut the state would otherwise name a home directory that is not there.
- **Where names are stored** is in one table, `crates/broker/src/accounts/renaming/names.rs`. A test fails when the state gets a field that nobody considered there.
- **The old user name stays reserved** while the account exists. A link leads from the old home directory to the new one, because cron jobs and programs have the old path in them. A stranger with that name could put programs there, and they would run as this account.
- **Databases are renamed last, one by one.** If one fails then, it keeps its name and the answer says so.
- **Digest sign-in to the web disk ends** for logins whose name changes, because its key is made with the name. The answer names them.
- **Mail reports begin again** for a new name. It can have belonged to somebody else, whose mail is still in the logs.
- **A certificate stays** only if it is valid for the new domain. Otherwise the website has a temporary one until the automatic one arrives.

Refused, before anything changes:

- a new user name for a **reseller**: packages and feature lists begin with it, and billing systems store those names,
- a new domain while **mailing lists** exist on the old one: the list server cannot give a list another name,
- a new domain if the name of this server or of a **name server** is part of the old one,
- renaming **databases with views, triggers, routines or events**. With `rename_database_objects=0` they keep their names, and the user name can change,
- an account with something on a **database server that does not answer**: its users there could not be locked and renamed. Moving the home directory to another disk refuses the same,
- anything that exists already: the domain, one of its subdomains, a DNS zone, a home directory, a database, or a folder for the new domain's mail or for a login's calendars,
- an account with **web applications**: domain, folder and database are part of what was built,
- a new domain whose mail the administrator passes on to another server,
- a change while a backup, a restore, a conversion, a search for viruses or work on an app runs.

What the customer must do is in the answer: new database names in the settings of programs, the address inside WordPress, DS records at the registrar if the old zone was signed. Files in the home directory are never searched for the old names. Backups keep the name that the account had. Backups of single websites with the old domain can be unpacked, but not restored over the website. Links to choose a password, sent to team users before, no longer work. `Domain/rename_domain` is not built.

## Decisions

- **A move copies as the account's own user**, never as root: a customer controls the names in the home directory. The account is suspended meanwhile, the copy lands in a folder that only root can reach until it is complete, and `/home/USER` stays as a link, because programs of customers have the old path in their files.
- **User numbers are not given twice**, because forgotten files would belong to the next account. `untrack_acct_id` releases one, and only then `createacct` accepts it.
- Zero means unlimited only where the documentation says so for that parameter. For additional domains, aliases and subdomains of a new account it means none.
- The documentation shows one object for `list_account_enhancements` and `matchpkgs`, although there can be many. We answer with a list.
- A package that asks for an address of its own gives the shared one when none is free, and the answer says so. A caller who asks for one (`ip=y`) is refused instead.
- The server's own SPF and DMARC records do not replace records that a customer wrote.
- **Colours are adjusted until text on them can be read** (WCAG AA, in light and dark). Whoever picks yellow for links gets a darker yellow on white.
- **Pictures and pages of a provider are somebody else's content.** SVG pictures are only shown as images, under a policy without scripts. The preview of a page for closed websites is sandboxed.
- **Websites that used up their traffic can be opened until the day ends.** If they stayed open longer, the limit would have no meaning.
- **A new password of the server ends all of root's sessions if it also opens the panel.** Once the panel has a password of its own, it does not, and the sessions go on.
- **A line of the FTP log belongs to whoever its login field names.** Names of files in it are chosen by customers.

## Files

| File | Purpose |
|---|---|
| `/var/lib/panelkeel-pages/OWNER/` | Pages of closed websites. Apache serves them |
| `/var/cpanel/news/global-news`, `OWNER/news` | The news of root and of each reseller, for the customers' functions. Written from the screen “News”; changes by hand do not reach the screens |
| `/usr/local/cpanel/img-sys` | Pictures that such pages may use, if an administrator puts some there |
| `/var/log/panelkeel-ftp/transfers.log` | See [FTP](ftp.md) |
