# Screens

People use the panel in a browser: customers on port 2083, the server's administrator on port 2087. Every screen calls the public API functions, so whatever a screen can do, a script can do too.

## What works

| Port | Screens |
|---|---|
| 2083 | Home with search, what is used and left, account facts, and first steps for accounts younger than 60 days, until the customer closes them; domains (addon domains, subdomains, aliases, their folders, redirects, always HTTPS); file manager; FTP accounts; folder passwords; SSH keys; stored keys, signing requests and certificates; cron jobs; zone editor; [dynamic DNS](dynamic-dns.md); DNSSEC (on and off, DS records for the registrar, keys, NSEC or NSEC3); PHP versions and settings; hotlinks; statistics; logs; mailboxes (size, password, sign-in, receiving, sending, settings for mail programs, webmail), forwarders and unknown addresses, automatic answers, mail filters with a trial, spam filter, mailing lists with their members and waiting messages, mail records (SPF, DKIM, DMARC, and the name of the address that sends), mail routing, track delivery, import of addresses from a table, mail archives; databases, their users and privileges, and the web tools that open, import and export them; PostgreSQL; remote access to databases; WordPress; Git repositories; Node.js and Python apps; backups (make, download, put back, find lost files); certificates (install, automatic, exclude, check); API tokens; two-factor sign-in with a QR code; blocked visitors; ModSecurity for each website; greylisting; quarantine for unknown senders; virus scanner; password and open sessions; [connected sign-ins](external.md); contact addresses, messages and language; disk usage by folder; images; encryption keys; file types and the files PHP runs; compression; error pages; [team](team.md) with roles, users and their services; [web disk, calendars and their sharing](webdisk.md) |
| 2096 | For the owner of a mailbox: see [webmail](webmail.md) |
| 2087 | [Setup guide](install.md); home with server facts and the accounts closest to their disk limit; accounts (list, create, suspend, remove, package, password, open the customer's panel, owner, features, shell); moving accounts here from another server, with progress, results and the way back; packages; feature lists; several [accounts](accounts.md) at once; shell access; password change at sign-in; demo accounts; disk limits; move to another disk; resellers with their privileges, limits and customers; saved lists of privileges; traffic and limits; letters to customers; news; look for customers (colours, logo, contact); pages of closed websites; logs to download; PHP versions, limits and settings; all domains (list, park, forward, remove); [turning an addon domain into an account](domains.md#an-addon-domain-becomes-an-account); DNS zones with their DNSSEC; name servers and which ones the zones use; DNS tools (address of the server's name, time to live, clean-up); zone templates; partner servers that copy zones; mail queue, outgoing mail and main mailbox of each account, permissions of its mail folders, mail records of all domains (also a DMARC policy for those without one), mail routing, mail server settings, blocked countries and domains, delivery reports, mail statistics; all databases and their users; the database server's settings; certificates (websites, everything stored, create, kind of keys, automatic certificates and their logs); services, server health, IP addresses, IPv6, messages to the administrator, server settings, panel log; backups (schedule, destinations, accounts, restore); API tokens with privileges, expiry and addresses; [hooks](hooks.md) (on, off, order, notes, delete); [plugins](plugins.md) (remove), plugin file generator; [sign-in with other providers](external.md) (add, set up, look of the button, check, who is connected); sign-in protection (who is blocked, failed sign-ins, lists, limits); two-factor sign-in; password strength; root's password; ModSecurity (settings, log, rules, sets of other providers); greylisting; virus scanner; security advice; server protection; access to services rules); encryption of the web disk |

## What does not

- **The API has no function yet:** ending one session, removing name servers one by one, enforced disk quotas, deleting or retrying a message in the mail queue.
- **The API has it, but no screen:** domain checks before a certificate, installing a DKIM key.
- The domains screen lists the redirects that the panel made, not those in `.htaccess` files. Certificates of an unknown authority count as working, because the panel does not ask a browser.
- The list of zones does not name the owner, because `listzones` does not.
- Zone records of types without a form (for example PTR) can be seen and deleted, not edited.
- Backups: a file to put back must be in the home directory first, because the screens have no upload. A download shows no progress of its own.
- The first steps cannot be turned off for the whole server.
- The address of a reseller has functions, but no screen.
- English only. Errors come from the API in English and are shown as they are.
- No light or dark switch: the screens follow the browser. A host's own logo and colours are on the customers' screens only, not on the sign-in page and not in webmail.
- Hooks and plugins are added with commands on the server, not on the screens.
- Tested with Chrome only. Checked with axe-core and the keyboard, not with a person using a screen reader.

## Add a screen

1. One row in `crates/web/src/screens.rs`: path, group, `needs`, and `within` if it opens from another screen. Menu and overview follow. `needs` names the privileges or features of which one is enough; without one, everybody gets the screen. Inside a screen, `may("name")` from `dom.js` tells what to leave out. That is for people only: the broker refuses by itself.
2. A module `ui/customer/PATH.js`, `ui/server/PATH.js` or `ui/webmail/PATH.js`, and its line in `FILES` in `src/assets.rs`.
3. Texts in `ui/text/en.json` under `customer.PATH`, `server.PATH` or `webmail.PATH`: `name`, `about`, `words` (what else people may search for), and its own.
4. A symbol with the name PATH in `ui/icons.svg`, unless the screen is `within` another: 20 by 20, lines only.
5. A section in `tests/screens.mjs` that uses it and calls `inspect`. Screens that need a second server are in `tests/transfer.mjs`, those for many accounts and for the look in `tests/accounts.mjs`, those about deliveries, archives and the mail server in `tests/mail-screens.mjs`, those of webmail in `tests/webmail-pages.mjs`.

In webmail, `mailbox` from `ui/shared/mail.js` is the address that the page is for. Modules of the customer that only need to leave something out there are used as they are.

`cargo test -p panelkeel-web` fails if a text is missing or unused, a file is not served, or a module uses a forbidden way to write HTML. **A new privilege in the broker needs a text under `privileges`**, or the same test fails.

| Module in `ui/kit` | Gives |
|---|---|
| `dom.js` | `el`, `t`, buttons, facts, badges, dates, sizes |
| `api.js` | `uapi`, `whm`, `uapiWithNotes` (with what the server adds to a success): leaves out empty values unless `{ empty: true }` is given, adds the security token, throws the API's reason, notices a sign-out |
| `screen.js` | `show`, `section`, `area` (loading, error, try again, reload), `say` (what happened) |
| `jobs.js` | `jobs`: background work that keeps itself up to date, `log` |
| `table.js` | List with search, filter, sorting and pages of 50. Give the button that adds to the list as `create`, so that it stands above the list on every screen |
| `gauge.js` | `measures`, `measure`, `gauge` for a value with a limit, `scale` for its bar alone, `bar` to compare the rows of a list |
| `form.js` | Fields, checks, one place for errors, passwords |
| `qr.js` | `picture`: a QR code on a canvas, drawn here because nothing may be loaded from elsewhere |
| `dialog.js` | `ask`, `askTyped` (type the name to delete), `reveal` (a secret, once) |

`ui/shared` holds what both ports use. Colours and spacing have names in `panel.css`; screens add no styles.

## Rules

- **Data is never HTML.** `el` writes text nodes only. The policy allows only our own files, no inline script or style, no frames, and Trusted Types with no policy, so `innerHTML` fails in Chrome even if someone adds it.
- **Nothing is stored in the browser**: no secrets, no settings. A token or password is removed from the page when its window closes.
- **Each error says what the server said.** Nothing is reported as done before the API confirmed it.
- What cannot be undone asks for the name of the thing.
- A zone is saved with the serial number that was read. A change by someone else in between is refused, not overwritten.

## Decisions

- **A frame from the server and plain JavaScript modules, without a framework or build step.** Each address is a page of its own, so the back button, links and tabs work, and one screen cannot break another. The cost: a full load per screen, and lists are drawn by hand.
- **Files live under `/assets/HASH/`** and stay in the browser's cache for a year; a new build has a new hash. All are compiled into the binary.
- **Accounts are searched and paged in the browser.** `listaccts` gives no total, and the broker computes every row anyway. With thousands of accounts this must move to the API's own paging.
- **The look is our own.** A deep frame around a light sheet: sea green for a hosting account, plum for the server, so that two tabs are not confused. Yellow marks only where you are and where a limit is. Bars are drawn like the draught marks on a hull, and turn amber at 90 % and red at the limit; the words beside them say the same. Function groups follow what customers of hosting companies expect (Domains, Databases, Security, Preferences); texts, colours, icons and layout do not.
- **The product name** is `PRODUCT_NAME` in `src/main.rs`.
- Lists turn into blocks when their own space is narrow, not the window's.

## Proof

`sudo PANELKEEL_E2E=1 tests/screens.sh` needs Chrome, Node, MariaDB, PostgreSQL, phpMyAdmin, Adminer, a running PHP, the mail server's packages, ModSecurity with its rules and what [apps](apps.md) needs. It uses every screen as a customer and as root, and those of a reseller and of a customer with fewer tools, and checks the results with the commands. It puts HTML into a DNS record, a suspension reason, a certificate, addresses, mail filters and a waiting message, and looks for it on the administrator's screens. It checks console messages, policy violations, sizes from 360 to 1280 pixels, light and dark, and the WCAG 2.1 AA rules that a program can check. `SHOTS=folder` saves pictures. No real name server or certificate authority takes part.
