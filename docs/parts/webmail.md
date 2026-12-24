# Webmail

People read and write mail in the browser on port 2096. The program is [Roundcube](https://roundcube.net), GPL-3.0-or-later, as its makers publish it. The panel signs people in, stands in front of it, and has pages of its own where the owner of a mailbox manages it without the hosting customer.

## What works

- Sign-in at `https://SERVER:2096/` with a mailbox's address and password, or with the account's name and password for its own mailbox. Port 2095 redirects to 2096
- UAPI `Session/create_webmail_session_for_mail_user`, `…_check_password` and `create_webmail_session_for_self`, with `remote_address`; `WebmailApps/list_webmail_apps`; `create_user_session` with `service=webmaild` for a mailbox or an account
- "Open webmail" beside each mailbox in the customer's [screens](screens.md), without its password
- Our own pages, first an overview: automatic answer, filters, forwarding, spam filter, unknown senders, delivery tracking, mailing lists that were handed over, calendars and their sharing, password, two-factor sign-in, contact addresses, settings for mail programs, space in use, preferences
- Signing in leads to the overview, or to the inbox if the preferences say so. "Panel" in Roundcube leads back
- UAPI at `/cpsess…/execute/MODULE/FUNCTION` for these pages: the published functions for the own mailbox, and our own `PanelKeelWebmail`
- "Turn off its codes" beside a mailbox in the customer's screens, for somebody who lost the phone
- Everything Roundcube brings for mail and contacts: folders, search, attachments up to 36 MB, drafts, signatures, archive, junk

If `deploy/setup/60-webmail.sh` has not run, the functions refuse, the list of apps is empty and the button is missing. The pages work without it.

## How it works

1. The [session part](session.md) checks the password or the single-use address and opens a session, with the same limits for wrong passwords, the same cookie and the same end as other sessions.
2. For every request the web service asks the broker whose mailbox the session opens. Without a session PHP is not asked at all.
3. The broker makes a random secret for that mailbox and writes its hash to `/etc/panelkeel-mail/webmail`. Dovecot accepts it from this machine only, for reading and, through Exim, for sending. So the limits, the sender rules and the suspension of the [mail part](mail.md) hold here too.
4. The web service passes the request, the mailbox and the secret to PHP over a socket. A small plugin signs Roundcube in with them. Browsers cannot set these values: only a fixed list of headers is passed on.

For an account whose mail is on [another server](servers.md), webmail stays here and Dovecot passes the connection on.

## What a mailbox reaches

For the parts, the owner of a mailbox is a caller of the account that has it, with `Caller.mailbox` set. `crates/broker/src/access/mailbox.rs` lists the operations that are open, and only for the own address. **An operation that is not in that list is closed**, so a new one needs a line there. Answers about the whole account are cut down in the broker before they leave it.

| Who | Gets |
|---|---|
| A mailbox | The own mailbox. Filters can save only in its own folders. No programs, no new addresses, no quota, nothing of other mailboxes |
| The account's main mailbox | Only inbox, unknown senders, own calendars, mail programs, space, preferences. Its filters, forwarders and password are the whole account's, and stay in the account's tools |
| A mailbox with a list | Members, waiting messages and settings of that list. Not its password, its deletion or its other managers |

Changing the password or the contact addresses and turning on two-factor sign-in need the password; turning that off needs a code. Wrong ones count like wrong sign-ins. The contact addresses get a message when the password or the way of signing in changes, and, if wanted, about sign-ins from new networks.

## Files

| File | Purpose |
|---|---|
| `/usr/share/panelkeel/webmail-VERSION`, `/usr/share/panelkeel/webmail` | The program, and a link to the version in use. Belongs to root |
| `/etc/panelkeel-webmail` | Settings from `deploy/webmail`, the key for stored sessions, PHP's settings |
| `/var/lib/panelkeel-webmail/data/HASH.db` | Contacts, settings and sessions of one mailbox |
| `/var/log/panelkeel-webmail` | What Roundcube and its PHP complain about |
| `/run/panelkeel-webmail/php.sock` | For the web service, which is in the group `panelkeel-webmail` |
| `panelkeel-webmail.service` | A PHP of its own |

Settings of the panel's services: `PANELKEEL_WEBMAIL_ADDRESS`, `PANELKEEL_WEBMAIL_PLAIN_ADDRESS`, `PANELKEEL_WEBMAIL_SOCKET`, `PANELKEEL_WEBMAIL_ROOT`, `PANELKEEL_WEBMAIL_DATA`.

## Decisions

- **Roundcube instead of our own.** Showing strangers' HTML safely takes years of care. Roundcube has it, is in wide use, and gets regular security fixes.
- **From its makers, not from the distribution.** Ubuntu 24.04 has 1.6.6 with a single fix, while the makers published many since. The setup downloads a fixed version and checks its checksum. **A new version needs its number and checksum in `60-webmail.sh`; somebody has to follow [the announcements](https://roundcube.net/news/).** Branch 1.6 ended in November 2026, so we use 1.7.
- **No master password.** One that opens every mailbox would be simpler. With a secret for each open mailbox, somebody who broke into Roundcube gets only the mailboxes that are open at the time.
- **A PHP service of its own**, under a user that owns nothing else, never root, with no way to other machines, to the panel or to the databases. Programs cannot be started from it.
- **A database file for each mailbox.** A mistake in Roundcube's queries cannot reach other people's contacts, and the file goes with the mailbox, so the next owner of an address finds nothing.
- **Two public files.** Only `index.php` and `static.php` can be reached. The installer is deleted.
- **A looser content policy than the panel's**, because Roundcube needs scripts in its pages. They still cannot send anything elsewhere. Pictures are the exception: they load once the reader allows them.
- **Ten requests at a time for each account**; more wait. PHP has 40 workers for all.
- **An open page keeps the session alive**, up to 12 hours. After that Roundcube keeps an unsent message in the browser and asks to sign in.
- **A new password for the account** ends the webmail sessions of all its mailboxes.
- `token` in the answers begins with a slash and `url` in the list of apps is a path. Both are undocumented.

## Not built

`locale` and `theme` (the answer says so), other webmail programs, UAPI in webmail with a password or token instead of a session, sign-in with other providers for mailboxes, a search index, a provider's own logo and colours in webmail, `create_temp_user` (refused with a reason), `webmail.` names and `/webmail` on customers' websites.

## Limits

- **Roundcube and the pages share an origin and a session.** A flaw in Roundcube that runs a script could use the pages. That is why password, contact addresses and two-factor sign-in ask again. Forwarding and filters do not.
- **Two-factor sign-in protects webmail only.** Mail programs and calendars cannot ask for a code, so there the password alone works. The page says so.
- What another mailbox shares of its calendars shows only its ID, because its names are not for others.
- Folder names in filters: ASCII, no periods.

## Tests

`tests/webmail-pages.sh` uses every page in Chrome with real mail servers, Mailman and calendars, as a mailbox and as the main mailbox, and tries some 120 calls against the neighbour's mailbox, the account and another account.


`tests/webmail.sh` runs Roundcube with real mail servers and Chrome: a message with an attachment from one account to another, a message full of attacks, contacts, the button in the panel, every way a session ends, and attacks from outside and from another account.

**Not tested:** the systemd unit, updating to another version.
