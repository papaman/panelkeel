# Mailing lists

One message to many people, who join and leave by themselves. The program is [Mailman 3](https://www.list.org), GPL-3.0-or-later, from the distribution. The panel decides whose a list is and shows it on its own screens.

## What works

- UAPI `Email`: `add_list`, `delete_list`, `list_lists`, `count_lists`, `passwd_list`, `set_list_privacy_options`, `get_lists_total_disk_usage` (always 0, because nothing is archived)
- Our own `PanelKeelLists`: create with settings, change settings, members and owners (search, pages, add up to 100 at once, invite, remove, hold one member's posts, send again after returned mail), waiting posts and people, decisions about them
- The customer's screens "Mailing lists" and one for each list
- Handing a list over to mailboxes of the account (`add_mailman_delegates`, `remove_…`, `get_…`, `has_delegated_mailman_lists`), whose owners manage it in [webmail](webmail.md): members, waiting messages and settings, not the password or the list itself
- `export_lists`: the lists with settings, members and owners as `mailing-lists-DATE.json` in the home directory, readable for the account only
- [Archives of an account](backup.md) have its lists with members, owners and settings
- By mail: `NAME-join@`, `NAME-leave@`, `NAME-request@`, `NAME-owner@`, confirmations
- The package's limit of lists, the feature `lists`, and the server setting `email_send_limits_count_mailman`

`PANELKEEL_MAILING_LISTS=0` at installation leaves the program out. Then the functions refuse and the list is empty.

## What does not

- Archives, web pages for members, `generate_mailman_otp` (always refused: there is no web program of Mailman to sign in to), `rebuildonly`
- Members cannot unsubscribe with one click (RFC 8058): Mailman 3.3 has no such header, and large mail providers ask for one from senders of many messages. Members leave with a message to `NAME-leave@`
- Lists of Mailman 2 are not taken over yet. `mailman import21` can read them
- Moderators beside owners
- Archives do not have a list's password, waiting posts and people, or who did not get mail any more
- The screen for a list loads at most 2,000 members at once. The search finds the others
- Never run with systemd

## How it works

1. The broker creates the list in Mailman with its settings and owner. Then it records it, which opens its addresses in Exim (`/etc/panelkeel-mail/lists`). Deleting goes the other way round, so nothing arrives before a list is ready or after it is gone.
2. Exim hands posts to Mailman over a socket that only Exim may open. Mailman hands them back to Exim with a sign-in of its own, so that the rules for sending hold.
3. When an account or domain goes, its lists close at once. The broker deletes them in Mailman within seconds, and tries again every ten minutes if that fails.

The broker talks to Mailman without holding its lock, because an answer can take a second.

## Files

| File | Purpose |
|---|---|
| `/etc/mailman3/mailman.cfg` | Written by `deploy/setup/55-lists.sh`. The original is beside it with the ending `.before-panel` |
| `/etc/mailman3/panelkeel-key`, `panelkeel-smtp` | Passwords of the panel for Mailman and of Mailman for Exim |
| `/etc/panelkeel-mail/lists`, `lists-login` | The lists, for Exim. The hash of Mailman's password, for Dovecot |
| `/usr/share/panelkeel/lists/panelkeel_lists.py` | Our changes to how Mailman runs |
| `/var/lib/mailman3`, `/var/log/mailman3` | Members, settings, posts; what Mailman did |
| `/run/panelkeel-lists/rest`, `lmtp` | Sockets for the broker (root) and for Exim |
| `panelkeel-lists.service` | Instead of the package's `mailman3.service`, which is masked |

## Decisions

- **Mailman 3, not 2.** Mailman 2 needs Python 2, which gets no more fixes. The names of the published functions fit both.
- **It runs only while there is a list.** It takes 325 MB of memory, which is much for a small server. The panel starts it with the first list and stops it after the last. One process works on all queues; with Mailman's nine it was 717 MB.
- **Sockets, not ports.** Over a port, every account could post past all checks and guess the password of the controls.
- **No archives.** Nobody could read them without Mailman's web program, which is another large service to keep safe. So `archive_private=0` has no effect, and the answer says so.
- **The password of a list** is Mailman's moderator password: a post with it in the header `Approved` needs no permission.
- **No answer to the senders of held posts.** Most are false, and the answer would reach strangers.
- **From is changed when it must be.** If the author's domain forbids others to send its mail (DMARC), the post comes from the list's address. What a list sends is signed with the key of the list's own domain, never with another customer's.
- **Accounts that may not send:** posts wait instead of being refused, because Mailman would count a refusal against the members. Lists count towards the hourly limit only if the server's setting says so, as documented.
- **A list needs its ten addresses.** They cannot be mailboxes, forwarders or automatic answers at the same time.
- **No names of members.** Mailman keeps one name per address for all lists, so one customer would see what another typed.
- **Tokens are checked against the list.** Mailman accepts the token of a request of any list, so a customer could let people into the list of another.
- **People who have left every list** are forgotten after 30 days. Mailman would keep them for ever.

- **A list is handed over to mailboxes of the same account only**, never to an address elsewhere, because they sign in here. A mailbox that is deleted loses its lists. The format of the exported file is ours: undocumented.

## Proof

`sudo PANELKEEL_E2E=1 tests/lists.sh` runs the real Mailman, Exim and Dovecot. It posts, joins and leaves as members and strangers do, and tries to read, decide, join, post and sign in from another account. `tests/screens.sh` uses the screens in a browser.
