# Several servers together

Three things that a hosting company needs when it has more than one server:

- **Profile:** what this server does. A server that only answers DNS questions or only keeps mail runs nothing else. Screen “Server profile”.
- **Links:** servers that work for this one. Screen “Linked servers”.
- **Group:** servers that get the same settings. Screen “Server group”.

Names of domains on several servers are a part of their own: “Copies on other servers” in [dns.md](dns.md).

## What works

- **Profiles:** `get_available_profiles`, `get_current_profile`, `is_role_enabled`, `start_profile_activation`; our own `panelkeel_profile_losses` (what accounts would lose) and `panelkeel_profile_progress`.
- **Links:** `link_server_node_with_api_token`, `update_linked_server_node`, `unlink_server_node`, `list_linked_server_nodes`, `get_linked_server_node`, `get_server_node_status`. The other server answers through our own `panelkeel_node_status`.
- **Group:** `add_configclusterserver`, `update_configclusterserver`, `delete_configclusterserver`, `list_configclusterservers`; our own `panelkeel_push_settings`, which the member takes with `panelkeel_take_settings`.
- **A saved configuration:** `restore_config_from_file` and `restore_config_from_upload`. The second takes a form with a file on port 2087.
- **Mail of an account on a linked server:** `mail_node_alias` in `createacct` and `modifyacct`, `list_user_child_nodes`, `force_dedistribution_from_node`, `child_nodes` in `listaccts` and `accountsummary`; our own `panelkeel_list_mail_nodes` (also moves at work and what failed) and, on the other server, `panelkeel_list_kept_accounts`. The servers talk through `panelkeel_node_keep`, `_ask`, `_drop`, `_receipt` and the address `/nodes/mail`.

## What a profile does

The state holds the roles that are off. Everything asks this list: an operation of a missing role is refused, also for the administrator; the features of accounts are gone; the services stop and are not watched. What accounts have stays, so a role that comes back finds everything.

| Role off | What stops |
| --- | --- |
| Web server | Apache. `panelkeel-plain.service` answers on port 80: certificate authorities get their proof, visitors are sent to the panel or webmail. Port 443 is closed. PHP keeps running |
| DNS, FTP, MySQL, PostgreSQL, spam filter, webmail | Their services |
| Receive mail | IMAP, POP3, greylisting and mailing lists. Exim takes mail from this server only, and Dovecot only stores it |
| Relay mail | Exim holds no mail for domains that name this server as a backup |
| File storage | File manager, Git, and the shell of every account |
| Web disk, calendars | Refused on their ports |

- The state changes first and the services follow. If one does not start, state and services go back. At its start the broker puts services in line again, because an update starts all that it knows.
- Only services that the profile stopped come back. One that the administrator had switched off stays off.
- MySQL and PostgreSQL stay while accounts have databases there, because suspending and removing accounts works on them.

## Mail of an account on another server

The server with the accounts is “here”, the linked one “there”.

- **Everything about the account stays here:** its settings, passwords, forwarders and sign-in. The broker sends the whole mail record of the account there after each change, and again every minute until it has arrived. A change that did not arrive is saved, and the answer says so.
- **There** the account has a user, a home folder with `mail`, and nothing else: no package, website, shell, FTP or sign-in to the panel. Nobody can change it there, except that its administrator can remove it.
- **Mail programs and webmail** keep the names of this server. Dovecot checks the password here and passes the connection on. Exim takes mail for the domain, asks there whether the address exists, and sends it on. Both encrypt and check the certificate, against the authorities and what the other server showed when it was asked last (`/etc/panelkeel-mail/linked.pem`).
- **MX records** of zones here point there while the mail is there, if they pointed here. They get their old value back.
- **Questions that need the messages** (sizes, folders, deleting old messages, archives) are asked there.
- **Backups and archives** are made here and fetch the mail folder.

A move, in both directions:

1. The mailboxes close: nobody can sign in, and new mail waits in the queue.
2. The mail folder goes through one stream, read and written by the account's own user on each side.
3. Both sides count and hash the stream. Only if they agree do the messages count at the new place, and only then is the old copy deleted.

If anything fails, everything stays where it was. A move that a restart interrupted is undone when the broker starts. The functions wait 20 seconds; after that they answer that the move goes on, and the screen shows its state.

## Security

- **All questions go through `panelkeel-transport`**, so the broker still has no network. Values are sent as a form, never in an address, which would be in the other server's log.
- **Certificates:** an authority vouches for the other server, or its key is remembered when it is linked. A server with another key later gets no login. For the group the fingerprint must be given, because the documented functions have no word for “accept what is there”.
- **Answers may be hostile:** they have a size, texts lose control characters, and nothing in them is used as a name or a path here.
- Links and members are kept with their tokens in the state file (root, mode 0600). No function shows a token.
- **The server there believes only the one server that it works for,** and only with an administrator's token. It checks the whole record as if a stranger had written it: names, domains, forwarders and filters. An account or domain that it has itself is never touched.
- **Paths in a stream cannot leave the mail folder,** and no link in the home folder is followed: root writes nothing there.
- Hashes of passwords travel in forms over checked connections, and are kept in no log.
- `restore_config_from_file` reads only files that root alone can change, and follows no links.

## Decisions

- **Only a standard server has links, and a linked server has none itself.** Documented for the first; the second keeps chains and circles out.
- **The other server needs at least this version.** An older one may not know what this one asks.
- **`update_linked_server_node` without `skip_tls_verification` keeps the remembered key.** The documentation says that any certificate is accepted then, which would hand the token to whoever answers.
- **The signature of a member is a hash, not a part of the key,** which would help somebody who guesses.
- **The copy there is deleted by itself after the way back.** The documentation leaves it until an administrator deletes it. Forgotten copies of customers' mail help nobody, and the hashes had to agree first. After `force_dedistribution_from_node` it stays, because it can be the only one.
- **New accounts of a reseller follow the reseller's own mail,** as documented. If that fails, the account is made with its mail here, and the answer says so. With an explicit `mail_node_alias` no account is made then.
- **An account goes directly between here and a linked server.** From one linked server to another it has to come back first.
- **The certificate of the mail servers there** has to fit the name that this server uses for it. If it was signed by the server itself for another name, a new one replaces it. One from an authority for another name is left alone, and the move is refused.
- **A server with an old copy that cannot be deleted** (it is off for good, for example) can still be unlinked. The answer names the accounts whose copies stayed there.
- **An address that does not exist is refused at once** by asking there. If the server there does not answer, the message waits here.
- **Settings that name addresses of one server are not sent** (`ipv6::SETTINGS`).
- **A saved configuration is taken as a whole or not at all.** Names that this server does not have are left out and reported in the answer.

## Limits

- An account cannot move its mail while it has mailing lists, programs as forwarders (documented) or in filters, archives of outgoing mail, or while its mail servers are changing. Its user name, main domain and mailing lists cannot change while the mail is there.
- The limit of messages per hour counts on each server for itself. Mail to the account's own domain counts as sent to outside.
- Delivery reports show this server's part: “sent to the other server”.
- The secret with which webmail signs in there is not tied to this server's address, as it is here. It is random and ends with the session.
- The disk limit of the account counts here, without the messages. Limits of single mailboxes count there.
- An account with more than about 2,000 mailboxes is refused, because its record has to fit in one request (400 KB).
- `globalspamassassin` is always 0: this panel has no setting that forces the spam filter on every account.
- Undocumented, and our reading: `optional_roles` in `get_current_profile` repeats the roles that can be chosen, and the first two lists say what is on and off now.
- Programs that are not installed count as off.

## Files and services

- `crates/broker/src/profile.rs`, `crates/broker/src/nodes.rs` (links), `nodes/away.rs` (accounts whose mail is there), `nodes/kept.rs` (accounts of the other server), `backup/folder.rs` (the stream), `crates/admin/src/profile.rs`, `crates/admin/src/nodes.rs`.
- `/etc/panelkeel-mail/linked` and `linked.pem`: which servers have mail of accounts here, and their certificates.
- `panelkeel-plain.service`: `panelkeel-web --without-web-server`, as the user `panelkeel-web`, with the right to open port 80 and nothing else.

## Tests

- `crates/admin/tests/servers.rs`: two panels in one process, also with a lying and a silent server.
- `tests/servers.sh`: two complete servers with systemd, made by the installer. `KEEP=1` leaves them, and `AGAIN=1` tries new programs on them.
- `tests/servers-mail.sh`, called by it or alone with `ONLY=mail`: an account's mail goes there and back, with messages, sign-in, webmail, a server that is away, an interrupted move, and attacks from another account.
