# Sign-in, sessions and single sign-on

Customers reach their account on port 2083 and with the `uapi` command. A billing system opens a customer's panel without a password.

## What works

| Way in | Port | Who |
|---|---|---|
| `Authorization: whm root:TOKEN` | 2087 | root's API tokens |
| `Authorization: cpanel USER:TOKEN` | 2083 | an account's API tokens |
| `Authorization: whm RESELLER:TOKEN` | 2087 | a reseller's API tokens |
| HTTP Basic, or the form at `/login/` | 2083, 2087 | accounts and their [team users](team.md) (`name@main-domain`); root and resellers on 2087 |
| The form at `/login/` | 2096 | mailboxes, for [webmail](webmail.md) only |
| The buttons under the form | 2083, 2087, 2096 | whoever connected an identity [from another provider](external.md) |
| Cookie together with `/cpsess##########/` | 2083, 2087 | sessions |
| `uapi`, `whmapi1` on the server | | the account that runs it, root |

- API 1: `create_user_session` (services `cpaneld`, `whostmgrd` and `webmaild`), `uapi_cpanel`, `cpanel` with API version 3.
- UAPI: `Tokens` (create_full_access, list, rename, revoke), `ActiveSessions/list_active_sessions`, `Variables/get_user_information`, `ResourceUsage/get_usages` (disk usage only).
- UAPI output controls `api.filter`, `api.sort`, `api.paginate`. UAPI documents no `api.columns`; it gives a warning.
- Ports 2082, 2086 and 2095 only redirect to 2083, 2087 and 2096, as the documented default does.
- `Users/change_password`: needs the current password, counts wrong ones like a sign-in, and ends every session.
- After sign-in come the [screens](screens.md).

## What does not

- Uploads, and `create_user_session`'s `app`, `locale` and website builder values (the answer names those that had no effect).
- Values left out because nothing here answers to them: three in `get_user_information` (`cpanel_root_directory`, `created_in_version`, `last_modified`).
- Notifications, DKIM, SPF and backups are reported as off. **A part that adds one must change `crates/uapi/src/account.rs`.**

## Rules

- **Account users have no privileges.** `gate` lets them use only operations that check `may_use(account)`, and harmless ones. New operations are closed until listed. Parts (`Dns`, `Ssl`, `Db`) must check every operation themselves.
- **Read-only tokens** may use only the operations in `only_reads`. A part adds its reading operations there.
- **Sessions** live in the broker's memory, by hash. They end after 15 minutes without use (documented for single sign-on), after 12 hours, on sign-out, on suspension, on removal, and when the password changes, also outside the panel. A restart of the broker signs everyone out.
- **A mailbox is not an account.** A webmail session reaches its own mailbox and what [webmail](webmail.md) lists, nothing else, even where the mailbox has the account's name.
- **A session is tied to its address**, the documented default. An IPv6 /64 counts as one address.
- **A sign-in address** works once, for 15 minutes. It gives a new session with a new secret and the same security token, because the documented scripts rely on that token. `goto_uri` leads to one of the panel's own screens after it; any other value is ignored.
- **`whostmgrd` addresses** for root need all privileges, not only `create-user-session`. Otherwise a billing system's token could become root. For a reseller they need `create-user-session` and `panelkeel-resellers`, and all privileges if the reseller has them.
- **Passwords** are checked against `/etc/shadow` in the broker (SHA-256, SHA-512, yescrypt), outside its lock. Too many failures block an address, and a user can add a code from a phone: see [security](security.md). Every refusal has the same answer and takes at least 0.2 seconds. The log says when an attempt was blocked.

- **Root can have a password for the panel alone.** `passwd user=root` (at least 12 characters) sets it. It opens port 2087 only. The system's root password does not change: it still opens SSH and the console, but from that moment not the panel. Every other session of root and every unused sign-in address ends. If it is lost, `panelkeel link` on the server prints a one-time address, and the setup guide sets a new one.

## Decisions

- **The cookie belongs to one `/cpsess…/` path.** Browsers do not separate cookies by port, so a cookie for the whole host would reach a customer's website on the same name. `SameSite=Lax`, because `Strict` loses the cookie when a billing system sends the customer here. The security token stops requests from other sites.
- **No `WWW-Authenticate` and no `Strict-Transport-Security`.** The first would make browsers remember passwords and add them to requests from other sites. The second would force HTTPS on customers' own sites.
- **A second socket for customers**, `/run/panelkeel/user.sock` (0666). It takes two questions: who am I, and run this API function. The broker takes the user id from the kernel and starts `panelkeel-function` as a user of its own, with limits on time and memory. Only that program sends operations, always in the name of this account. So a customer cannot go around what belongs to a function, such as a hook, and root does not work on the customer's text. It costs about 5 milliseconds. Two requests per user run at once; `uapi` waits up to 30 seconds for a free place. The main socket stays 0600. A customer's PHP can use this socket too, but only for that account.
- **`/execute/…` returns the bare result**, and `uapi` adds `apiversion`, `func` and `module`. The specification shows the wrapper for both; the bare form over HTTP is from general knowledge and not confirmed by a public page.
- **RustCrypto's `sha-crypt` and `yescrypt`** instead of the system's `libcrypt`, which would need unsafe code. Older hashes (MD5, bcrypt) are refused.

## Files and settings

| Name | Purpose |
|---|---|
| `/run/panelkeel/broker.sock`, `/run/panelkeel/user.sock` | `PANELKEEL_SOCKET`, `PANELKEEL_USER_SOCKET` |
| `PANELKEEL_FUNCTION_UID` | The user that runs functions for customers' commands |
| `PANELKEEL_CUSTOMER_ADDRESS`, `PANELKEEL_ADMIN_ADDRESS` | Encrypted ports, 0.0.0.0:2083 and 0.0.0.0:2087 |
| `PANELKEEL_CUSTOMER_PLAIN_ADDRESS`, `PANELKEEL_ADMIN_PLAIN_ADDRESS` | Redirecting ports, 0.0.0.0:2082 and 0.0.0.0:2086 |
| `state.json`, `session.tokens` | Hashes of the accounts' API tokens |

Proof: `sudo PANELKEEL_E2E=1 tests/session.sh`.
