# Web disk, calendars and address books

Files as a drive (WebDAV) on ports 2078 and 2077, calendars and tasks (CalDAV) and contacts (CardDAV) on 2080. Port 2079 redirects to 2080.

## What works

- **Web disk**: the account's name and password open the whole home. More logins, each with its folder, to read or to change. The program `litmus` passes all its groups. Large files are streamed, and can be read in parts.
- **UAPI `WebDisk`** (7), API 2 `WebDisk`; **digest sign-in**: UAPI `Passwd` and API 1 `has_digest_auth`, `set_digest_auth`.
- **Port 2077, without encryption**, only with digest sign-in, for programs that cannot do better. The password is never sent, but the files can be read on the way.
- **Calendars, tasks and contacts** for the account and every mailbox, with the mailbox's password. A first calendar and address book are made by themselves. Sharing to read or to change; one address book for all.
- **UAPI `CPDAVD`** (6), **`CCS`** (5), **`DAV`** (6).
- **Screens**: “Web disk”, “Calendars and contacts”, “Calendar sharing” on port 2083; “Web disk encryption” on 2087. Settings: `cpdavd_caldav_upload_limit` (MB for one entry, 10), and `webdisk_tls_protocol` and `webdisk_tls_ciphers`, our own names, used within 15 seconds.

## What does not

- **A listing of all folders below a folder at once** (`Depth: infinity`) is refused, as the standard allows.
- Calendars: no `sync-collection` (programs compare tags instead), no free and busy times, no invitations by mail. `expand` is answered with 501. No ActiveSync. A calendar belongs to one of `calendar`, `tasks` or `addressbook`.
- **Locks are in memory**, one set for each login: a restart forgets them, and two logins on the same folder do not see each other's.
- **With two-factor sign-in, the account's password alone still opens the web disk**, as it does FTP: these programs cannot ask for a code.
- Only TLS 1.2 and 1.3, and six ciphers for 1.2. At least one for RSA and one for ECDSA keys must stay.
- Archives of an account hold the files of calendars, which lie in the home, but neither shares nor logins of the web disk.
- The calendars of a deleted mailbox stay in `~/.caldav`.

## How it works

`panelkeel-web` speaks the protocols and decides nothing. The broker checks the password of every request, chooses the folder, and starts `panelkeel-files` ([files](files.md)), which locks itself into the home, becomes the customer, and keeps to that folder without following links out of it.

| Place | Purpose |
|---|---|
| `webdisk`, `calendars` in `/var/lib/panelkeel/state.json` | Logins, hashes, shares |
| `~/.caldav/LOGIN/` | Calendars and address books, one file for each entry |
| `PANELKEEL_WEBDISK_ADDRESS`, `PANELKEEL_WEBDISK_PLAIN_ADDRESS`, `PANELKEEL_CALENDARS_ADDRESS`, `PANELKEEL_CALENDARS_PLAIN_ADDRESS` | Other addresses for ports 2078, 2077, 2080 and 2079 |

## Decisions

- **Digest sign-in is off until somebody asks for it**, because the server then keeps a second key made with MD5, which opens the web disk. It ends when the password is changed without it. For the account's own login the present password is needed.
- **A read-only login cannot lock**, or it could keep others from working.
- **Files never run in the server's name**: downloads come with a policy that allows nothing.
- `readonly` left out when sharing means read only, with a warning. Undocumented.
- A folder is taken inside the home: `../../etc` becomes `etc`, as documented. `destroy=1` deletes the folder as the customer.
- Guessed passwords count for the same protection as at the panel ([security](security.md)).

Tests: `sudo PANELKEEL_E2E=1 tests/webdisk.sh` (needs `litmus`) and `tests/calendars.sh` (needs the mail servers; with the Python package `caldav` it also uses that). Not tried: the drives of Windows and macOS, and phones.
