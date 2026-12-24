# More users for one account: team users and subaccounts

A **subaccount** is one name and password for a mailbox, an FTP login and a [web disk](webdisk.md). A **team user** is a subaccount that can also sign in to the panel as `name@main-domain`, where roles decide what opens.

## What works

- **UAPI `Team`** (17), **`TeamRoles`**, **`UserManager`** (11), `TwoFactorAuth/get_team_user_configuration`. Ours, in `conformance/panelkeel.json`: `PanelKeelTeam/get_history`, `get_me`, `change_me`.
- **Sign-in** with a password, a session or an API token of one's own, with one's own two-factor sign-in, language and contact addresses. Fewer roles, a suspension, an end date or a removal count at once, in open sessions too.
- **A link to choose a password**, by email, for a new user or a forgotten password. It works once, for 3 days (undocumented how long).
- **History** of every function that was called, if the setting `enable_api_log` is on. 7 team users with a role per package without another number (`max_team_users`).
- **Existing logins** can be joined into a subaccount and separated again.
- **Screens** on port 2083: “Team”, “Team user”, “What the team did”, “Users and their services”; “Your details” under “Password and sessions” for team users.

## What a team user may do

Nothing is open unless `crates/broker/src/access/team.rs` says so. The broker checks it before every operation, so screens, functions, the older API and downloads all obey it. `crates/broker/src/people/open/ROLE.txt` lists every operation that a role reaches: a test fails when a change opens another one. **Read such a difference with care.**

| Role | Opens | What it amounts to |
|---|---|---|
| `email` | Mailboxes, forwarders, mailing lists, spam, mail records, zones | Can set a new password for any mailbox and read it. Documented: the whole zone editor, not only mail records, so they can point the domain elsewhere. The screen says so |
| `database` | Databases, their users, their backups, PHP version and known PHP settings | Can change what a website keeps in its database, so often becomes its administrator |
| `web` | WordPress, PHP, backups, statistics, logs, redirects | **Can run programs as the account**, so reaches its files and databases |
| `admin` | Everything except the team, other users, calendars, and the owner's contact addresses and warnings | The same, with all tools |

- Without `web` or `admin`, whatever could run a program or take the whole account away is closed: pipes to programs, PHP settings as free text, full backups, sending the account to another server.
- Only the owner manages users. Programs of the account cannot, because `web` and `admin` can write such programs. Root can, with `uapi --user`.
- Every team user can read which PHP versions there are, the account's domains, usage, contact addresses, and which warnings are on. When the owner signed in is closed to them.
- A team user's sign-in counts as one of the account for the owner's messages about sign-ins.
- **A contact address should lie outside the account**: whoever reads the mail there can set the password. The screen says so.

## What does not

- `twofactorauth_get_tfa_config_for_user` and `twofactorauth_set_tfa_config_for_user` (API 1) are refused: they hand out the secret of somebody's two-factor sign-in, which never leaves the broker.
- A team user has no database user of their own. They use the account's sign-in to the database tools.
- The history has names of functions, not their parameters. It keeps at most 2 MB of the newest steps for an account, and the screen shows 1,000.
- Archives of an account hold neither its team nor its other logins.
- `set_locale` takes only languages that the screens have.
- No documentation of: what `services` in `list_team` holds (`1` and `0` here), dates that are not set (0), the password (`********` or empty), `format=hash` (by name).
- `UserManager/list_users` also shows the account's own user, with the type `cpanel`.

## Files

| Place | Purpose |
|---|---|
| `people` in `/var/lib/panelkeel/state.json` | Users, roles, hashes of passwords and links |
| `/var/lib/panelkeel/team/ACCOUNT.log` | The history |
| The state of mail, FTP and web disk | Their logins stay with them. This part passes on a new password |

## Decisions

- **A closed part does not close a screen.** `ResourceUsage/get_usages` and `Variables/get_user_information` leave out what a role or package does not have, and name it in a warning.
- **A suspended team user gets no new password**, as documented. Their mailbox, FTP and web disk are closed too.
- `add_team_user` without a password sends a link. If the mail cannot be sent, the user exists and the answer says so.

Test: `sudo PANELKEEL_E2E=1 tests/team.sh`. It needs the mail servers. Each role tries what it must not.
