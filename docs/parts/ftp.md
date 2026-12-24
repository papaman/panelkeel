# FTP accounts

## What works

- **UAPI `Ftp`**, all 20 functions, and **API 2 `Ftp`**: `addftp`, `delftp`, `listftp`, `listftpsessions`, `listftpwithdisk`, `passwd`, `setquota`. The screen "FTP accounts" uses them.
- The account's own name signs in with the account's password and sees the whole home folder. Other logins are `name@domain`, have their own password, and see only their folder.
- Limits in megabytes per login, the package's `maxftp`, sessions with their transfers, and ending them.
- Encryption (explicit TLS) if the visitor's program asks for it.
- **A public folder** (`set_anonymous_ftp`): everyone reads `~/public_ftp` as `anonymous@DOMAIN`, with any password. Its welcome message is `public_ftp/.banner`. The screen is "Public FTP folder".
- Who is connected, since when and what they do, and disconnecting a login: the screen "FTP connections".
- Suspended accounts cannot sign in with any login. Logins go with their account or domain; their folders stay.

## What does not

- **No uploads without a password.** `set_anonymous_ftp_incoming` refuses `set=1`: strangers would store harmful files on the server.
- `anonymous` without a domain, because it says no account. Archives of an account do not have the choice.
- No login for log files (`logaccess`), and no FTP account for each addon domain.
- Encryption is offered, not required. The certificate is self-signed until the server gets one for its name ([certificates](ssl.md)), so programs warn about it until then.
- `get_ftp_daemon_info` says `login_without_domain: 0`: only the account's own login has no domain.
- FTP transfers are not counted as bandwidth.

## How it works

Pure-FTPd runs as `panelkeel-ftp` and knows no users. For each sign-in it asks the broker over `/run/panelkeel/ftp.sock`, which only root can open. The broker checks the password and answers with a user, a group, a folder and a limit. The server then locks the session into the folder (`chroot`) and becomes the account's user.

The broker hands the folder over open, so that a customer who exchanges it for a link in between gains nothing. The server of AlmaLinux and Rocky Linux is built with `virtualchroot`: it has no real lock, and finds each file by its whole path with the account's rights. There (`FTP_FOLDERS=mounted` in `deploy/systems/redhat.conf`) the broker mounts the folder at `/run/panelkeel/ftp-folders/NAME/folder`, only among the mounts of the FTP server and behind a door for this account's group, compares it with the open one, and takes it away when the session ends. If the broker stops, these sessions lose their folder and have to sign in again. Visitors get a mount in which links lead nowhere.

| File | Purpose |
|---|---|
| `deploy/panelkeel-ftp.service` | The server's options. There is no other settings file |
| `/etc/panelkeel/ftp.pem` | Key and certificate |
| `state.json`, `ftp` | Logins with their hash, folder and limit |
| `FOLDER/.ftpquota` | Files and bytes that count towards the limit. The server keeps it up to date |
| `/var/log/panelkeel-ftp/transfers.log` | Every file that went over, for “Logs to download”. Only root reads it. Kept for 30 days by `/etc/logrotate.d/panelkeel-ftp` |
| `~/.banner` | The welcome message, for the account's own login |

Ports: 21, and 49152 to 65534 for transfers. A firewall must let both in.

## Decisions

- **The broker answers sign-ins, instead of a password file for the server.** No password is stored twice, and a suspension or a new password works at once. While the broker is away nobody can sign in.
- **A service of our own.** The package's own service falls back to the system's users if it does not find our socket.
- **The server gets an open folder, not a name.** It enters the folder as root, past the closed doors of other homes. With a name, a customer who exchanged the folder for a link at the right moment got into the websites of another account and read what is open to the web server there. So the account's own user looks the folder up, the broker opens it without following links, and a small process without any rights holds it for ten seconds. The server enters through `/proc/NUMBER/fd/0` of that process.
- **Visitors are the user and group 65533**, which own nothing, and see the folder through a mount in which the kernel refuses every change. So files that are closed to others stay closed, and folders that are open to all cannot be written to.
- **Sessions are matched by process.** The server's list contains names of files that a visitor chooses, so a line counts only if its process works for the account.
- **Guessing** and weak passwords are limited by the [security part](security.md), together with sign-ins to the panel, mail and SSH.
- A new password and a deletion end the login's open sessions.
- `delete_ftp` with `destroy=1` refuses if a website or another FTP account uses the folder too. Undocumented.
- `add_ftp` without `homedir` makes a folder with the login's name, `addftp` of API 2 uses the home folder. Both as documented.
- The limit counts what the server saw. The panel counts again when a limit is set, and shows the real size.

Test: `cargo build --workspace && sudo PANELKEEL_E2E=1 tests/ftp.sh`. It runs the server with the options and rights of the service, uses it with curl and lftp, and attacks one account from the other.
