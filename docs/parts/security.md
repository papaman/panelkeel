# Security

Guessing passwords ends early, a stolen password is not enough, customers keep to their own files on the command line, and attacks on websites are filtered.

## What works

| Protection | For whom | Default |
|---|---|---|
| Sign-in protection for the panel, SSH, SFTP, FTP and mail | everyone | on |
| Two-factor sign-in with a phone app (6 digits, 30 seconds) | each customer, resellers, and root | offered, each user turns it on |
| Password strength from 0 to 100, for all or for each kind of password | the administrator decides | 65 on a new server |
| Restricted shell | customers whose package allows a shell | instead of a full one |
| Blocked visitors | each customer, for all their websites | nobody |
| ModSecurity with the OWASP rules | the administrator; each customer can turn it off for a domain | on |

- API 1: 16 `cphulk` functions, 9 `twofactorauth_*`, `get_password_strength`, `getminimumpasswordstrengths`, `setminimumpasswordstrengths`, `modsec_*`. `modifyacct` with `HASSHELL` or `SHELL`.
- UAPI: `BlockIP`, `DenyIp`, `ModSecurity`, `PasswdStrength`, `TwoFactorAuth`, `SSH/get_shell`.

Resellers use two-factor sign-in themselves, see who of their customers has it, and turn it off for one who lost the phone (`cpanel-api`). They give their customers the restricted shell (`allow-shell`), never a full one. The rest belongs to the administrator. Each customer tool is a [feature](resellers.md): `twofactorauth`, `ipdeny`, `modsecurity`. Whoever loses the feature `twofactorauth` keeps a second factor that is on, and can turn it off.

The screens for all of it are in [screens](screens.md).

## A way back in for the administrator

On the server's console, as root: `panelkeel-rescue`. It ends every block, also in the firewall, turns off two-factor sign-in for root, lets root sign in from everywhere, and removes the rules for ports. `panelkeel-rescue 203.0.113.5` also makes sure that this address is never blocked. The panel cannot lock the console itself. `whmapi1` on the server needs no password and no code.

## Limits of the sign-in protection

| Failures | Within | Effect |
|---|---|---|
| 5 from one address | 15 minutes | The address is refused for 15 minutes |
| 30 from one address | 6 hours | Refused for a day, and dropped by the firewall |
| 15 for one user name, from this server itself | 5 minutes | The name is refused, for attempts from this server |

All are settings (`save_cphulk_config`). By default a user name is never blocked for the outside, because anyone could then lock out anyone. Root counts for names only if the administrator says so.

- **The same wrong password counts once** for each address and user, so an old mail program locks nobody out.
- **This server's own addresses are never blocked as addresses**, or one account could lock out all websites. The price: an account can block another's name for sign-ins from this server.
- **An attempt counts before its password is checked**, so many at once gain nothing. If it was right, it no longer counts.
- An IPv6 /64 counts as one address. A list names addresses that are never blocked, and a second one those that always are.
- Blocks are kept in memory. A restart of the broker ends them, except those in the firewall, which it writes again without them.
- **If the protection itself fails, SSH and mail go on without it.** The other choice would be a server that nobody can enter.

## Two-factor sign-in

- The code is asked for after the password, on the panel's page. The second step is bound to the address, lasts 5 minutes and allows 5 tries, 20 in an hour. A code works once.
- It is asked for after a [sign-in with another provider](external.md) too.
- **Programs that send a password no longer work for that user**; they need an API token. FTP, SSH and mail have no second step.
- The secret never leaves the broker after it is set, so `twofactorauth_get_tfa_config_for_user` and `twofactorauth_set_tfa_config_for_user` do not exist here. An administrator can only remove a user's.
- Turning it on needs a code, so nobody locks themselves out with a wrong clock. `twofactorauth_disable_policy` rests it for everyone and keeps the secrets.

## Restricted shell

`/usr/libexec/panelkeel/jailshell` starts `bubblewrap` as the customer, never as root. The customer sees `/usr`, a few files of `/etc`, their own home and their own programs; not other accounts, `/var`, the panel's settings, or what others run. SFTP, `scp`, `rsync` and Git work through it. `~/tmp` is their `/tmp`.

- `modifyacct SHELL=/bin/bash` gives a full shell and needs every privilege.
- SSH forwards nothing for accounts, because a tunnel would come from inside the server.
- **It limits the shell only.** Programs that PHP or a mail filter starts run as the account, without this view.

## Blocked visitors

Addresses, networks and ranges, at most 1000 networks for each account, written into its Apache sites. Names are refused, because a name can lead elsewhere tomorrow. It does not affect mail or FTP.

## ModSecurity

The OWASP rules can refuse a harmless request, for example from a website's own editor. The customer then turns the filter off for that domain, or root turns off the one rule that the log names.

Rules of the administrator are tried by Apache before they are used, and the old ones come back if it refuses. Changes to rules wait until they are deployed; settings work at once. Rules that run programs, read files or load Lua are refused, because Apache reads them as root.

Sets of rules from other providers, a virus scanner, advice and more settings of the server are in [protection](protection.md).

## What does not work

- The screen can unblock one address, but a user name only together with everyone else, as the API does.
- The screens do not show the strength for FTP, web disk and other uses that nothing here has. The API does.
- Messages to the administrator, commands after a block, and blocking by country. Asking for them is refused.
- A new part that checks passwords calls `guard::begin` before and `guard::succeeded` after.
- `minpwstrength` is not a [setting](settings.md) of its own. Use the strength functions.
- Weak passwords that exist already stay.
- **Never tested: the systemd units, the AppArmor profile and the setup on a real server.** The test machine has neither.

## Files

| File | Purpose |
|---|---|
| `/etc/panelkeel/policy.key` | Key between Dovecot and the protection |
| `/etc/ssh/sshd_config.d/00-panelkeel.conf`, two lines in `/etc/pam.d/sshd` | SSH; the old PAM file is beside it as `sshd.before-panel` |
| `/etc/panelkeel-mail/dovecot-guard.conf` | Mail. Exim asks Dovecot, so it is covered too |
| `/etc/panelkeel-waf` | ModSecurity |
| `/etc/apparmor.d/panelkeel-jailshell` | Lets the shell make its own view on Ubuntu 24.04 |
| nftables table `inet panelkeel_guard` | Addresses that are dropped. No other rule is touched |
| `panelkeel-guard.service` | `panelkeel-login-guard serve`, on 127.0.0.1:579 for Dovecot, without rights |

`PANELKEEL_GUARD_UID` and `PANELKEEL_GUARD_SOCKET` give that program its own socket, where it can only ask about sign-ins.

Proof: `sudo PANELKEEL_E2E=1 tests/security.sh`, on a machine without systemd. It signs in to real SSH, mail and web services from other addresses.
