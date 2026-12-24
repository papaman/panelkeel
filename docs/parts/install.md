# Installation, updates and removal

One file installs the panel on a clean server and leads to a short setup guide in the browser. The same script stays on the server as the command `panelkeel`.

| Command | What it does |
|---|---|
| `sh panelkeel-VERSION-ARCH.sh check` | Looks whether the server is ready. Changes nothing but the list of packages |
| `sh panelkeel-VERSION-ARCH.sh` | The same checks, a question, the installation, then the one-time address |
| `panelkeel link` | A new one-time address, also if the panel's password is lost |
| `panelkeel update FILE` | A newer version. `FILE.sig` must lie beside it |
| `panelkeel rollback` | Back to the version before the last update |
| `panelkeel repair` | Puts the panel's files back as this version brought them, and sets every service up again |
| `panelkeel remove` | Removes the panel. Accounts stay |

An installation takes about five minutes, and more on a slow connection. If it is interrupted, run the same command again.

## Checks

System, processor, systemd, memory (1 GB, better 2), disk (3 GB), a public address, free ports, and that every package is available. **A server that already runs a web, mail, DNS or database server is refused**, because the panel configures these itself. Notes that stop nothing: a private address, an incomplete host name, no disk quotas, an active firewall. The installer changes neither the firewall nor how disks are mounted.

Only systems on which `tests/install.sh` has passed are accepted (`SYSTEMS` in `deploy/panelkeel.sh`): Ubuntu 24.04, Debian 12 and 13, AlmaLinux 9 and 10, Rocky Linux 9 and 10. On any other it stops at once. See [other systems](systems.md).

## The setup guide

The address works once, for 15 minutes, signs in as root and opens `/setup` on port 2087. It is printed and stored nowhere, and is in no log. Until there is a certificate from an authority the browser warns, so the installer prints the fingerprint to compare.

Steps: a password for the panel, the host name, name servers, automatic certificates, the first account. Each can be left out and changed later. The list is `STEPS` in `crates/web/ui/server/setup.js`: add, remove or move a line. A choice between kinds of use would be one more step there, and `mode` in the answers file.

**There are no special setup operations** that would have to be closed afterwards. The guide uses ordinary functions, which need all privileges of root: `passwd`, `sethostname`, `update_nameservers_config`, `set_autossl_provider`, `createacct`. The screen stays in the menu.

**The panel's password is not the system's root password.** See [sign-in](session.md).

## Without a person

`sh panelkeel-VERSION-ARCH.sh --answers FILE`, with lines `KEY=VALUE`, which are read and never run:

| Key | Value |
|---|---|
| `mode` | `hosting`, the only one |
| `hostname` | Such as `host.example.com` |
| `address` | The public IPv4 address, if the server does not have it itself |
| `nameserver1` to `nameserver4` | Names for new zones |
| `certificates` | `letsencrypt` or `none` (default) |
| `certificate_terms` | `accepted`, needed for `letsencrypt` |
| `admin_password` | At least 12 characters. The file must then belong to root with mode 0600 |

An unknown key stops the installation before it changes anything. No one-time address is printed. If the panel refuses a value, it is installed anyway, the output names the value, and the command ends with 1.

## Updates

The installed version checks the new file's Ed25519 signature before anything in it runs, against `/usr/share/panelkeel/release-key.pem`, on a copy that only root can change. A panel that was built without a key accepts only `--unsigned`. The old package and the state file are kept in `/var/lib/panelkeel/previous`. If the new version does not start, both come back by themselves.

Going back also brings back the state of that time: packages, tokens, settings and domains changed since then are forgotten. It refuses if accounts were created or removed since, unless `--lose-accounts` is given. An older broker never opens a newer state file.

**From the screens** ([software](software.md)) an update does the same, if the package was built with `PANELKEEL_RELEASES`, an https address. There, `deploy/releases.sh FOLDER TIER=VERSION…` puts `releases.json` with its own signature beside the installer files: the version of each tier, and the checksum of each file. A server refuses a list that is older than the last one it saw, because somebody on the way could hide a new version with it. Nothing is published yet, and there is no release key.

`panelkeel repair` installs the package of the running version again and sets every part up, for files that were changed or deleted by accident.

**The first installation has no signature check of its own**: a file cannot vouch for itself. Whoever publishes it must publish its checksum and signature in another place.

## Removal

- With accounts or zones, only the panel's programs go. Websites, mail, databases and DNS keep running with their settings, and installing again brings everything back. `panelkeel-gate` stays, because the websites' PHP is reached only through it. The restricted shell, mailing lists and additional IP addresses stay as well. FTP, webmail and customers' Node.js and Python apps stop, because the panel runs them; the output says so. Sign-ins to mail are no longer protected against guessing.
- `--delete-accounts A,B` deletes them first, and must name every account.
- Without accounts, each part's script gives its service the earlier settings back, and the panel's users and data go. The programs from the distribution stay, and the output names those that came with the panel. PowerDNS is switched off.

## How a part joins

By its files alone. Neither the installer nor the package has a list.

1. `deploy/setup/NN-PART.sh` runs in the order of the numbers, at every installation and update, from `/usr/share/panelkeel` with `$address` set. It must be safe to repeat, and keep the first original of a file it replaces as `FILE.before-panel`. It must not install or start units of the panel: the package brings them, and they start when all parts are ready. Comments among its first lines:

```
# Ports: 21 2085                 must be free before the installation
# Conflicts: vsftpd proftpd-core  packages that must not be there yet
# Packages: vsftpd                all that the part installs: must be available, and is never removed
# Packages(redhat): vsftpd        the same for AlmaLinux and its relatives; Conflicts(redhat) likewise
# StaysWithAccounts: jailshell    a program in /usr/libexec/panelkeel that accounts need without the panel
```

2. `deploy/remove/NN-PART.sh` takes back what it did, in reverse order. Without it, a removal says that this part stays, and keeps the data. Remove your own folders in `/var/lib/panelkeel-PART` there.
3. `deploy/panelkeel-PART.service` (or `.timer`, `.socket`) is installed, enabled and started. A service with a timer or socket of the same name is left to that one. Sockets start first, and keep running during an update. If websites need the unit even without the panel, add `X-StaysWithAccounts=yes` to its `[Unit]`, as in `panelkeel-gate`. If the panel itself starts and stops it, as `panelkeel-lists`, add `X-StartedByThePanel=yes`: then the installer leaves it alone. If something of customers ends with it, name that in `X-StopsWithThePanel=`, as in `panelkeel-apps`.
4. A program of the workspace called `panelkeel-NAME` goes to `/usr/libexec/panelkeel`, any other to `/usr/bin` (and `panelkeel-log` and `panelkeel-backup`, which people use; `jailshell` is the other exception).
5. A system user `panelkeel-PART` is made by the setup script. The broker gets its number as `PANELKEEL_PART_UID`, and a removal deletes it.
6. Files that a program reads while it runs lie in `crates/NAME/files` and go to `/usr/libexec/panelkeel/NAME`.
7. Other files in `deploy/` are found at the same place below `/usr/share/panelkeel`.

## Files

| Place | Contents |
|---|---|
| `deploy/panelkeel.sh` | The command and the installer's head |
| `deploy/package.sh` | Builds the package, the installer and signatures into `target/package`: a `.deb`, or an `.rpm` with `PANELKEEL_FAMILY=redhat`. Publishes nothing |
| `deploy/system.sh`, `deploy/systems/*.conf` | What differs between systems, see [other systems](systems.md) |
| `/var/log/panelkeel-install.log` | What the steps printed, 0600 |
| `/etc/panelkeel/panelkeel.env` | Address and user numbers for the services |
| `/var/lib/panelkeel/package`, `previous` | The installed package, and the one before it |

Functions of this part, in `crates/admin/src/setup.rs`: `install_service_ssl_certificate`, `reset_service_ssl_certificate`, `fetch_service_ssl_components`, `set_autossl_provider`, `disable_autossl`. The host name and the addresses belong to [server](server.md). After a change of the host name, the server asks for a certificate for the new one. The FTP server's certificate follows the same rules.

## Decisions

- **The package only brings files; the script configures.** Setting up services inside a package would run `apt` within `apt`, and an error would leave the package half installed.
- **One file with the package inside**, so that there is one thing to download, check and sign, and no package source to trust for ever.
- **A shell script**, because it must run before anything is installed. The setup screen and the answers file use the same API functions, so there is one set of rules.
- **State files keep the version that wrote them last.** An older program would drop what it does not know.

## Test

```
PANELKEEL_VERSION=0.0.2 cargo build --release
PANELKEEL_VERSION=0.0.3 CARGO_TARGET_DIR=target/next cargo build --release -p panelkeel-broker
sudo PANELKEEL_E2E=1 PEBBLE=/opt/pebble/pebble tests/install.sh
```

For another system add `IMAGE=debian:13` or, for example, `IMAGE=almalinux:9`. Programs run only where the C library is as new as where they were built, so **build releases on AlmaLinux 9**, in a container with `CARGO_TARGET_DIR=target/alma9`, and test with `BUILT=target/alma9`. That build runs on all accepted systems. `PREPARE=FOLDER` copies a folder into the image and runs its `prepare.sh`, for example to name a proxy.

It needs Docker and starts a clean system with systemd in a container. It breaks files, signatures and a new version on purpose, and reads the panel's secrets from another account. What a container cannot show (restarts, IPv6, disk limits) is in `tests/install-vm.sh`. **Not tested:** a real authority, a server behind a router.

## What does not work

- What is missing on AlmaLinux: see [other systems](systems.md).
- ARM processors: refused, only because nobody built and tested it.
- No download address, no automatic updates, no notice of a new version.
- Websites and mail go on during an update. Customers' Node.js and Python apps stop for its duration (about 10 to 20 seconds in the tests).
- Only one step back.
- A panel whose removal could not set back one part keeps its data, but the command is gone: install again and repeat.
