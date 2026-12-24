# Hooks

The server's owner registers programs that run before or after something happens. A program in the stage `pre` can refuse it.

## What works

- **Commands:** `/usr/local/cpanel/bin/manage_hooks` (`add`, `delete`, `describe`, `list`, `fullhelp`) and `/usr/local/cpanel/scripts/hook`, which raises an event by hand.
- **API 1:** `list_hooks`, `edit_hook`, `reorder_hooks`, `delete_hook`.
- **Scripts** of any language, with JSON on standard input and `1 message`, `0 message` or `BAILOUT message` as the answer. **Perl modules** in `/var/cpanel/perl5/lib`, with `describe`.
- **Settings:** `blocking`, `weight`, `check`, `rollback`, `escalateprivs`, `notes`, `enabled`.
- **Events of the server:**

| Category | Events |
|---|---|
| `Whostmgr` | `Accounts::` Create, Modify, Rearrangeacct, Remove, SiteIP::set, change_package, set_shell, suspendacct, unsuspendacct; `AccountEnhancements::` Assign, Unassign; `Domain::` addsubdomain, delsubdomain, park, zone_add, zone_remove; `ParkAdmin::` park, unpark; `Packages::verify_input_data`; `SSL::installssl`; `AutoSSL::installssl`; `TweakSettings::Main`; `Transfers::Session`; `RemoteMySQL::activate_profile`; `Server::Type::Change::` disable, enable; `Lang::PHP::` the four functions that change versions and settings |
| `ModSecurity` | The 26 functions that change rules, rule sets and settings |
| `PkgAcct` | Create (`pre`, `preFinalize`, `postFinalize`), Restore (`postExtract`, `post`) |
| `System` | Backup, upcp |
| `Stats` | RunAll, RunUser |
| `Log::Retention` | pre_deletion, post_deletion |
| `DiskQuota` | warn, critical, fail |
| `ConvertAddon` | ConvertAddon::convert_addon |
| `Passwd` | ChangePasswd |

- **Events of functions:** `Cpanel`, `UAPI::Module::function` and `Api2::Module::function`, for every function that exists here. Our own screens call the same functions, so they raise them too.

## What does not

- Other events. A hook for one is registered, because a later version may raise it, and the answer says that it will not run. They belong to things that this server does not have: a PHP handler of choice, versions of packages of the panel's own.
- A hook of a restore gets no folder with the unpacked archive: the files come from a customer, and a program of root must not work in it.
- The event of an update cannot refuse it: it runs in the updater, after the new version was checked.
- `Accounts::Create` has no password in its data: the documentation does not mention one.
- API 1 (`Api1::…`) and the events of mail.

## Rules

- **Only root registers hooks**, not customers, not resellers, not API tokens with some privileges.
- **The program must belong to root**, and nobody else may be able to change it or a folder above it. The runner checks this before each start and follows links by itself. A program that no longer passes does not run.
- **Hooks of server events run as root**, hooks of an account's functions as that account. `escalateprivs` gives root's rights to a script, never to a module, as documented.
- **Values come from customers.** A hook program must treat them as text: never paste them into a shell command or a query.
- **Nothing runs for a stranger.** Rights are checked before a hook runs, and again when the operation runs.
- **A blocking hook that cannot start or does not finish refuses the event.** Undocumented; the owner wanted it asked first. Other failures only reach the log.
- **Limits:** 150 seconds for all hooks of one stage, 1 MiB of output each, 8 at once for one account.

## Decisions

- **A service of its own, `panelkeel-runner`.** The broker has no network and a closed file system, which hooks need. The runner takes a path and arguments, never a shell line, gives a clean environment and no inherited files, and kills the whole process group at the time limit. It asks the kernel who is calling and accepts only root.
- **The broker's lock is free while a hook runs**, so a hook may call the panel's commands.
- **A program's arguments are split at spaces.** Quotes mean nothing, because no shell reads them.
- **Passwords, private keys** reach a hook only where the documentation says so, on standard input. The log has neither data nor arguments.
- **AutoSSL:** a certificate that a hook refuses counts as a failed attempt, so that it is not asked for again at once.

- **Functions of the server that several operations make up** (`modifyacct`, PHP, ModSecurity) raise their event in the program that answers the function, with a ticket from the broker. The broker checks the caller's right first and hides passwords.
- **Archives:** the hook of a backup or a download runs as the account, that of a move between servers as root.

## Files

| Name | Purpose |
|---|---|
| `/run/panelkeel-runner/runner.sock` | `PANELKEEL_RUNNER_SOCKET`, for root only |
| `/var/log/panelkeel-runner` | What ran, as whom, and how it ended |
| `/var/cpanel/perl5/lib` | Perl modules |
| `/usr/libexec/panelkeel/panelkeel-extensions` | The commands above, under their documented names |

Proof: `sudo PANELKEEL_E2E=1 tests/hooks.sh`. The systemd unit was not tested: the test machine has no systemd.
