# The panel's log

A record of everything the panel is asked to do, what it did and how that ended, so that a fault can be traced afterwards. Always on; detailed notes can be added while looking for a fault.

```
panelkeel-log                          # the last day, from every program, in the order of time
panelkeel-log example.com              # every request that mentions it, from beginning to end
panelkeel-log --problems --since=7d    # what failed or was refused
panelkeel-log --follow                 # keeps showing new entries
panelkeel-log --debug=on               # detailed notes, at once and without a restart; then --debug=off
```

**Every request has a number.** It is the same in the web service, the broker and the programs they run. Answers carry it in the header `X-PanelKeel-Request`, and the text of an internal error names it, so someone with a problem can say which request it was.

The administrator has the same search as a screen on port 2087, "Panel log", with the 500 newest entries.

## What is recorded

| Entry | Contents |
|---|---|
| `request` | Web: address, function, names of the parameters, status, result and reason, time taken |
| `operation` | Broker: who asked and how they signed in, the operation with its values, result and reason, time taken |
| `command` | A program that changes the system: arguments, result, its error output |
| `message` | Faults, undone changes, certificates requested and received |
| `start`, `crash` | Start of a service; the place in the code where it failed |
| `left out` | How many entries one source caused beyond its share |

Detailed notes add: the beginning of every operation and command (an operation that never ends shows there), every configuration file written or deleted, programs that only ask, and files of the screens. Database statements are never recorded, only that the client ran.

## Files

| File | Purpose |
|---|---|
| `/var/log/panelkeel/broker-<day>.<n>.log` | The broker's entries. Only root can read them |
| `/var/log/panelkeel-web/`, `/var/log/panelkeel-autossl/`, `/var/log/panelkeel-gate/`, `/var/log/panelkeel-greylist/` | The same for the web service, for automatic certificates, for the way to PHP and for greylisting, each closed to other users |
| `/etc/panelkeel/debug-log` | Detailed notes are on while this file exists |

One JSON object per line, days and times in UTC; `panelkeel-log` shows the server's time. A file holds at most 20 MB. Each program keeps 30 days and at most 20 files, whichever is less. Files older than that go when the next one is opened. Problems also go to the system's journal. Without a log folder, or if it cannot be written, everything goes to standard error and requests go on.

## Decisions

- **No values of web parameters**, only names, and no names without a value: a password sent in a wrong form looks like one. The broker's entry has the values, where `Secret` hides passwords and tokens.
- **Quoted values over 150 characters become their length**, and `-----BEGIN` blocks go, because a customer can paste a private key into any field. Long DNS records are therefore not readable in the log.
- **An unknown name at a sign-in is not recorded**, because some people type their password there. The address is.
- **Each customer or stranger gets 120 broker entries and each address 600 web entries a minute.** Otherwise one of them could push everybody else's entries out. The administrator's operations, programs and faults are always recorded.
- **Only the panel's own programs may name a request.** Customers on the open socket always get a new number.
- **`panelkeel-log` trusts no file.** The web service's folder belongs to an unprivileged user, so links, pipes and other users' files in it are left out, and control characters are escaped.
- **Our own files instead of the journal alone**, because the journal depends on the distribution and may be lost at a restart.
- **No renaming and no logrotate.** A new name per day needs no signal to a running service.

Use `panelkeel_log::error!`, `warn!`, `info!` or `debug!` in new code instead of `eprintln!`, and `record::Command` for a new way to run a program. Never put a secret in a message or an argument.

## What does not work

- Customers cannot see their own entries.
- The log files that other tools read (access, sign-in, session, API and accounting logs in their documented places and forms) are not written yet.
- The limits above are constants in `crates/log`, not settings.
- Entries of a removed account stay until their 30 days are over. They can hold its domain, contact address and visitors' addresses of the panel.
- Services keep their own logs: Apache and PHP ([websites](websites.md)), PowerDNS and MariaDB.
- `LogsDirectory` in the systemd units was not tested: the test machine has no systemd.

## Test

`sudo PANELKEEL_E2E=1 tests/log.sh` follows real requests through the log with detailed notes on, searches all files for passwords, tokens, sessions and a private key, and attacks the log from a customer's account and from the web service's user.
