# The server itself

Services and their recovery, health, host name and time, IP addresses, messages to the administrator, and the screens for them on port 2087.

## What works

| Task | Functions |
|---|---|
| Services: state, restart, switch on and off, watch | `servicestatus`, `restartservice`, `configureservice`, `enable_monitor_all_enabled_services` |
| Health | `getdiskusage`, `get_disk_usage`, `system_needs_reboot`, `reboot` |
| Host name and name servers | `sethostname`, `setresolvers` |
| Addresses | `listips`, `listipv6s`, `addips`, `delip`, `setsiteip`, `get_shared_ip`, `get_public_ip`, `nat_set_public_ip` |
| Messages | `update_contact_email`, `get_all_contact_importances`, `get_` and `set_application_contact_importance`, `get_` and `set_application_contact_event_importance` |
| For customers | `ServerInformation/get_information` (UAPI) |

Our own functions, because the documentation has none that answer these questions. They may change:

| Function | Gives or does |
|---|---|
| `panelkeel_services` | Each service, with what is wrong with it and what shares its program |
| `panelkeel_health` | Load, memory, uptime, busiest programs. Never their arguments, which can hold passwords |
| `panelkeel_addresses` | Every address with its public address, its name in public DNS when somebody last looked, and accounts |
| `panelkeel_server_identity`, `panelkeel_set_time_zone` | Name, time, zones, name servers |
| `panelkeel_settings` | Every [setting](settings.md) with its type and limits |
| `panelkeel_log`, `panelkeel_set_debug_log` | The [log](log.md) |
| `panelkeel_send_test_message` | Hands a message to the mail server |

**Recovery.** Every `chkservd_check_interval` seconds the broker looks at each watched service. One that has stopped is started again at once. One that runs but does not answer is restarted after `tcp_check_failure_threshold` checks. The administrator gets one message when that happens, one if it fails, and one when it works again. The same check reports full disks, programs that were ended because the memory was full, and puts back addresses that disappeared.

**A change of the host name** goes to the kernel, `/etc/hostname`, `/etc/hosts` and the mail server. If the mail server refuses it, everything is as before.

## What does not

- The certificate of the panel and the mail server does not follow a new host name.
- `configureservice` refuses `exim-altportnum`; `get_disk_usage` refuses `cache_mode=off`; `nat_checkip` is missing, because it needs a server outside.
- Additional addresses are IPv4 only here; those of accounts over IPv6 are in [ipv6](ipv6.md). The main address cannot be changed here, only at the provider and in the system.
- Messages go by email only. If mail itself has failed, they wait in its queue.
- Services outside the table in `crates/broker/src/server.rs` are not known. Services that share a program (IMAP, POP3 and delivery) can only be switched off together, in the system.
- No history of load and memory.
- `setresolvers` works with `systemd-resolved` or a plain `/etc/resolv.conf`. A file that NetworkManager, resolvconf or a DHCP client writes is refused, not overwritten.
- Tested on Ubuntu 24.04 only. A real restart of the machine was tested up to the moment when it stops.

## Files and services

| | |
|---|---|
| `/etc/panelkeel/addresses.batch`, `panelkeel-addresses.service` | Additional addresses, for the next start |
| `panelkeel-watch.socket`, `panelkeel-watch@.service` | The view of the network, see below |
| `PANELKEEL_CHECK_SECONDS` | Replaces the interval, for tests |

Needs `ip`, `systemctl`, `hostnamectl` and `timedatectl`. Installed by `deploy/setup/65-server.sh`.

## Decisions

- **A program of its own looks at the network.** The broker has none, and must not get one. `panelkeel-watch` answers fixed questions — the server's addresses and its IPv6 gateways, whether named services answer, whether the name servers resolve, what public DNS holds for a name (`Records`, for proof of [domain ownership](domains.md)), whether a page or a text record is there ([checks before a certificate](ssl.md#checks-before-a-certificate)), and one request to a provider for signing in or to a program that a menu links to ([external](external.md)) — runs for one question as a user that exists only then, and only root can ask. The broker treats its answer as information that may be false: a lie can cause a restart, or let an unproven domain be refused or allowed, nothing else. For the last it speaks to public addresses and the server's own, nothing else. For `Records` the helper is its own resolver from the root down, so it cannot be fooled by a zone made on this server; see `crates/watch/src/dns.rs`.
- **Without the lock on the panel's state.** Restarting or measuring can take a minute. Other requests go on.
- **PostgreSQL is judged by its servers.** Debian's `postgresql.service` is empty and always "runs", so the panel looks at `postgresql@*.service` too, which are enabled when the empty one is.
- **The configuration is tested before a restart.** A service with a mistake in its files goes on with the old ones.
- **`setsiteip` changes only A records with the old address.** What a customer points elsewhere stays, and so does SPF, because mail leaves from the server's main address whatever address the account has. A new public address of the main one changes both.
- **Messages about accounts are off at first**, because a busy server would send too many (undocumented).
- **`addips` leaves out the first and the last address of a range** (undocumented), and takes ranges from /24 to /30.
- **An address counts as dedicated if one account alone has it** and it is not the main one (undocumented).

## Test

`sudo PANELKEEL_E2E=1 tests/server.sh` starts a real systemd on a copy of the machine that disappears afterwards, installs the panel there, stops and hangs services, breaks configurations, and attacks from an account. `tests/with-systemd.sh COMMAND` starts the same copy for other uses. `tests/with-kernel.sh COMMAND` starts a copy with a kernel of the distribution in an emulator, for machines whose own kernel lacks something, such as IPv6; one can run inside the other.
