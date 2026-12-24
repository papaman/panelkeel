# IPv6

Ranges of IPv6 addresses, and one address for each account that wants it, beside its IPv4 address.

## What works

| Task | Functions |
|---|---|
| Ranges | `ipv6_range_add`, `ipv6_range_edit`, `ipv6_range_list`, `ipv6_range_remove`, `ipv6_range_usage` |
| Accounts | `ipv6_enable_account`, `ipv6_disable_account`, for one or several at once |

- All need the `all` privilege. The screen “IPv6” on port 2087 does the same.
- **An account gets an address**: the server answers at it, websites too (their Apache sites listen to every address), and AAAA records are added to its zones. Later domains, subdomains and zones get them as well. `listaccts`, `accountsummary`, `get_domain_info`, `fetch_vhost_ssl_components` and UAPI `DomainInfo` show it.
- **Which address**: the next one after the last that was given. Addresses that accounts gave back come when the range has no others, so an account that gets IPv6 again has another address (documented).
- **Never given**: reserved ranges (`enabled=0`), the server's own addresses, its gateways, and the first address of a range, to which every router answers (RFC 4291). `ipv6_range_usage` counts them as forbidden.
- **`SHARED`** is a range with one address that many accounts can have: the basic setting `ADDR6`. It must be on the server already. Accounts follow when it changes.
- **The panel over IPv6**: off until `ipv6_listen` is 1 (documented default). Then all its ports answer at every address of the server, also those of the web disk and of calendars.
- **Other parts**: dynamic names can be called over IPv6. Mail can be redirected to a server's IPv6 address. Rules for ports take IPv6 networks, and accounts cannot reach mail servers elsewhere over IPv6 either. Greylisting counts a /64 as one sender.
- Addresses come back after a restart of the server, and at the next check if another program removed them.

## What does not

- **The provider must send the range to this server.** The panel cannot check that. The interface that leads to the internet needs an IPv6 address of its own first, set in the system.
- The server's name server answers over IPv4 only, so names of name servers get no AAAA record. Resolvers with IPv6 only do not reach it.
- **An addon domain that becomes an account has no IPv6 address.** Its records with the old account's address are left out, and the conversion says so. Give the new account an address of its own.
- A redirect of a website cannot lead to an IPv6 address, only to a name or an IPv4 address.
- No `ipv6.` subdomains for tests, no separate state of these addresses in the service list, no events for hooks.
- Accounts of resellers get addresses from root only. There are no ranges for a reseller.
- Mail still leaves from the server's main address. Exim and Dovecot receive at every address of the server.
- The answer to an `enable` for several accounts can be a failure although some got an address. `failures` and `ipv6` name each.
- Counts end at 9223372036854775807, because many programs cannot read larger ones. A /64 has more.
- An address that somebody else on the network already uses is shown as “Not active” in the list of addresses. The account keeps it until you take it away.

## Files and services

| | |
|---|---|
| `/etc/panelkeel/addresses.batch`, `panelkeel-addresses.service` | The addresses, together with the additional IPv4 ones ([server](server.md)) |
| `/etc/panelkeel/ipv6.env` | Exists while the panel answers over IPv6. Read by `panelkeel-web.service`, which then restarts |

## Decisions

- **Each address is alone on the interface (/128)**, so the kernel does not take the rest of the range for neighbours.
- **The addresses are marked as deprecated** (`preferred_lft 0`). They answer, but the server's own connections never start from one. Mail would otherwise leave from a customer's address, which SPF does not name.
- **AAAA records go to names whose A records are all the account's address, and that have no AAAA.** What a customer points elsewhere stays. When IPv6 is taken away, only records with that address go, also from zones that stay when an account is removed (`keepdns`): the address can get another owner. Dynamic names never get the account's address.
- **Without name servers of its own, a zone names its domain as name server.** The domain gets the record all the same: resolvers that get no answer over IPv6 use IPv4.
- **An available range may overlap with a reserved one**, which is how the documentation keeps gateways out. Two of the same kind may not (undocumented), nor may a range hold the shared address.
- Ranges are at most /32, and only of public or private networks (`2000::/3`, `fc00::/7`).
- **An account that has an address keeps it** when it is enabled again, also with another range (undocumented). The reason says so. To change it, take it away first.
- **The state is written before the system changes.** What an interruption leaves behind is removed at the next check.
- An archive holds no address. After a restore, give the account a new one.

## Test

`sudo PANELKEEL_E2E=1 tests/ipv6.sh` starts the panel on a real systemd, visits websites over IPv6 from a second network, removes addresses behind its back, and attacks from an account. Where the kernel has no IPv6, as in some cloud containers: `sudo PANELKEEL_E2E=1 tests/with-kernel.sh tests/ipv6.sh`, about 5 minutes. **Not tested:** a range of a real provider.
