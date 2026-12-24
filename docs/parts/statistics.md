# Statistics, traffic limits and logs

Visitors and traffic of each website, counted from Apache's logs, a monthly limit, and logs that customers can read. Screens: “Statistics” and “Logs” for customers, “Traffic” for the administrator.

## What works

- API 1 `showbw`, `limitbw`; the limit of packages and `modifyacct`.
- UAPI `Bandwidth`, `Stats` (`get_bandwidth`, `get_site_errors`, `get_stats_daily`), `LogManager`, `ResourceUsage` with bandwidth; API 2 `Stats::lastvisitors`.
- Our own module `PanelKeel` for the screens: `get_traffic_summary`, `get_visits_summary`, `last_visitors`, `list_visit_counting`, `set_visit_counting`. Shapes: `conformance/panelkeel.json`.
- **At the limit, every website of the account answers 503** with a short text, until the month ends, the limit rises, or an administrator opens them until the end of the day.
- Visitor logs are saved daily in `~/logs`, and those of the month before are deleted, unless the customer or the [server's settings](settings.md) say otherwise.
- **Shared passwords** (leech protection), our own functions `get_`, `set_` and `delete_leech_protection` in `PanelKeelFiles`, and `DirectoryProtection/list_directories`: counts from how many addresses each visitor of a folder with a password signed in within two hours. With too many, it closes the password, sends the visitor to a page for two hours, or only sends a message. Screen: “Shared passwords”.

- Customers choose for each website whether its visitors are counted. Traffic always counts, for the limit, and so do sign-ins for shared passwords. Older numbers stay.

## What does not

- **Only websites are counted**, not mail or FTP. To add a protocol: put its bytes into `Traffic` in `crates/broker/src/stats.rs` and name it in `Bandwidth/get_enabled_protocols`.
- Limits count every 5 minutes, so an account can go past its limit in between.
- No figures for every five minutes and none in other time zones; both are refused. Hours are kept for 31 days, days for two years, pages and referrers for 3 months.
- `get_stats_daily` names `panelkeel` as its source, because neither of the two documented programs counted.
- `StatsManager/save_configuration` keeps the four documented programs off, and refuses to turn one on, because none is there. Undocumented: `changes` has the shape of the answer.
- No warning by mail before the limit. Removed accounts are not in `showbw`.
- The websites of an account share one error log, and the answer says so.
- Shared passwords are noticed with the next count, up to 5 minutes later. A folder below with its own rules for addresses (`RewriteEngine`) does not send visitors away. Not in archives of an account. API 2 `LeechProtect` is not there.

## Files

| File | Purpose |
|---|---|
| `/var/lib/panelkeel/statistics/USER.json` | The counts. No addresses: the day's visitors are numbers with a secret that changes daily |
| `/var/log/apache2/domlogs/` | Visitor logs, see [websites](websites.md) |
| `~/logs/DOMAIN-Mon-YYYY.gz`, `DOMAIN-ssl_log-Mon-YYYY.gz` | Saved logs. They belong to the customer |

`PANELKEEL_COUNT_SECONDS` sets the time between counts, for tests.

## Decisions

- **Own counting instead of a program such as GoAccess or AWStats.** Limits need the numbers anyway, one pass over new lines is enough, and no other program works as root on text that strangers wrote.
- **503, not the documented 509:** Apache cannot answer with a number that is not a standard.
- **A visit** is a person's pages with less than 30 minutes between them. Robots are known by their name only, so some count as people.
- **Every field of a log is hostile.** Escapes are read back exactly, a made-up line cannot begin inside a field, and the 1000 most frequent pages and referrers of a month stay, so nobody can fill the disk. Queries are not counted, because they can hold secrets.
- **What was made from the logs goes with them** when a website or an account is removed. Only the bytes of a removed website stay, because they still count for the limit. Saved logs in the home folder stay until the customer or the account goes.
- **Sign-ins count by address**, for IPv6 by network, because each request signs in again. The addresses are kept as salted numbers and for two hours.
- **The lines that send visitors away carry their own end** in `.htaccess`, so a stopped panel or a restored copy leaves nobody locked out. They go into the nearest folder with rules of its own, because rules in a deeper folder would replace those.
- **A closed password** is the same hash with `!` before it. Setting a new one opens it.

## Proof

`sudo PANELKEEL_E2E=1 tests/leech.sh`: a real website, visitors from many addresses, and attacks with links and foreign folders.

`sudo PANELKEEL_E2E=1 tests/statistics.sh`: real requests, rotation, a limit that stops and frees websites, saved logs, and attacks with log lines, links and foreign names.
