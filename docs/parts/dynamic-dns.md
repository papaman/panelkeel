# Dynamic DNS

A name for a connection whose address changes. The customer gets a secret web address for the name; a router or computer at the connection opens it every few minutes, and the name then points to where the call came from.

## What works

- UAPI: `DynamicDNS` `create`, `list`, `recreate` (a new secret), `set_description`, `delete`
- `https://<server>:2083/cpanelwebcall/<ID>` with GET or POST, and `/cpanelwebcall/<ID>` on every website of this server, with and without HTTPS
- IPv4 (A) and IPv6 (AAAA) are kept apart: a call changes only its own kind
- Customer screen *Dynamic DNS*, for accounts with the feature `dynamicdns`

The answer is one sentence with status 200. 404: no such secret, or the account is suspended or lost the feature. 503: the address changed less than 5 seconds ago, or a fault that can pass.

## How a call travels

On port 2083 the web program takes the address of the connection. For websites, each site's Apache configuration passes `/cpanelwebcall/` on to `127.0.0.1:2082`, before any app and any `.htaccess` of the customer. The last address in `X-Forwarded-For` counts then, which Apache itself adds. It is believed only from this machine, and only for these calls. Programs of accounts on this server could therefore send any address, but they still need the secret, and whoever has it can move the name anyway.

The secret is a sign-in of its own (`Auth::WebCall`) that may do exactly one thing. The broker finds the name, and refuses addresses that nobody else can reach.

## Decisions

- **A name of a website cannot be dynamic**, nor its `www.` name, nor one with a CNAME or NS record. Only names in the account's own zones, 100 for each account.
- **The secret is stored as it is**, because the documented list returns it. It is left out of the panel's logs. Apache's log of a website has it if the call goes there; only the website's owner can read that. An API token that may only read cannot call `list`.
- **Records live for 60 seconds.** A change rewrites the zone, so there are at least 5 seconds between two.
- **The last ten calls are kept in memory**, and reach the disk with the next change: a call that changes nothing writes nothing.
- **`delete` removes the name's A and AAAA records.** `create` keeps the ones that are there until the first call, and says so.

Undocumented points, and our reading: the text and status of the answer, that POST works, the time to live, the pause, what happens to existing records, and `deleted: 0` for an unknown ID.

## Not built

Certificates for dynamic names, the update protocol of other dynamic DNS services, dynamic names in account archives.

## Tests

`tests/dynamic-dns.sh` moves a name from two addresses through the real panel, Apache and PowerDNS, and attacks it: forged `X-Forwarded-For` on all three ways, wrong secrets, the functions from another account, a search for the secret in the logs.
