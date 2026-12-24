# DNS zones and records

Every new account gets a zone for its domain, and so does each addon domain and alias. Each is removed with its domain. A subdomain gets an address, also for `www.`, in the zone of its parent; removing it removes only the records that still have the server's address. PowerDNS answers from plain zone files through its BIND backend.

## What works

- API 1: `adddns`, `killdns`, `listzones`, `resetzone`, `parse_dns_zone`, `mass_edit_dns_zone`, `dumpzone`, `getzonerecord`, `addzonerecord`, `editzonerecord`, `removezonerecord`, `listmxs`, `savemxs`, `get_nameserver_config`, `update_nameservers_config`, `export_zone_files`, `has_local_authority`, `is_alias_available`, `is_https_available`, `is_svcb_available`
- UAPI, for the account's own zones only: `DNS::parse_zone`, `mass_edit_zone`, `swap_ip_in_zones`, `has_local_authority`, `fetch_cpanel_generated_domains`, `is_alias_available`, `is_https_available`, `is_svcb_available`; `ZoneEdit::resetzone`
- Tools of the administrator, also on screens: `panelkeel_set_zone_ttl` (one time to live for all records of the named zones, or none if one is missing), `panelkeel_clean_dns` (writes files that differ from the stored zones again, and removes files of zones that nobody has any more; those of partner servers and names that are not ours stay), `panelkeel_name_server_report` (which name servers the zones name)
- Other own functions: `panelkeel_dns_templates`, `panelkeel_save_dns_template`, `panelkeel_remove_dns_template`; for [servers that copy zones](#copying-zones-between-servers) `panelkeel_dns_partners`, `panelkeel_add_dns_partner`, `panelkeel_change_dns_partner`, `panelkeel_remove_dns_partner`, `panelkeel_dns_partner_zones`, `panelkeel_check_dns_partners`, and the documented `cluster_member_has_trust_with` and `set_nameserver` (PowerDNS only)
- DNSSEC, in both APIs: `enable_dnssec`, `disable_dnssec`, `fetch_ds_records`, `set_nsec3`, `unset_nsec3`, `add_zone_key`, `import_zone_key`, `activate_zone_key`, `deactivate_zone_key`, `remove_zone_key`, `export_zone_dnskey`, `export_zone_key` (API 1 writes the first five with `_for_domains`)
- [Questions to public DNS](#questions-to-public-dns): API 1 `lookupnsip`, `lookupnsips`, `resolvedomainname`, `validate_current_ptrs`, `update_reverse_dns_cache`, `set_up_dns_resolver_workarounds`; UAPI `DNS::lookup`, `ensure_domains_reside_only_locally`, `ensure_domains_use_recognized_nameservers`, `EmailAuth::validate_current_ptrs`; our own `PanelKeel::trace_route`
- Record types: A, AAAA, CAA, CNAME, DS, MX, NS, PTR, SOA, SRV, TXT
- `createacct` returns the configured name servers, and their addresses where this server's own zones have them

Without a running name server everything is saved, and `createacct` and the server functions that change a zone say that it is not served. `killdns`, `mass_edit_dns_zone` and the UAPI functions have no documented place for such a note. The first change after PowerDNS is set up publishes all saved zones.

## Files

| File | Purpose |
|---|---|
| `/var/lib/panelkeel/state.json` | The text of every zone: the stored truth |
| `/var/named/<domain>.db` | Zone file, written from it. Changes by hand are overwritten |
| `/var/named/panelkeel-zones.conf` | List of zones that PowerDNS reads |
| `/etc/powerdns/pdns.d/panelkeel.conf` | Settings from `deploy/setup/20-dns.sh`. Without it the panel does not touch PowerDNS |
| `/var/lib/panelkeel-dns/copies/` | Zones of partner servers, written by PowerDNS as its own user |
| `/var/lib/panelkeel-dns/keys.db` | Signing keys and the partners' keys, made by `deploy/setup/25-dns-keys.sh`. Only the name server's user can read it |

A changed zone is checked by our own rules, then by `pdnsutil check-zone` in a private folder. Then the files are written, and `pdns_control` reads the list (only if it changed) and the changed zones. Any error restores the files.

## Questions to public DNS

`panelkeel-watch`, which has the network and no privileges, asks from the root servers down, for up to 16 names at once. The broker waits for it without holding up others, at most a minute for one call.

- **An answer is information, never a proof.** That a domain belongs to somebody is checked apart from this ([domains](domains.md)). Here this server's own name server is asked too, as the internet would ask it; behind address translation at its local address. The proof never does that.
- **No answer is an error, not a “no”.** A name server that is silent never makes a domain “not registered” or an address “without a name”.
- **The senders** are the main address, and the server's first public IPv6 address if it has one. A name counts if it leads back to the address. Private addresses are not looked up.
- **`update_reverse_dns_cache`** keeps the name of each address; the screen for IP addresses shows them. Addresses that got no answer keep their old name, and the error names them.
- **`set_up_dns_resolver_workarounds`** tells what is wrong and writes nothing, which its answer says: we use no `libunbound`, need no large answers over UDP, and leave out IPv6 where there is none. Without answers over UDP it fails, because then nothing here can ask.
- **`ensure_domains_use_recognized_nameservers`** accepts the names that new zones of the account get, and any name server with an address of this server. Like the documentation, it fails as a whole if one domain gives no sure answer.
- **`ensure_domains_reside_only_locally`** looks at DNS only. The documented second check, which fetches a file over HTTP, is not built, so a domain behind a proxy counts as elsewhere.
- Undocumented: the two functions take any domain, because they are for domains that are about to be added. No privilege is named for the server's lookups, so every reseller may use them; the other three need `all`.
- **`trace_route`** (feature `nettools`, screen “DNS and route”) shows the stations between this server and the browser of the person who asks. The address is always that of the caller's own session, so nobody can point the server at others, and programs and tokens are refused. At most 30 stations and three at once on the server. It sends UDP and reads the errors that come back, which needs no privileges. A station that keeps silent is shown as such.

## The default zone

SOA, NS, and with the server's shared address: A for the domain, `cpanel`, `webmail` and `whm`; CNAME to the domain for `www`, `mail` and `ftp`; MX to the domain. Name servers inside the zone get an A record. The `simple` template has only SOA, NS and the domain's address.

**`www`, `mail` and `ftp` lead to something today.** Access to the panel by `cpanel.`, `webmail.` and `whm.` names are not built ([webmail](webmail.md) itself is, on port 2096); the names are there because the public documentation describes them. The other documented names (`webdisk`, `cpcalendars`, `cpcontacts`, `autoconfig`, `autodiscover`) are left out until their services exist. SPF, DKIM and DMARC records come from the [mail part](mail.md), which replaces only its own TXT records at a name.

Set name servers with `update_nameservers_config` before creating accounts. Without them a zone names its own domain as its name server, which works but which most registrars will not accept.

`resetzone` keeps the addresses of the subdomains. An account with an [IPv6 address](ipv6.md) also has AAAA records.

## Zone templates

What a new zone holds is a text: `standard` (accounts and domains), `standardvirtualftp` and `simple`. The administrator can change these and add others, which `adddns` takes by name in `template`. They work for new zones and for zones that are reset.

- Variables: `%domain%` `%maildomain%` `%ip%` `%ipv6%` `%ftpip%` `%rpemail%` `%serial%` `%ttl%` `%nsttl%`, and with nothing, 2, 3 or 4 before the last sign `%nameserver%` `%nameservera%` (its address) `%nameserverentry%` (its name if it is inside the zone). `%%` is a plain percent sign.
- A line with a variable that has no value is left out. Undocumented: the documentation names the variables only.
- **A template gives values, never lines of the zone file.** Every record it describes goes through the same checks as a caller's, so it cannot bring other record types, `$INCLUDE` or names outside the zone.
- **A template is tried before it is saved**, with four name servers and with one, by our rules and by PowerDNS's own check. A broken one would stop every new account.
- Name servers inside the zone get an address if the template gives none. A CNAME to the domain becomes an address where another record needs the name.
- A template that zones use cannot be removed.

## DNSSEC

PowerDNS signs the answers itself, so a changed record is signed at once. The customer (feature `zoneedit`) switches it on, then gives the DS record to the registrar.

- **Private keys leave the server only for the administrator**, through the UAPI function that is documented for it. Whoever has the key can forge the zone, also after a password was changed. `fetch_ds_records` leaves `privatekey` out, which is optional in the documentation. The API 1 function returns the key's tag and type only.
- **All work on keys runs as the name server's user**, because the database is in a folder of that user. Keys travel on standard input or in a file with mode 0400, and errors never repeat them.
- **A change is undone** if the check of the zone or the reload fails: the old rows of the database are written back.
- **Keys go with their zone.** A new zone with an old name starts without keys.
- **Our defaults, undocumented:** algorithm 13, one key for everything, active, NSEC3 with 0 iterations and no salt, as RFC 9276 recommends.
- **Limits:** 10 keys per zone, 100 iterations (PowerDNS refuses more). Algorithm 6 (DSA) is refused, because PowerDNS cannot sign with it.
- **An imported key must be complete.** PowerDNS accepts an incomplete one and then answers nothing for the zone.

## Copying zones between servers

Two servers become partners: one makes a key, the administrator enters it at the other, and each names the other's address. From then on each answers for the zones of both. A direction can be turned off. Partners are a setting of the whole server, which resellers cannot see.

- **PowerDNS does the work, the broker has no network.** Each server lists its zones in a catalog zone (RFC 9432), one per partner. The partner's PowerDNS fetches the list and the zones (AXFR, signed with TSIG, HMAC-SHA256), and is told of each change (NOTIFY). The broker reads the fetched list from disk once a minute and decides what it takes. Changes of records arrive within seconds, new zones within about a minute.
- **A partner cannot replace anything here.** Zones that equal, contain or are part of a domain or zone of this server are refused, and so are public suffixes, names that are not valid, and zones that another partner brought first. `panelkeel_dns_partner_zones` lists them with the reason. The other way round, nobody here can create a domain that a partner has.
- **Copies are not zones of this server.** They are not listed, edited, signed or passed on to other partners.
- **A partner that is away keeps its zones here.** Only its own list removes them, or removing the partner.
- **The key is shown once.** The state file and PowerDNS's database have it, no log and no list. Without it nobody gets a zone, and the names of members in the list are hashes with the key, so that nobody can find out by asking.
- **Signed zones** are copied with their signatures, and the private key stays where it is. NSEC3 in narrow mode does not work with copies, so neither can be turned on while the other is.
- **The documented cluster functions are not offered**, except the two above. They hand each server the other's administrator access; a key for zones is enough.
- Port 53 (UDP and TCP) must be open between the servers. Behind address translation a notice can come from another address and is refused; then changes take up to an hour, the refresh time of the zone.
- At most 20 partners, and 10,000 zones from each.

Screens: DNSSEC in the customer's area and in each zone of the administrator's; zone templates; partner servers.

## Decisions

- **The text is stored, not a list of records**, because the API names records by line. An edit replaces only the named records, and each keeps its number of lines. Only the serial number changes elsewhere.
- **Values are parsed and written again, never copied.** Names allow only letters, digits, `-`, `_` and a leading `*`. A field therefore cannot add a line, a record, `$INCLUDE` or `$GENERATE`.
- **Record types are a fixed list.** PowerDNS also knows LUA, which runs code, and ALIAS, which makes the server ask others.
- **Ownership:** no zone and no new account for, or below, a domain of another account ([one rule](domains.md) for all domains). This also holds for root, who can name the owner with `trueowner`. Names below root's own zones may be given to accounts.
- **Serial numbers** are YYYYMMDDnn and always grow within a zone; the 101st change of a day runs into the next day's numbers. Callers cannot choose them. A zone that is removed and created again on the same day starts over.
- **The SOA contact is `hostmaster@` the domain**, so that no customer's address is published.
- **Copying zones (AXFR) needs a partner's key**, and accounts cannot read the zone files.
- **Two complaints of `pdnsutil` are ignored:** it objects to every delegation when used with BIND files, and to different TTLs for one name, which the older functions can produce.
- **Suspension** leaves the zone alone, so that visitors still see the notice.

Undocumented points, and our reading:

- A record name without a final period belongs to the zone, unless it already ends in the zone's name. A host name inside a record is complete if it contains a period.
- `dumpzone` returns records directly under `zone`, as the published schema says; its description can also be read as `zone[0].record`.
- `getzonerecord` also returns the record's value, which the published schema leaves out.
- `has_local_authority` answers from the zone here: it must name one of this server's name servers. We ask no other server.
- `swap_ip_in_zones` changes the A records of the domain and of names below it, in the zone that holds it. Without `source_ip`, the old address is that of the domain.
- `ZoneEdit::resetzone` always has `checkmx` null, because mail routing follows the zone by itself. If it fails, `data` is null too.
- DS records need a `digest`, and SOA records have a `minimum`. The older functions do not document either; we accept both.
- The CAA flag is stored as given. The documentation calls 1 "critical", but RFC 8659 uses 128 for that.
- `line` in `addzonerecord` has no effect, and the answer says so.

## Not built

The mail files that the documentation mentions for `adddns`, other record types, flattened CNAME, reading zone files from elsewhere with `$ORIGIN` or records without a name, secondary servers with other software, the check over HTTP of `ensure_domains_reside_only_locally`, BIND, other distributions than Debian and Ubuntu.

## Tests

`tests/dns.sh` runs PowerDNS 4.8 on 127.0.0.1 port 5300 and asks it with `dig`. It covers the default zone, every record type, serial numbers, attacks from another account, injection, undo, and a server that hangs or is stopped.

It also changes the time to live and cleans up after somebody who changed the files by hand.

`tests/lookup.sh` asks a stand-in of public DNS through the real helper: aliases and circles of them, name servers that are silent, this server behind address translation, the names of addresses, and the domains of another account. The way to a computer runs over three real network namespaces; the part with IPv6 is skipped, and says so, on a kernel without IPv6.

`tests/dnssec.sh` signs real zones and checks the signatures with `delv`, which validates like a resolver.

`tests/dns-copies.sh` runs two name servers and two brokers, which exchange zones, signed ones too. One then turns against the other: it lists zones that the other has, asks without the key, and disappears.

**Not tested:** anything with systemd, because the development machine has none: the restart in `20-dns.sh`, the broker inside its unit, and port 53 next to systemd-resolved. The unit file needs no change as far as we could check without it: the test also passes with `MemoryDenyWriteExecute` imitated, and PowerDNS's tools use only Unix sockets.
