# Certificates

Every [website](domains.md) of an account answers on 443 with its own certificate, for its own names and aliases. It starts with a self-signed one; an installed or automatic one replaces it. State files from before, with one certificate per account, still load: it goes to the main website.

| Interface | Functions |
|---|---|
| API 1 | `installssl`, `delete_ssl_vhost`, `fetchsslinfo`, `fetchcrtinfo`, `fetch_ssl_vhosts`, `fetch_vhost_ssl_components`, `fetch_ssl_certificates_for_fqdns`, `listcrts`, `generatessl`, `enqueue_deferred_ssl_installations`, `is_sni_supported`, `get_best_ssldomain_for_service`, `rebuildinstalledssldb`, `rebuilduserssldb` |
| API 1, automatic | `get_autossl_providers`, `reset_autossl_provider`, `start_autossl_check_for_one_user` and `_for_all_users`, `get_autossl_check_schedule`, `get_autossl_logs_catalog`, `get_autossl_log`, `get_autossl_metadata`, `set_autossl_metadata`, `set_autossl_metadata_key`, `get_autossl_problems_for_user` and `_for_domain`, `add_`, `remove_`, `set_` and `get_autossl_user_excluded_domains` |
| API 1, mail | `enable_mail_sni`, `disable_mail_sni`, `mail_sni_status`, `rebuild_mail_sni_config` |
| API 1, our own | `panelkeel_ssl_items`, `panelkeel_show_ssl_item`, `panelkeel_delete_ssl_item`: everything that is stored on the server, for the administrator's screen |
| UAPI `SSL` | All 50 functions, and `PanelKeelCertificates/get_key_type` for the screen |
| UAPI `DCV` | `check_domains_via_http`, `check_domains_via_dns`, `ensure_domains_can_pass_dcv` |

| Place | Contents |
|---|---|
| `/var/lib/panelkeel/ssl/` | Keys (0600) and certificates, in root-only directories, one per account |
| `/var/lib/panelkeel-challenges/` | Answers to an authority's HTTP-01 challenges |
| `/run/panelkeel/autossl.sock` | Where `panelkeel-autossl` asks the broker for work |
| `/var/lib/panelkeel-autossl/account.json` | The account at the authority |
| `/var/lib/panelkeel/ssl/system/logs/` | What happened at each try to get a certificate, the last 1000 |
| `/var/lib/panelkeel/ssl/system/queue/` | Certificates that wait to be installed, with their keys (0600) |
| `/etc/panelkeel-mail/sni/`, `sni.list`, `dovecot-sni.conf` | Certificates of the domains for the mail servers |
| `/etc/panelkeel/autossl.env` | Address of the authority, accepted terms, contact address |

## Installing a certificate

Checked in Rust: the key belongs to the certificate, RSA of 2048 to 8192 bits or ECDSA P-256/P-384, no SHA-1, valid now, a name covers the domain, each certificate of the chain signed the one before. Then `openssl s_server` loads the files once.

- **Why the trial with OpenSSL:** `apache2ctl configtest` accepts a wrong key or a damaged certificate, and the reload that follows then stops Apache. This was tested.
- **File names come from the contents.** A site's configuration always names a key and a certificate that belong together, also after a crash.
- Keys are written again from their parsed form, so nothing else in the input reaches the disk.
- `fetchsslinfo` and the lists return only what the caller's account owns.

## Automatic certificates

`panelkeel-autossl` is a program of its own, because the broker has no network. It has its own user, recognised by the kernel's peer uid on its own socket, and may only fetch work, publish or remove a challenge or its record, and deliver a result. The broker makes the key and the signing request; the program never sees a key.

- Every minute it asks for work, which is one website at a time. Replaced are self-signed and expired certificates, and its own ones with less than a third of their lifetime left. A customer's valid certificate is not touched, unless `clobber_externally_signed` is on: then it is replaced in its last three days.
- Before it contacts the authority, it fetches a test file over port 80. A name without an address, or one that leads elsewhere, becomes a problem and is not requested.
- Each try has a log. Messages about renewals and problems go to the administrator and to the account's contact address; the 13 documented options switch them off one by one. Customers choose among those that the administrator allows, in “Contacts and preferences”, and both of their addresses get them. The same problem is reported once, not each day.
- After a failure it waits 1, 2, 4, 8, 16, then 24 hours. A rate limit pauses everything for an hour. An administrator's check starts at once.
- A new certificate is not ordered if it could cover nothing more than a current one that is good for long enough.
- **Mail programs:** if the server has mail, the certificate of a website also gets `mail.DOMAIN` for its own name and its aliases, unless a website has that name. The domain's zone here must have an address for it; for a domain without a zone here the DNS decides, and subdomains are left out. If the name leads elsewhere, the website gets its certificate without it, and the name is listed as a problem until it is excluded. The web server answers the authority for these names, although no website has them.
- **Wildcards:** a website such as `*.example.com` gets a certificate if the account has the domain's zone on this server. The broker adds the TXT record `_acme-challenge.example.com`, waits up to half a minute until every name server of the domain that answers has it, and only then is the authority asked to look. Afterwards that one record goes; the customer's own at the same name stay. A domain whose name servers are elsewhere becomes a problem and costs no failed check at the authority.
- `panelkeel-autossl` can only have a record written for a wildcard that it was given work for, and only in the form that the protocol defines.
- Names are otherwise checked over HTTP only. A record would work for them too, but it would hide that a website is not reachable.
- Challenges win over the customer's `.htaccess`. Challenge files of a customer's own client still work.

It never contacts an authority by default. The administrator turns it on in the [setup guide](install.md) or with `set_autossl_provider`, and must accept the terms; `disable_autossl` turns it off. For another authority or a test, give its address to the setup script, which writes `autossl.env`. Turning the provider on later replaces that file:

```
ACME_DIRECTORY=https://acme-v02.api.letsencrypt.org/directory ACME_TERMS=accepted ACME_CONTACT=you@example.com deploy/install.sh PUBLIC_IP
```

## Stored keys, requests and certificates

- The kind of new keys is the account's choice, or the server's setting `ssl_default_key_type`. It also counts for automatic certificates. RSA with 2048 bits is the default, because the documentation names none for servers.
- `generatessl` locks the key with AES-256 if there is a `pass`. OpenSSL reads the passphrase from standard input.
- `upload_key` takes the key as `key` or, as one page documents, as `crt`. It refuses both if they differ.
- Certificates of authorities that this server has seen or that its system trusts complete a chain (`get_cabundle`, `fetchsslinfo`). They are public, so it does not matter who brought them.
- `enqueue_deferred_ssl_installations` keeps the certificates in files until the next minute, so that a restart loses none. They are installed without hooks.

## Certificates for mail

Exim and Dovecot show the certificate of the domain that a mail program asks for: each name of an account's websites, with `mail.` and `www.`. Used are only certificates from an authority that are still valid, because a mail program refuses the others and would accept the server's own.

- The files change with every installation. If the mail servers refuse them, the old ones come back, and the website keeps its new certificate.
- Mail for each domain has a certificate of its own at all times, as current versions document it. So `enable_mail_sni` succeeds with a warning that nothing changed, and `disable_mail_sni` fails.

## Checks before a certificate

`DCV` answers whether an authority could check a name now. The broker makes a file as the account, or a TXT record `_dcv-test-record`, and `panelkeel-watch` looks for it from outside.

- One check per account and six in all at the same time, 50 domains per call. They do not hold up other operations.
- `panelkeel-watch` speaks to public addresses and to the server's own, on ports 80 and 443, so that no customer can look into a private network with it. It follows at most 20 redirects and accepts any certificate, as authorities do.
- Undocumented, our choice: 10 redirects by default, the user agent `panelkeel-dcv`, letters, digits, `-` and `_` in file names. Wildcards are checked over DNS only. The folder `.well-known/pki-validation` stays.

## Certificates of the server itself

The panel (2083, 2087), mail (Exim and Dovecot, one certificate for both) and FTP start with a self-signed certificate. `fetch_service_ssl_components` shows them, `install_service_ssl_certificate` changes one, and `reset_service_ssl_certificate` makes a new key and a self-signed certificate for the host name. The screen “Server certificates” uses these. Once the host name leads to this server and an authority is on, `panelkeel-autossl` gets one for that name and renews it, under the same rules as for websites.

- The broker writes `/etc/panelkeel/tls/panel.pem` (key and certificate, `root:panelkeel-web`, 0640) with an atomic replace. `panelkeel-web` looks every five seconds, and keeps the old certificate if the new file is damaged.
- A new certificate for mail is tried by both programs before they reload it, and undone if one refuses.
- The FTP server reads `/etc/panelkeel/ftp.pem` only when it starts, so a new certificate restarts it, which ends running transfers. If it does not start again (systemd had to try more than once), the old file comes back. An FTP server that was stopped stays stopped. Without systemd the change is refused.
- While an authority is on, it replaces a certificate that was reset, because that one is self-signed.

## Test

`tests/ssl.sh` proves installing and automatic certificates, and attacks them from another account. `tests/certificates.sh` proves the rest with real mail, web and name servers: SNI for mail, automatic certificates for mail names and wildcards, waiting certificates, domain checks, stored items, locked keys. Both use [Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's test server:

```
GOBIN=/opt/pebble go install github.com/letsencrypt/pebble/v2/cmd/pebble@latest
sudo PANELKEEL_E2E=1 PEBBLE=/opt/pebble/pebble tests/ssl.sh
sudo PANELKEEL_E2E=1 PEBBLE=/opt/pebble/pebble tests/certificates.sh
```

`tests/install.sh` does the same for the server's own name with systemd running. **Not tested:** a real authority.

## Differences and limits

- A customer may start a check once an hour. It skips the waiting time after a failure, and the authority's limits count for the whole server. Undocumented choice.
- `get_autossl_providers` always names the one provider, with `enabled` 1 or 0 and the address of its terms. Its limits are the ones Let's Encrypt publishes.
- After `delete_ssl`, the automatic program may install a certificate again. Exclude the domain to prevent this.
- Certificates of a chain that are not needed are dropped.
- Generating an RSA key holds up other operations for a moment.
- Refused, because no account has an IP address of its own: `installed_host`, `set_primary_ssl`. `check_shared_cert` answers 0.
- `reset_autossl_provider` keeps the old account at the authority as `account.before`. Its parameters `x_*` have no effect and are named in the answer.
- Identifiers look like the published examples; how they are computed is undocumented.

Not built: OCSP stapling.

**Open:** once in about 20 runs of `tests/ssl.sh` (23 December 2026) the first automatic certificate was not installed, although the program ended normally. Repeating the test, also on a busy machine, did not show it again. The test now prints the program's log if that happens.
