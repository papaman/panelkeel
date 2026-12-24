# Websites

One Apache site on ports 80 and 443 for each website, and PHP-FPM pools of the account's own, on Debian and Ubuntu. PHP versions and settings, hotlinks and error pages: [php.md](php.md). Statistics and traffic limits: [statistics.md](statistics.md). Certificates: [ssl.md](ssl.md). More domains and redirects: [domains.md](domains.md).

| File | Purpose |
|---|---|
| `/etc/apache2/conf-enabled/panelkeel.conf` | Shared settings, and the sites that answer unknown names |
| `/etc/apache2/panelkeel-sites/<user>.conf` | The account's sites |
| `/etc/apache2/panelkeel-sites/~<user>.conf` | Its wildcard sites. Apache takes the first site that fits, so they come after those of every account |
| `/etc/php/<version>/fpm/pool.d/panelkeel-<user>.conf` | The account's PHP pools of this version |
| `/run/panelkeel-gate.sock` | The only way from Apache to PHP, see below |
| `/etc/php/<version>/fpm/conf.d/99-panelkeel.ini` | Shared PHP settings |
| `/var/log/apache2/domlogs/` | Access logs per website, `<domain>-ssl_log` for HTTPS, and one error log per account, `<main domain>-error` |

A change is written, checked with the service's own test, and undone if the test or reload fails. The first change after a start of the panel makes the services read all of their files again, because the panel can have been stopped between writing and reloading.

Decisions:
- **Home directories are 0710**, group of the web server, where 0711 is documented. With 0711 another account could read files whose names it guessed.
- **Apache cannot reach the PHP of an account itself; `panelkeel-gate` does** (`crates/gate`). Apache serves every website as one user, and a customer's `RewriteRule ... [H=proxy:unix:<socket>|fcgi://localhost/<file>]` names any socket that this user may open. With the accounts' own sockets that ran another account's PHP, also files outside `public_html`; this was tested. Now only the user `panelkeel-gate` may open them. The gate takes requests on `/run/panelkeel-gate.sock` and passes each to the pool named in `PANELKEEL_POOL`, that is `/run/php/panelkeel-<name>.sock`. Each website's own configuration sets that variable with `ProxyFCGISetEnvIf`, which Apache evaluates last and `.htaccess` may not use. A request that names no pool, or two, gets nothing. The gate also removes PHP's settings and passes one request for each connection. The alternative was an Apache process for each request that changes its user (mpm-itk), which gives up HTTP/2 and needs root rights in Apache. The gate costs about 0.3 ms for each PHP request.
- **`.htaccess` accepts a fixed list of directives.** `SetHandler` and `SetEnv` could reach another account's PHP. Unknown directives are ignored, so that moved sites still load.
- **`ProxyFCGISetEnvIf` removes `PHP_ADMIN_VALUE` and `PHP_VALUE`.** Without it, `SetEnvIf` and `RewriteRule` could lift PHP's limits; this was tested.
- **The distribution's default pool is replaced by one no request can reach** (setup, `pool.d/www.conf`). It runs as one shared web user with no `open_basedir`; a customer `.htaccess` can name its socket (`RewriteRule ... [H=proxy:unix:/run/php/<default>.sock]`) and so run code as that user and read every home. php-fpm needs a pool to start, so a placeholder stays: user `nobody`, a socket only root may open. Tested in `tests/websites.sh` ("default pool is unreachable").
- **The status and info handlers are off** (setup). A customer `.htaccess` can name a handler (`RewriteRule ... [H=server-status]`), and the status page shows other accounts' visitors and requested addresses. Tested in `tests/websites.sh` ("server-status is unreachable").
- **`/etc/systemd/system/apache2.service.d/panelkeel.conf` names Apache's PID file.** The unit of the distribution does not, and systemd sometimes failed to find the process. A stop then waited 90 seconds, with every website down. A reload, which every change of a website uses, is not affected.
- **Unknown names get a site that has only the page “No website here”**, with status 404. Otherwise Apache answers them with the first customer's site and certificate.
- **The home directory has a section of its own** with `SymLinksIfOwnerMatch`. Without it, a customer could replace `public_html` by a link to a folder of someone else.
- **443 is left out while Apache's `ssl` module is off**, so that port 80 keeps working.

- **Logs go with the website or account**, because they hold visitors' addresses. Until then they are kept for about a month: `/etc/logrotate.d/panelkeel-websites`.

Not built: other distributions' layouts.
