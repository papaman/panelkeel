# PHP, hotlinks and error pages

Several versions of PHP side by side, one for each website, with settings that cannot open the walls between accounts. Screens: “PHP” and “Website settings” for customers, “PHP” for the administrator.

## What works

- **Versions:** API 1 `php_get_installed_versions`, `php_get_`/`php_set_system_default_version`, `php_get_`/`php_set_vhost_versions`, `php_get_vhosts_by_version`, `php_get_impacted_domains`, `eol_php_sites`; UAPI `LangPHP` has the customer's half. `inherit` follows the server.
- **Limits of PHP-FPM:** `php_fpm_config_get`, `php_fpm_config_set`, for all websites or one. `config` is a JSON list, also inside a JSON body.
- **Settings:** for a version (`php_ini_*`, administrator), for an account, and for a website in its `.user.ini`.
- **Hotlinks** (`Mime`), and **error pages:** `400`, `401`, `403`, `404` and `500.shtml` in the document root, with the tags `echo`, `include`, `set`, `if`. Their screen, and other endings that PHP runs: [preferences](preferences.md).

## What does not

- PHP runs only through PHP-FPM. Requests to turn that off are refused. `doc_root` and `error_log` of a pool are refused.
- Names other than the 19 in `SETTINGS` (`crates/proto/src/web.rs`) are refused, except in the text of a website's `.user.ini`: that file is the customer's, and PHP itself refuses there what it must not contain.
- PHP reads a changed `.user.ini` after up to 5 minutes, or at the next start of a process.
- `.htaccess` cannot choose a version. A line of another panel for that is ignored.
- Extensions are the same for every website of a version.
- An error page in the document root wins over `ErrorDocument` in `.htaccess`.
- `<!--#exec -->` in pages is off.
- PHP-FPM reads its files again a moment after a reload, and ends if one is broken then. Who edits a file in `pool.d` by hand during a change in the panel can stop PHP for that version.

## More versions

In the administrator's screen “PHP versions and extensions” ([software](software.md)), or with `PHP_VERSIONS="7.4 8.4"` for `deploy/setup/80-php.sh`. Without it, websites use the distribution's version.

They come from [packages.sury.org](https://packages.sury.org/php/), by the maintainer of PHP in Debian. Reasons: the versions install side by side under the names that Debian uses, 7.4 is still available, and it covers Debian and Ubuntu. The same person's archive for Ubuntu at Launchpad now says that it is frozen and points there. The cost: another party can install software on the server, and shared libraries such as `libpcre2` come from there too. So nobody gets it without asking. The distribution's own version stays the distribution's.

Old versions get no security fixes from PHP's makers. `eol_php_sites` counts websites that use one.

## Files

| File | Purpose |
|---|---|
| `/etc/php/VERSION/fpm/pool.d/panelkeel-USER.conf` | The account's pools of this version |
| `/run/php/panelkeel-USER-VERSION.sock` | Shared by the account's websites, and open only to the [gate](websites.md); a website with limits of its own has `-` and 12 characters more |
| `/etc/php/VERSION/fpm/php.ini` | Settings of a version. Only the named lines change |
| `DOCROOT/.user.ini` | Settings of a website |
| `~/logs/MAIN_DOMAIN.php.error.log` (dots as `_`) | Errors of PHP |
| `/etc/apt/sources.list.d/panelkeel-php.list`, `/etc/apt/preferences.d/panelkeel-php` | The source of more versions |

## Decisions

- **A list of allowed settings, not of forbidden ones.** `open_basedir`, the user, sockets, `sendmail_path`, extensions and `auto_prepend_file` are not on it. In a pool they are written last and as `php_admin_value`, so nothing before them counts.
- **A customer's file is written as the customer**, never by root, and only if every folder on the way is real and theirs.
- **The first start of the panel remembers the default version**, so that a new one that is installed later changes no website.
- **Websites of an account share processes**, so that customers cannot multiply them with subdomains. Limits of its own give a website its own processes.
- **All services are tested before any is reloaded.** New PHP pools start before Apache uses them, and old ones end a second after Apache has its new settings. Requests that already run have 5 seconds to finish (`process_control_timeout`; PHP's own setting ends them at once), and `panelkeel-gate` keeps trying for 3 seconds while a socket is away. So visitors see no error during a change, but may wait a little.
- An administrator's value with `trinary_admin_value` 1 is fixed; with 2 the website can change it.

- **A website cannot name the PHP of the account's other websites** in `.htaccess` either. That would be no hole, because both run as the same user, but the gate allows only the website's own pool.

## Proof

`sudo PANELKEEL_E2E=1 tests/php.sh` uses the oldest and the newest installed version (tried with 7.4 and 8.4), or a stand-in if there is only one. It changes versions while visitors come, breaks a service on purpose, and attacks with settings, links, pipes and error pages. `tests/websites.sh` attacks the PHP of another account with old and new versions on both sides.
