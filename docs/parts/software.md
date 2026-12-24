# Software: packages, versions of PHP and updates

The administrator installs, updates and removes programs in the browser or through functions. Screens: “PHP versions and extensions”, “Updates”, “Software”. With apt, or with dnf on AlmaLinux.

## What works

- **Versions of PHP and extensions:** the distribution's version, and on Debian and Ubuntu 7.4 to 8.5 from [packages.sury.org](php.md#more-versions). A version comes with the extensions that nearly every website needs. A plan is shown before anything changes.
- **Packages:** search, install, update, remove. API 1 `package_manager_*`, `ea4_*`, `list_rpms`, `installed_versions`.
- **Updates of the system:** by hand, or every night between 1 and 5. The kernel only when chosen, because it counts after a restart only.
- **Updates and repair of the panel:** API 1 `get_update_availability`, `start_cpanel_update`, `set_cpanel_updates`, `update_updateconf`, if the build knows an address for new versions. See [install](install.md#updates).
- Documented names such as `ea-php83-php-gd` are translated to the distribution's, such as `php8.3-gd`, and back. A name without a counterpart is refused.

Own functions for the screens: `panelkeel_php`, `panelkeel_plan_packages`, `panelkeel_search_packages`, `panelkeel_refresh_packages`, `panelkeel_update_system`, `panelkeel_updates`, `panelkeel_set_updates`, `panelkeel_look_for_update`, `panelkeel_software_jobs`.

## What does not

- **Refused:** programs that run inside the web server (`libapache2-mod-php*`, Perl, Python, and others in `crates/software/src/names.rs`), because one account could read all others there; packages that the panel needs; a version of PHP that a website uses; services that do the work of one of the panel's.
- `update_updateconf` refuses `SARULESUP`, `SECURITY_UPDATES` and `STAGING_DIR`, and version numbers as a tier.
- Not there: pinning single packages (`edit_rpm_version` and its relatives), other systems' plugins for packages, modules built from Perl's, PECL's and PEAR's archives. Extensions come as packages.
- NGINX and its cache.
- More versions of PHP on AlmaLinux: only the distribution's own. Another one is refused.
- Recommended packages are not installed, and settings of removed packages stay.
- Packages that came later than the installation of the panel are not in the list that `panelkeel remove` prints.
- A new version from packages.sury.org also brings newer shared libraries, such as `libpcre2`.

## How it works

The broker has no network, and restarts when the panel is updated. So it only writes a job down and starts `panelkeel-software@N.service`. That program reads the lists of packages, makes the plan again, checks it again, and changes nothing if the plan is now another one in what matters. One job at a time. A job that was interrupted is shown as failed, and the next one completes half-installed packages first.

A version of PHP is held back from websites (`php-X.Y.busy`) while it comes or goes. Its default pool is written before the package arrives, so that it never runs with the distribution's shared one.

| File | Purpose |
|---|---|
| `/var/lib/panelkeel/software` | Jobs `N.json`, `N.log`, `N.done` (the last 30), profiles, what the last look for versions found. Only for root |
| `/usr/share/panelkeel/deploy/php` | `source.sh` adds the source of more versions, `pool.sh` writes the harmless default pool |
| `# Packages:` in `deploy/setup/*.sh` | What the panel needs, and therefore never removes. **Name everything there that a part installs** |

## Decisions

- **Nothing is updated by itself until the administrator wants it**, because an update can interrupt services.
- **An update that would remove a package is refused.** Someone must look at it.
- **Changed settings win** over those of a new package (`--force-confdef`, `--force-confold`).
- **The program has no sandbox.** Scripts of packages may change anything, so one would only pretend. Instead its input is a list of checked names, and only root can start it.
- A failure at night becomes a message to the administrator. A success does not.

Test: `tests/software.sh`, on a real systemd. It fetches the packages first and then works in a copy of the machine.
