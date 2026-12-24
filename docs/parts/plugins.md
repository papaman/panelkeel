# Plugins

Programs of others with pages of their own in the panel, and links to them in the menus.

## What works

- **Links for customers:** `/usr/local/cpanel/scripts/install_plugin` and `uninstall_plugin` read an `install.json` from a folder, `.tar.gz`, `.bz2` or `.zip`: groups and links with order, icon, target and description. Links can go into the documented groups too.
- **Applications (AppConfig):** `register_appconfig`, `unregister_appconfig`, `is_registered_with_appconfig` and `show_appconfig` in `/usr/local/cpanel/bin`, and the files in `/var/cpanel/apps`. Those with `entryurl` are in the administrator's menu.
- **Pages:** PHP and CGI programs, and plain files, from the folders below.
- **PHP:** the class `CPANEL` in `/usr/local/cpanel/php/cpanel.php` with all documented methods, and `WHM` in `WHM.php`. Both put the panel's own frame around a page.
- **API 1:** `get_appconfig_application_list`. Own functions for the screen: `panelkeel_list_plugins`, `panelkeel_remove_plugin`, `panelkeel_unregister_application`.
- **Feature lists:** a link's `feature` (its `id` if there is none) is in the feature lists, unless `featuremanager` is 0. An account without it does not see the link and cannot open the page.
- **Resellers** open the applications whose `acls` they have. `/var/cpanel/resellers` lists what each may do, for the check in the documented PHP example.
- **Screens** for the administrator: hooks, plugins, and a [generator](external.md#the-plugin-file) for the file that `install_plugin` reads.

| Address after the security token | Folder | Runs as | Must be registered |
|---|---|---|---|
| 2083: `/frontend/THEME/…` | `/usr/local/cpanel/base/frontend/THEME` | the customer | no |
| 2083: `/3rdparty/…` | `/usr/local/cpanel/base/3rdparty` | the customer, or `user`, never root | yes |
| 2087: `/cgi/…`, `/addon_plugins/…` and others | `/usr/local/cpanel/whostmgr/docroot`, then `/usr/local/cpanel/3rdparty` | root, or `user` | programs yes, plain files no |

## What does not

- **Template Toolkit pages** (`.tt`, `.tmpl`) and the panel's Perl modules (`Cpanel::…`, `Whostmgr::…`). Many plugins for administrators need them.
- `install_plugin` copies no files of the plugin, as documented: its own installer does that.
- `implements`, webmail applications, comments like `#WHMADDON:` in programs, `dynamicui` files that a plugin writes itself, `get_available_applications`, `get_users_links`.
- `CPANEL`: `exec` knows only the tag `feature`. `cpanelprint` knows `$user`, `$homedir`, `$ip`, `$hostname`, `$httphost`, `$basefile`, `$basedir`, `$lang`, `$random`, `$FORM{}` and some of `$CPDATA{}`. For others the page's error output says so.
- Forms and uploads over 512 KiB. Pages by API token or password: only a signed-in browser opens them.
- No real plugin of a vendor was tried. Their licenses must be read first.

## Rules

- **Only root installs and registers.** The broker checks it, not only the commands.
- **Every file of a page belongs to root**, and nobody else can change it or a folder above it. Links are followed only through such folders. So nothing in a home directory can be a page.
- **An address names one file.** `..`, hidden names, encoded slashes and unknown endings give 404. A plain file is served only if everybody on the server may read it.
- **A page never gets the panel's cookies**, neither the visitor's own nor those of another session in the same browser. It gets `REMOTE_USER` and `cp_security_token` instead.
- **A page cannot change the panel's rules.** Only listed headers pass. It cannot set a cookie in the panel's name or for other hosts. Its own content policy is added to ours.
- **A page for administrators runs as root, as documented, and must check itself what `REMOTE_USER` may do.** `acls` is checked before it starts.
- **Limits:** 120 seconds, 16 MiB, 4 pages at once for one user and 24 together, so that plugins cannot use up the broker.

## Decisions

- **A plugin's script in the browser can do what the visitor can.** The documented plugins call the panel's functions from their pages, so they are on the same address. Installing a plugin means trusting it. For this reason its pages have a wider content policy than the panel's own, which keeps the strict one.
- **An archive is not unpacked.** The command reads the list and the icons from it one by one, so no file in it can land somewhere else. Links are not followed.
- **A feature also closes the other files in the link's folder**, unless they have links of their own (undocumented). The theme's folder needs no registration, so the link is the only place that names a feature.
- **Only root's programs can read `/var/cpanel/resellers`** (undocumented). The panel writes it at each change and at the start, and never reads it.
- **Icons are kept in the panel's state** and sent with a policy that stops scripts in them.
- **Applications live in their documented files**, not in the state, because installers also write them directly. A file with a mistake does not count, and the log says why.
- **The PHP classes call the commands `uapi` and `cpapi2`**, with parameters on standard input. So a plugin has the rights of its user and no others, and hooks work.
- **`display_errors` is off**: faults go to the panel's log, not to the customer.

## Files

| Name | Purpose |
|---|---|
| `/var/cpanel/apps/*.conf` | Registered applications, mode 0600 |
| `/var/cpanel/resellers` | `user:privilege,privilege` for each reseller, written by the panel, mode 0600 |
| `/usr/local/cpanel/3rdparty/NAME/php.ini` | For an application with `phpConfig=NAME` |
| `/usr/local/cpanel/3rdparty/bin/php`, `perl` | Links to the system's programs, for the first line of scripts |
| `integrations/php/` | The PHP classes (MIT) |

Proof: `sudo PANELKEEL_E2E=1 tests/plugins.sh`.
