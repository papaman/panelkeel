# Settings of the web server for all websites

The administrator changes how Apache works for everyone. Screen: “Web server”. What single websites can change is in [websites](websites.md) and [settings](settings.md).

## What works

- **15 settings** (the list with limits is in `crates/proto/src/webserver.rs`): versions of TLS, ciphers, OCSP stapling, what the web server says about itself, TRACE, ETag, level of the log, number of visitors at the same time, timeouts, connections that stay open. An empty value brings the usual one back.
- **Index pages:** which file is shown for a folder, in which order. Counts at once for all websites, also for new ones.
- **Logs of the websites:** how often a log begins anew, how many old ones stay, and a size at which it begins anew earlier.
- **Own text** in three places: before everything, before the websites, after the websites.

Own functions, because the public documentation has none for this: `panelkeel_web_server`, `panelkeel_set_web_server`, `panelkeel_set_index_names`, `panelkeel_set_log_rotation`, `panelkeel_web_server_texts`, `panelkeel_set_web_server_text`. Only for the administrator with all rights.

## What does not

- Options of the folder “/” and `ExtendedStatus`: they would open the walls between accounts, or show visitors of one website to others.
- The format of the logs: the [statistics](statistics.md) read it.
- `RLimitCPU` and `RLimitMEM`, and logs through a program: PHP does not run inside the web server here.
- NGINX, its cache, and passing visitors on to other servers.
- The panel's own log has [its own rotation](log.md).

## How it works

Each change is written, tested with `apache2ctl configtest`, and loaded. Then the broker watches for two seconds whether the web server lives, because the test does not see everything: a port that is in use ends the web server only when it loads the text. If anything fails, the old file comes back, and the web server is started again if needed.

A greater number of visitors needs more processes than Apache was started with (`ServerLimit`). Only then it restarts, which ends open connections.

| File in `/etc/apache2/conf-enabled` | Purpose |
|---|---|
| `zy-panelkeel-settings.conf` | The settings |
| `000-panelkeel-text.conf`, `panelkeel-text.conf`, `zz-panelkeel-text.conf` | The three texts, mode 0600 |

The rotation is in `/etc/logrotate.d/panelkeel-websites`, tested with `logrotate --debug`. The broker writes settings and rotation again when it starts, if they differ from its state. The texts live only in their files. Removing the panel removes all of them.

## Decisions

- **Own text has the full rights of the web server**, so it can also break the walls between accounts. The screen says so.
- **OpenSSL checks the ciphers**, because Apache's test accepts a list without a single valid one and then does not start.
- **An error of the web server is shown, but not written to the panel's log**, because it can quote a line with a password.

## Test

`tests/web-server.sh`: real Apache, logrotate and OpenSSL under systemd, with a text that ends the web server, and attacks from an account.
