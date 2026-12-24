# Terminal in the browser

A customer whose account has a shell opens it in the panel, without an SSH program. It is the riskiest screen of the customer area, so this page says what stands between the internet and the shell.

## What works

- The account's own shell, restricted or full, as the administrator chose it ([security](security.md)). An account without one is told so.
- Colours, editors such as vim, wide and accented letters, the whole screen, copying and pasting, phones. The size follows the window. Lines of the past: 2000.
- The first time, a warning has to be accepted.

## What does not

- Reports of the mouse to programs, and pictures.
- Programs that need more rights than the account has, such as `passwd`, `sudo` and `crontab`: nothing in this terminal can gain any. Use the [cron jobs](cron.md) screen and SSH.
- A terminal does not go on after a lost connection. A new one begins.
- The limits of memory for an account need cgroup v2, as with [apps](apps.md), and are **not tested yet** with it.

## The way of a letter

Browser, `panelkeel-web` (WebSocket at `/cpsess…/terminal/socket`), and from there over a connection that the broker handed over to a process of the customer. The broker opens the door and does not see what goes through.

| What | Where |
|---|---|
| Who may open one | `crates/broker/src/terminal.rs` |
| Service that starts shells, and the customer's side | `crates/apps/src/terminal.rs`, unit `panelkeel-terminal.service`, user `panelkeel-apps` |
| Its socket, only for root | `/run/panelkeel-terminal/terminal.sock` |
| Between the browser and the shell | `crates/web/src/terminal.rs` |
| Drawing | `crates/web/ui/kit/vt.js`, `crates/web/ui/customer/terminal.js` |

## Decisions

- **Only a signed-in browser.** No API token, password or program of the account opens one. The request must come from the panel's own page (`Origin`), because browsers let every website open such a connection and send the cookie along.
- **Only for oneself.** The administrator and resellers get a customer's terminal only by signing in as the customer. Team users need the role of an administrator of the account; that role can run programs already.
- **It ends** when the browser goes, after signing out, when the account loses its shell or is suspended: within about 10 seconds. Only typing keeps the session alive; a program that prints does not.
- **A program started with `nohup` stays**, as over SSH, until the account is suspended or removed.
- **No more rights:** the shell gets no capabilities and `no_new_privs`, also the full one. Other than over SSH, a hole in a program with special rights helps nobody here.
- **Limits:** 5 terminals for an account, 100 for the server. A program that prints faster than the browser draws has to wait after 512 KB.
- **A service of its own**, not the one of the apps: the restricted shell needs to make namespaces and a `/proc` of its own, and a unit that covers `/proc` prevents that.
- **Nothing that is typed or printed is stored or logged.** The log says who opened a terminal and when.
- **What the server prints becomes text, never markup.** The drawing knows a fixed set of sequences. It never answers with something that a printed text chose, does not write to the clipboard, and opens no links.
- **An own program for drawing** instead of a library, because everything in the panel's pages is ours and small. It is tested with vim in a real browser.

Tests, as root with `PANELKEEL_E2E=1`: `tests/terminal.sh` (real shells through the web server, and attacks from another site, session and account), `tests/terminal-unit.sh` (the unit with systemd), `PART=terminal tests/customer-screens.sh` (a real browser).
