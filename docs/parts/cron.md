# Cron jobs

## What works

- **API 2 `Cron`**, all 7 functions: `add_line`, `edit_line`, `remove_line`, `listcron`, `fetchcron`, `get_email`, `set_email`. The screen "Cron jobs" uses them.
- The jobs run from the account's own crontab, so what the customer changes in a shell with `crontab -e` appears here, and the other way round. Comments, variables and lines like `@daily` stay as they are.
- Suspended accounts have no jobs run: their login is expired, and cron checks that. Proven by the test.

## What does not

- Lines like `@daily` are kept but not listed or changed, because the functions only know the five fields of a time.
- Commands must be UTF-8 text on one line.
- The command of a running job is visible to other users of the server in the list of processes. The screen says not to put passwords in it.

## How it works

Only `crontab -u USER` reads and writes the file, and the text travels on standard input. The broker parses the file, changes one line and gives the whole back, under its lock.

| File | Purpose |
|---|---|
| `/var/spool/cron/crontabs/USER` | Written by `crontab` only |

## Decisions

- **`line` in `remove_line` is the number of the line in the file**, as `listcron` gives it, not the number of the job. Undocumented. Our own parameter `linekey` makes sure that the line is still the same one; the screen sends it.
- **An account's jobs go before its user does**, also those of `at` and `batch`. Otherwise they would stay forever.
- **Jobs run with `/bin/sh` and the account's rights, not in the restricted shell**, like programs that PHP starts. The restricted shell limits what a person who signs in can see. A jail for jobs alone would protect nothing, because a website can start the same programs. In the restricted shell itself `crontab` does not work; the screen does.

Test: `cargo build --workspace && sudo PANELKEEL_E2E=1 tests/cron.sh`, which starts this machine's cron.
