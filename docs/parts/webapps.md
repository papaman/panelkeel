# Web applications

Customers take a Node.js application from Git or from an archive. The panel finds out what it is, builds it, and runs it on a domain of its own. All of it runs as the customer, in the service of [apps](apps.md).

## What works

| Interface | Functions |
|---|---|
| Customer, `WebApp` | All 17: stage, configure, deploy, redeploy (GET and POST), start, stop, restart, set_mode, delete, list, fetch_logs, diagnose, get_available, get_owned_domains, has_feature |
| Administrator, `WebApp/…` | All 6: list, versions (get and set), health settings (get and set), flapping_apps |

- **Source**: ZIP or tar from the home directory, or Git over HTTPS or SSH, with a key of the account. A passphrase travels only in the body of a POST request and is never stored.
- **Suggestions** for commands and folders come from `package.json`: 22 frameworks, npm, Yarn 1 and pnpm, `engines.node`. An application without a program becomes files that the web server shows.
- **A failed deploy leaves the website as it is**, says in which step it failed and why, and names the version of Node.js that a package asks for.
- **Variables** are in `.env` in the source. They are refused while the repository would publish that file.
- **Databases**: a new one, or one that exists, in MariaDB or PostgreSQL. The application gets a user of its own and finds the access in `DB_*`. The password is in no answer.
- **Health**: every 5 minutes or more, the panel asks each application through its website. Incidents of 24 hours are counted. Starting it again automatically is off until the administrator or the customer turns it on. It has a pause and a daily limit, and does not happen when most applications fail at once.
- [Backups](backup.md) have the applications. A restore gives them new secret socket names.
- Screens: “Web applications” for customers and for the administrator.

## What does not

- **Containers.** `container_name` only names the deployed application, `image` is empty, and what comes from a container is null: memory, restarts by its engine. `sse_url` is left out.
- Other runtimes than Node.js; bun; newer Yarn unless the repository brings it (`yarnPath`).
- Git servers that only give out files (without the “smart” protocol), submodules and Git LFS.
- Messages to customers about their applications. Only the administrator gets one, when many fail.
- Limits per package. 10 applications for an account, and the memory and processes that it shares with its other apps.
- Logs of a build are there for the last 30 jobs of the account.
- New versions of Node.js do not come by themselves: run `node.sh add` again.

## Files and services

| What | Where |
|---|---|
| Rules, records, deploys | `crates/broker/src/apps/web.rs`; checks in `apps/health.rs` |
| Work as the customer | `crates/apps/src/webapp.rs`, visitors in `forward.rs`, versions in `runtimes.rs` |
| Loaded into every Node.js program | `crates/apps/files/weblisten.cjs` |
| An application | `~/.webapps/NAME`: `source`, and `site` with the published files; `NAME.bak` after it was deleted |
| Logs | `~/.panelkeel/logs` |
| Versions of Node.js | `/usr/lib/panelkeel-node/NN`, and the distribution's |
| To add, renew or remove one | `sh /usr/share/panelkeel/deploy/node.sh add 24` (or `add lts`, `remove 24`, `list`) |

The setup adds the two newest versions with long support from nodejs.org, compared with the checksums there over HTTPS. Without that connection it goes on, and only the distribution's version is there.

## Decisions

- **No port is opened.** Ports belong to nobody: another account could take one first and read the visitors' passwords. A program asks for `PORT` as usual, and `weblisten.cjs` gives it a socket in the home directory instead. Programs that are not Node.js therefore do not work.
- **The web server does not touch that socket**, because the customer could put a link to somebody else's in its place. It speaks to a small program of the panel that runs as the customer and passes everything on.
- **A stopped application answers 503.** The website's folder, with whatever lies in it, does not come back until the application is deleted.
- **Published files are copied**, without hidden files, `node_modules` and what the customer may not read. So a build that runs does not change the website.
- **An address with a password in it is refused**, as for [repositories](apps.md).
- **A program that takes connections but never answers** is ill, too. It is asked directly before anybody blames the domain.
- Changed settings wait for the next deploy. Variables, mode and database count at once.
- A start or stop is waited for up to 10 seconds. If it takes longer, the answer says so with a warning.
- Undocumented, chosen simply: `deploy_id` is `dp-DATE-NUMBER`; a start command makes a server and an output folder makes files; `flapping_apps` also names the `user`.
- The installed packages come back if a new installation fails, because the running program needs them at its next start.

## Proof

`sudo PANELKEEL_E2E=1 tests/webapps.sh` builds and runs applications from an archive and from Git with every version of Node.js, npm, Yarn and pnpm, breaks them in four ways, and attacks them from another account: sources, addresses, names, domains, databases, links in place of the panel's files and sockets. It also covers suspension, backup, restore and removal. `tests/screens.sh` uses the screens. Not tested here: private repositories over SSH on a real server, arm64, and limits with cgroup v2 ([apps](apps.md)).

The customer's functions need the feature `webapp`, an undocumented guess. Of team users, only administrators of the team have it, because whoever deploys can run programs as the account. A demo account can look at what there is to choose, but at no application: the variables may hold passwords.
