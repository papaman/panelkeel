# Security

PanelKeel is early software and not meant for real servers yet. An outside security review has not taken place.

## Reporting a problem

Please report it in private: on the page of this repository, open **Security**, then **Report a vulnerability**. Do not open a public issue for it.

Helpful are the commit, the Linux system, what an attacker needs to have, and the steps or a script that shows the problem. Try it only on machines of your own.

We answer as soon as we can, tell you what we found, and name you in the entry about the correction if you like. There is no reward program.

Only the newest state of the `main` branch gets corrections.

## What counts

Above all, everything that crosses one of these borders:

- One account reaches files, databases, mail or settings of another account, or of the server.
- A reseller or an API token does more than its privileges allow.
- A visitor, or a mail from outside, reaches what needs a sign-in.
- A password, token or private key shows up in a log, a list of processes or an error text.

Limits that we know of are written in the pages in `docs/parts/`.
