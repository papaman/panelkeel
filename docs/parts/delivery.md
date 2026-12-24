# Delivery reports

What became of a message: when it came, from whom, where it went, and what the other server said. Also where an address leads.

## What works

- For customers: `Email/trace_delivery`, `Email/stats_db_status`, and our own `PanelKeelMail/deliveries`. The documentation has no UAPI function for the list on the screen "Track delivery"
- For the administrator and resellers: `emailtrack_search`, `emailtrack_stats`, `emailtrack_user_stats`, `get_unique_recipient_count_per_sender_for_user`, `get_unique_sender_recipient_count_per_user`, and our own `panelkeel_mail_deliveries`, `panelkeel_mail_route`, `panelkeel_mail_summary`. A reseller sees the accounts below, the summary is for the administrator
- Screens "Track delivery" (customer), "Mail delivery reports" and "Mail statistics" (administrator)
- The setting `exim_retention_days` (1 to 10) limits how far back anyone sees

## Files

| File | Purpose |
|---|---|
| `/var/log/exim4/mainlog*` | The record. The panel reads it for every question and stores nothing |
| `/run/panelkeel-mailroute.sock`, `panelkeel-mailroute@.service` | Asks Exim where an address leads. Runs as Exim's user, for one question from root, without a right to change anything |

## Decisions

- **No database of our own.** Exim's log cannot differ from what Exim did. The cost: a search reads the logs, and nothing is older than they are.
- **Strangers write into the log** (names, senders, answers of other servers). A line is read from its start, part by part, and nothing is searched for in their text.
- **Each account sees its own side.** Mail between two accounts of this server shows the sender only that it arrived, not whether the recipient forwards it. The way of an address is masked in the same way.
- **An account sees no mail from before it had the domain**, or from before it was created. A name or domain that is used again shows nothing of its earlier owner.
- **The broker has no network**, and the way of an address needs DNS. So a program of its own asks Exim.

## Limits

- Mail that passes through a forwarder of one account to a forwarder of another, and on from there, is shown to nobody but the administrator beyond the second account.
- Ten days at most: that is how long the distribution keeps the log.
- `deliverytype` and `max_results_by_type` are read as their names say. Their exact meaning is undocumented.
- Subjects are not in the log, so nobody can search for them.

## Tests

`tests/delivery.sh` sends mail through a real Exim and Dovecot: delivered, refused, delayed, forwarded, between accounts. Then an account tries to see or forge the entries of another. Unit tests hold lines with forged parts.
