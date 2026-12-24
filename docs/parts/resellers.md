# Resellers and feature lists

A reseller is an account that may also use the server's side, for the accounts it owns. A feature list says which tools a customer has.

## What works

- **Resellers**, 17 functions: `setupreseller`, `unsetupreseller`, `listresellers`, privileges (`setacls`, `listacls`, `saveacllist`), limits (`setresellerlimits`, `setresellerpackagelimit`, `acctcounts`, `resellerstats`), name servers and address (`setresellernameservers`, `setresellerips`, `getresellerips`, `setresellermainip`), all accounts at once (`suspendreseller`, `unsuspendreseller`, `terminatereseller`). `createacct` has `owner` and `reseller`, `modifyacct` has `owner`. UAPI: `Resellers/list_accounts`.
- **`panelkeel_reseller`** (`user`) is our own: the published API can set all this but not show it. The screens use it.
- **Feature lists**, 13 functions, and UAPI `Features` (5): lists, a list for each package, and exceptions for one account (`add_override_features_for_user`).
- **Packages**: `editpkg`, `getpkginfo`, `list_users`, `listsuspended`, `get_current_users_count`, `get_maximum_users`.
- Resellers sign in on port 2087 with a password, a session or their own API tokens. A token never has more than the reseller has at that moment.
- [Screens](screens.md) for all of it. Menus show only what the person may use.

## Who may do what

One table, `rule()` in `crates/broker/src/access.rs`, says for each operation whose account it concerns and which feature it needs. `check` runs before every operation, under the same lock.

| Caller | Reaches | Feature lists |
|---|---|---|
| root, or a reseller with `all` | everything | do not bind |
| a reseller | the accounts it owns, with the privileges it was given | bind |
| a customer | their own account | bind |

- **A name out of reach is answered like a name that does not exist**, so nobody learns what is on the server. The exception is a new account or domain, which has to say that a name is taken.
- **An operation that touches two things checks both.** Only root decides who owns an account.
- **A reseller never acts on another reseller's own account, even if it owns it.** Our choice: that account is the key to more accounts.
- A reseller manages its own account only if it owns itself (`makeowner`). Otherwise the lists leave that account out.
- Packages and feature lists of a reseller have its name and `_` in front. Without the prefix a reseller sees only shared packages, and only with `viewglobalpackages`.
- **A token of root without `all` does nothing to an account that has `all`**, whatever else it may do. With only `passwd` it could otherwise set a new password there and sign in with all privileges.
- Only root adds domains and zones below names that root's zones, the server or a public suffix have.

**Add an operation:** a line in `rule()`, which has no arm for “everything else”, and one in `crates/broker/src/every.rs`. A test fails if either is missing. **Add a feature:** a line in `KNOWN` in `crates/broker/src/features.rs`, and its name in `rule()`.

## A token that sells resellers

Setting up a reseller needs `all`, and a billing system must not have that. `panelkeel-resellers` is our own privilege for such a token of root. It opens `setupreseller` (not `makeowner`), `setresellerlimits`, `setacls` with `acllist`, `listacls`, `listresellers`, `panelkeel_reseller`, and with `create-user-session` a session as a reseller. `suspendreseller` and `terminatereseller` ask besides for `suspend-acct` or `kill-acct`.

It chooses among the lists that an administrator saved, but writes none, names no single privileges, and is refused a list with `all`. A reseller cannot have it. Whoever steals the token can give any saved list to any account, so save only lists that you would sell.

## What does not

- **A reseller's traffic limit stops no website.** Without overselling it limits what the reseller promises; with it, new promises are refused once the accounts have used that much in this month. Traffic is that of [websites](statistics.md) only.
- Only the server's shared address can be given to a reseller.
- `setacls` refuses `acl-disallow-shell`, whose name and description contradict each other. The value 0 is refused where only 1 is documented.
- Everything about the whole server needs `all`, also the mail queue and forwards of system users.

## Decisions

- **A feature that is off closes the tool, not what was made with it.** Mailboxes, databases and domains go on working.
- `disabled` wins over every other list, then come the account's exceptions, its package's list, and `default` for what that list does not mention.
- The names `cron`, `forwarders`, `indexmanager`, `password`, `phpmyadmin`, `postgres`, `remotemysql` and `webprotect` for features are undocumented guesses, and so are `multiphp`, `multiphp_ini_editor`, `hotlink`, `awstats` (visitor statistics), `bandwidth`, `lastvisits`, `errlog` and `rawlog`.
- `editpkg` keeps values that the call leaves out (undocumented). Accounts get only the values that changed, so what was set for one account stays.
- Privileges about packages (`allow-unlimited-pkgs`, `allow-shell`) also count for `modifyacct`. Otherwise it would be a way around them.
- An account that owns others is not removed. `terminatereseller` removes the customers first.
- `unsetupreseller` leaves the accounts, packages and lists with their owner. A new `setupreseller` starts without privileges.
- `unsuspendreseller` ends all suspensions of its accounts, also earlier ones, as documented.
- `get_feature_names` needs no privilege. `Resellers/list_accounts` marks the calling account as `select` (undocumented).

## Files

`resellers` and `features` in `/var/lib/panelkeel/state.json`. The privileges also go to `/var/cpanel/resellers`, for [plugins](plugins.md).

## Proof

`cargo test` runs every operation and every function as a reseller with every privilege except `all`, against another reseller's customer, root's customer and the other reseller, and compares the answers with those for a name that nobody has. `sudo PANELKEEL_E2E=1 tests/resellers.sh` does the same over HTTPS with real accounts, and tests tokens, sessions, limits at the same moment, tools that are off, and removal.
