# WHMCS

WHMCS sells hosting and creates the accounts. PanelKeel has its own module for it in `integrations/whmcs`, written from the public documentation for module developers and MIT licensed, because it runs inside someone else's program.

Hosting products, reseller products and traffic were tried in WHMCS 9.1.3 on 2026-12-24, with PanelKeel on another machine: see “Tried in the real program”. The automatic tests use `tests/whmcs.php` instead, which calls the module as the documentation describes.

## Set up

1. Copy the folder `integrations/whmcs/modules/servers/panelkeel` into `modules/servers/` of WHMCS.
2. On the server, make a token with only these privileges:

   ```
   whmapi1 api_token_create token_name=billing acl-0=create-acct acl-1=create-user-session acl-2=kill-acct \
     acl-3=list-accts acl-4=list-pkgs acl-5=passwd acl-6=suspend-acct acl-7=upgrade-account acl-8=show-bandwidth whitelist_ip-0=ADDRESS_OF_WHMCS
   ```
3. In WHMCS open System Settings, Servers, “Add New Server”: module PanelKeel, the server's host name, user `root`, no password, and the token in the field “Access Hash”. “Test Connection” names missing privileges, and turns SSL on by itself. Give the server a name and save.
4. Make a product of the type “Shared Hosting” with this module. Under “Module Settings” choose a package of the server, and when WHMCS creates the account. “Create as Hidden” is on at first, so nobody sees the product until you turn it off.

The token works only from the address of WHMCS. If WHMCS has several, name each of them (`whitelist_ip-1=…`).

Older tokens without `show-bandwidth` go on working. The traffic then stays empty, and the module log says why.

### Reseller products

1. On the server, save what a reseller may do, under “Privilege lists” or with `saveacllist`. `create-acct`, `list-accts`, `list-pkgs`, `viewglobalpackages`, `suspend-acct`, `kill-acct`, `passwd`, `upgrade-account`, `create-user-session` and `show-bandwidth` are a good start.
2. Make the token with `acl-9=panelkeel-resellers` too. It does not need `all`: see [resellers](resellers.md).
3. Make a product of the type “Reseller Hosting”. Under “Module Settings” choose the package for the reseller's own account, the list, and the limits for all accounts of the reseller together. Disk space and traffic belong together; empty means no limit.

If the server's certificate is not from a known authority, add its public key to the access hash, on a line of its own. Then only the server with this key is accepted:

```
echo sha256//$(openssl x509 -in CERTIFICATE -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
```

## What works

| In WHMCS | Server function |
|---|---|
| Create, suspend, unsuspend, terminate | `createacct`, `suspendacct`, `unsuspendacct`, `removeacct` |
| Change password, upgrade | `passwd`, `changepackage` |
| Test Connection, list of packages | `myprivs`, `listpkgs` |
| Open the panel: a button for the customer on the home page and on the page of the service, and one for administrators beside the service | `create_user_session` |
| Daily disk space and traffic of this month | `listaccts`, `showbw` |
| Server Sync | `listaccts` |
| Create a reseller | `createacct`, `setupreseller`, `setresellerlimits`, `setacls` |
| Suspend a reseller with all customers, and open them again | `suspendreseller`, `unsuspendacct` for each |
| Terminate a reseller | `removeacct`, or `terminatereseller` if the product says so |
| Change the product of a reseller, or make one of a hosting account | the same as to create, and `changepackage` |

## What does not

- Usage billing, configurable options, addons.
- From a reseller product to a hosting product: refused until somebody ends the reseller status on the server.
- Name servers and packages of a single reseller are set on the server.
- Opening the server as administrator needs a token with all privileges. The narrow token above opens customers' panels only.

## Decisions

- **Our own module, not the one for other panels that WHMCS brings along.** Its documentation says that it requires a server with a valid license of that panel, and has an error for servers without one. PanelKeel has no such license and must not pretend to. The functions behind it stay compatible for every other tool.
- **The connection is always encrypted and always checked.** The token controls all accounts.
- **Nothing is guessed.** No package, no user name or an unknown package is an error that the administrator sees.
- **Terminating a reseller does not delete the customers' accounts** unless “Remove customers of a reseller” is on in the product. WHMCS can terminate by itself, and one unpaid bill would then delete many websites. Without the setting the server refuses while the reseller has customers. With it, the domain of the service must also be the one of the account.
- **A new reseller gets the limits before the privileges.** If a step fails, the new account is removed again.
- **Unsuspending leaves customers closed whom the reseller had closed.** `unsuspendreseller` would open them. The module opens those that have the same reason as the reseller, which it marks with the reseller's name.
- **A reseller's usage is that of the own account and of all customers.** The limit is that of the own package plus the reseller's; if one of them has none, there is none.
- Server Sync leaves out accounts of a reseller's customers, because they are no services in WHMCS.
- The module log has changes and failures, not every question to the server.
- Names of accounts, not domains, connect WHMCS with the server: a customer can change the domain.
- Passwords and tokens are masked in the module log; addresses that open a panel are not logged.

## Tried in the real program

Everything was done in WHMCS's own pages, as a customer and as an administrator, and then checked on the server.

- The connection. A wrong token and an unknown certificate were refused with a clear message.
- An order that creates the account by itself, and one that waits until an administrator accepts it.
- Suspend, with a reason that has quotes, `&` and `<`: it arrives as typed. Unsuspend.
- An unpaid bill: WHMCS suspended the account by itself, and opened it again when the payment was entered.
- A new password, from the administrator and from the customer, with `&`, `<`, quotes, `%`, `+`, backslashes and letters such as `é`.
- Another package, and removal. A second creation and a suspension after the removal give the server's own message.
- Server Sync shows the accounts as equal. The daily disk usage arrives.
- The module log has no password and no token.

Reseller products and traffic, with the narrow token:

- An order that an administrator accepted created a reseller with the privileges, limits and package of the product. The reseller made customers up to the limit; the next one was refused.
- Suspend reached the customers and shut the reseller out. Unsuspend opened them, except the one the reseller had closed.
- A larger product, a new password, and both buttons of the customer: for the own customers and for the own panel.
- A hosting account became a reseller. The way back was refused with a clear message.
- Terminate was refused while the reseller had customers. With “Remove customers of a reseller” it removed the reseller and the customers, and no other account.
- The usage task of WHMCS filled disk space and traffic, for a reseller together with the customers. WHMCS shows both in MB.

Not tried in the real program: an unpaid bill of a reseller, a reseller product ordered in the shop, Server Sync while a reseller has customers, and what the log says about a token without `show-bandwidth`. All but the first two are in the automatic test.

Found and corrected: customers had no button that opens their panel.

Known limits of WHMCS 9.1.3: a password with a written-out HTML code, such as `&amp;`, reaches the module as `&`, so the customer has to type that. “Remote Usage Stats” in the list of servers stays empty, because WHMCS does not document how a module can fill it. The list shows no button for administrators to open the server.

## Proof

`sudo PANELKEEL_E2E=1 tests/whmcs.sh` needs PHP with curl. It orders, suspends, changes, opens and removes a real account over HTTPS, and tries wrong tokens, missing privileges, an unknown certificate and empty names. It does the same with a reseller who has customers, and with a reseller who has all privileges, whom the token must not reach. It also makes a token with every privilege that the WHMCS documentation asks for.
