# Sign-in with other providers, and links to other programs

People sign in with an account that they have elsewhere (OpenID Connect). A billing system puts links into a customer's menu that sign the customer in there.

## Sign-in with other providers

- **Any provider with OpenID Connect.** Google is there from the start, without a client. Others are added by name and address on the screen "Sign-in with other providers", or with our own functions `panelkeel_add_authentication_provider`, `panelkeel_authentication_providers` and `panelkeel_remove_authentication_provider`. The administrator registers the server with the provider and enters the client ID and secret, for customers, server management and webmail together or one by one.
- **Addresses:** `/openid_connect/ID` begins, `/openid_connect_callback/ID` is where the provider sends people back to. Each port has its own. The screen shows them for copying.
- **The first time**, the panel asks for the password of the account that belongs to this identity. From then on the provider is enough. An administrator can also connect an account (`link_user_authn_provider`).
- **Several accounts** can belong to one identity: a page asks which one to open.
- **API 1:** `get_available_authentication_providers`, `enable_…` and `disable_authentication_provider`, `disable_failing_authentication_providers`, `get_provider_configuration_fields`, `get_…` and `set_provider_client_configurations`, `get_…` and `set_provider_display_configurations`, `get_users_authn_linked_accounts`, `link_…` and `unlink_user_authn_provider`.
- **UAPI:** the four functions of `ExternalAuthentication`. Customers have the screen "Connected sign-ins".

### What does not

- **No provider outside was tried**, because that needs a registered client. The tests use a stand-in on the same machine.
- Providers that only have OAuth 2.0 or SAML. Signatures other than RS256 and ES256. Clients without a secret.
- Mail programs, FTP, the web disk and API calls still need a password or a token.
- People with a mailbox connect on webmail's sign-in page only. An administrator disconnects them.
- Connections and links to other programs are not in account archives. Another server is another client, and the tokens of links belong to this server.

### Rules

- **The provider says who somebody is, never which account that is.** Only its own number for a person (`sub`) counts. An email address opens nothing, because it can be given to somebody else.
- **Connecting needs the password** and the second factor. A session that began with a provider, a token or an address for single sign-on cannot connect another identity.
- **What stops a password stops this too:** suspension, a locked password, blocked addresses, addresses that root may come from. The second factor is still asked.
- **An attempt** belongs to one browser (a cookie for the way back only), one provider and one port. It lasts 10 minutes and works once. State, nonce and PKCE are always used, and the answer's issuer is compared.
- **Client secrets** are shown to nobody but an administrator with all privileges who calls the documented functions, and never on a screen. They are in `state.json` (0600).
- **Who may decide:** providers need `all`. Connections of others need `manage-oidc`, only for own customers. Another reseller's need `all`.
- **Limits:** 100 beginnings in 10 minutes from one address, 5,000 open attempts, 8 questions to providers at once, 20 connections for one user, 50 providers.
- Accounts get a message when an identity is connected.

## Links to other programs

- **API 1:** `create_integration_link`, `create_integration_group`, `get_…`, `list_…` and `remove_…` of both, `update_integration_link_token`. The link is in the menu of that one customer.
- **Opening it** asks the program at `autologin_token_url` with the documented form (`app`, `token`, `user`, `subscriber_unique_id`, `context`) and sends the browser to the address in its answer. `retry` in the answer makes the browser wait, at most 60 seconds and 3 tries. If the program does not answer, the browser goes to `url` if the link has one.
- **UAPI `Integration/fetch_url`** gives the address that the link would open, under the same rules. `redirect_url` and `url` are the same (undocumented how they differ).
- **`…_connected_application`** keeps a name and a JSON object for each administrator or reseller. Nobody sees those of another.

### Rules

- **Only the account's owner in a browser** can open a link: no team user, no API token.
- **Requests go to public addresses only**, and to this server's own on ports 80 and 443. The name is looked up once, and the connection goes to that address. So a reseller cannot look into a private network.
- **The token** leaves the server only for the program. No function shows it.
- Pictures are PNG, at most 64 KiB. 100 links and 100 groups for an account.

## The plugin file

"Plugin file generator" makes the `.tar.gz` that `install_plugin` reads ([plugins](plugins.md)): groups, links and their pictures. Our own function `panelkeel_make_plugin_file` does the work. It only makes the file. It warns if this server already has something with the same ID, and cannot know about plugins elsewhere.

## Decisions

- **The broker decides, `panelkeel-watch` asks.** The broker has no network. The helper passes one request to `curl`, whose settings, with the secrets, go through standard input. Certificates are checked. For a provider no address is off limits, because only root sets it and many run their own inside their network.
- **What a provider publishes about itself is kept for a day.** An unknown key is looked up again, at most every 5 minutes.
- **`disable_failing_authentication_providers`** turns off a provider whose settings cannot work. One that does not answer stays on and is reported, because nobody would turn it on again after a short fault (undocumented).
- **With another host name in the address**, the browser first goes to the server's own name, because providers accept only registered addresses.
- **The one button in `get_available_authentication_providers`** that stands for all three services is that of customers (undocumented).
- **`subject_unique_identifier`** is accepted as text, because real ones are longer than a number can hold.
- **A link without a group**, or whose group was removed, is under Preferences (undocumented).
- **Removing a provider removes its connections.** Otherwise a new one with the same ID would open the old accounts.

## Files and proof

Everything is in `state.json`: `external`, `integration`. The code is `external.rs`, `external/token.rs` and `integration.rs` in `crates/broker/src`, `web.rs` in `crates/watch/src`, and `external.rs` in `crates/web/src`.

`sudo PANELKEEL_E2E=1 tests/external.sh` signs in to real accounts with a stand-in provider that also lies: no signature, a foreign key, old, for somebody else. `tests/screens.sh` does it in a browser.
