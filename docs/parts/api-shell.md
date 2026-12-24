# API shell

A screen where resellers try the functions that programs use.

## What works

- Every function of UAPI and of API 2 that this server has, with the values that it needs, filter, sorting, pages and, for API 2, chosen fields. The answer is shown as a tree, a table or text.
- The screen shows the address and the data of the same call for a program.
- It appears for a reseller whose account has the feature `api_shell`, after an administrator switched on the [setting](settings.md) `api_shell`. That is documented. The setting is off by default.

## What does not

- One filter and one order at a time. API 2 takes more filters, and the screen has one.
- No HTTP headers beside the answer.

## Files

`crates/web/ui/kit/api-shell.js` is the form and the answer, for any API: a screen gives it a list of functions, how to call one, and the names of the controls. `crates/web/src/functions.rs` makes the lists `customer-functions.js` and `server-functions.js` from the functions of this server and the published names of their parameters.

## Decisions

- **The shell opens nothing new.** It sends the same requests as every other screen, with the same session, and the broker checks each of them. The setting only hides a tool.
- **`get_server_information` says for `api_shell` whether this account has it.** The documentation does not say which of the two it means.

## Proof

`PART=shell tests/customer-screens.sh`, and the tests of the settings.
