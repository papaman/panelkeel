# Contributing

Thank you for looking at PanelKeel. Read [README.md](README.md), then [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

This repository is a published copy: the daily work happens in a private one, and its state is copied here after checks. Issues are welcome. A pull request cannot be merged here directly; we carry it over by hand and name you, so please open an issue before you write something large.

## Rules

- **Only public documentation.** Never use, read or copy program files, themes or texts of another hosting panel. By contributing you confirm that you did not. Error texts and screens are our own.
- **Names.** Do not name other hosting panels or their makers. Technical names that compatibility depends on stay: commands, addresses, parameters, fields of answers.
- **An honest API.** Never report success for something that was not done. Name every parameter that had no effect, and refuse what is not supported.
- **Security.** The broker checks everything again. Root never writes, follows links or runs programs inside a home directory. No shell strings. Secrets use the type `Secret`, travel on standard input or in files with mode 0600, and never reach a log, an argument list or an error text.
- **Every change to a service** is checked before the service loads it, and undone if it fails.
- **Documentation** in `docs/parts/` changes together with the code: what works, what does not, and why.
- Simple code, few dependencies. Comments say why, not what.

## Tests

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Our own tests also compare every answer with the published names and types of the interfaces. Those lists belong to others and are not in this repository. Without them the same calls are made, and only our own functions are compared.

The scripts in `tests/` try the parts on a real system, and attack one account from another. They change the machine: run them only on one that you can throw away, with `PANELKEEL_E2E=1`.

## License of contributions

Your contribution gets the license of the files it changes: AGPL-3.0-or-later, or MIT in `crates/api` and `integrations/`.
