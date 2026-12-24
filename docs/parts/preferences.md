# Contact addresses, messages, keys and small tools for customers

## What works

- **Contact addresses** (`ContactInformation`): two for each account. A change needs the account's password and the addresses until now, and both the old and the new ones get a message about it.
- **Messages to customers:** a new password, two-factor sign-in on or off, changed contact addresses, a sign-in from a new network, disk space at 80, 90 and 98 %, the month's traffic at 80 and 100 % (the [settings](settings.md) change the steps, and who else hears of it). The customer turns each on or off, and turning one off is itself a message.
- **News** from the provider (`News`), a contact form to the provider (`Contactus`), last sign-in (`LastLogin`), values that a screen wants to keep (`Personalization`).
- **Files:** sizes of folders (`DiskUsage`), size of the trash and deleting from it (`Trash`), pictures (`ImageManager`: size, format, previews), character sets (`Encoding`), progress of unpacking (`ExtractInfo`).
- **Keys:** OpenPGP keys with the system's own gpg (`GPG`), and the servers that SSH knows (`KnownHosts`).
- **Web server:** own file types and other endings that PHP runs (`Mime`), compression (our own `PanelKeelFiles`), pages for errors 400, 401, 403, 404 and 500.
- **Facts for themes, plugins and other tools:** `Batch`, `Branding`, `Chkservd`, `EA4`, `StatsBar`, `Themes`, `UserData`, `Variables`, `WebVhosts` and others.
- Seven screens: contacts and preferences, disk usage, images, encryption keys, file types, compression, error pages.

## What does not

- **Nothing behind it, and the answer says so:** `Pushbullet`, `set_pushbullet_access_token` (messages go by mail only; the token that is read is empty), `CSVImport/doimport` (the documented upload is out of use; the screen “Import addresses” reads tables), `Parser/firstfile_relative_uri`, `Branding/include` and `get_information_for_applications` (the screens have no template files), `Domain/convert_temporary_to_registered` (there are no temporary domains).
- `Chrome/get_dom` gives a plain page with the title, without menu and style. Security questions at sign-in are not built: two-factor sign-in does that better.
- English is the only language, so `Locale` knows one, and there is no screen for translations.
- Nothing warns about certificates that run out. The certificates part can use `Inner::notify` for it.
- Without a mail server no message leaves; the functions say so in a warning. Where the disk limit is not enforced, the message about it is not offered.
- `Stats/list_sites` and `list_stats_by_domain` answer with an empty list and a warning: we count by ourselves, without the programs they ask about.
- File types and endings are written for the websites that exist. A website added later does not get them.
- Pictures: PNG, JPEG, GIF, WebP, BMP, TIFF. Moving pictures are refused, because only their first picture would be left.

## How it works

`crates/broker/src/personal.rs` keeps the choices and decides who gets which message. Messages wait in memory until the broker has finished the request and given back its lock; then Exim gets them on standard input, with the addresses after `--`. Work on files is done by `panelkeel-files`, locked into the home directory ([files](files.md)). gpg and ssh-keyscan run in the apps service, as the customer's user and with the customer's restrictions ([apps](apps.md)).

| File | Purpose |
|---|---|
| `/var/cpanel/news/global-news`, `global-resold`, `OWNER/news` | News. Written by root only; links are not followed, 256 KiB at most |
| `~/.gnupg`, `~/.ssh/known_hosts` | The customer's own, as gpg and ssh keep them |
| `.htaccess` of each website | File types, endings and compression, each in a block with our marks; the rest stays |
| `400.shtml` … `500.shtml` in the folder of the website | Error pages |

## Decisions

- **Messages about sign-ins are off at first,** because they come often. The network is a /24 or, for IPv6, a /64, and the last 20 are known. The panel's own single sign-on for administrators does not count as the customer's sign-in.
- **One message for each step of a limit,** again only after the use fell below it or a new month began.
- **Passphrases** reach gpg on standard input. Its agent, which would remember them, is stopped after each piece of work, and only one piece runs at a time for each account.
- **A known server with another key is refused** until the customer replaces it with `KnownHosts/update`.
- **PHP is the only program that an ending can be given to.** Others would run outside the account's restrictions.
- **`create_thumbnails`:** the percentages are what is left of the size. Undocumented.
- **`Batch/strict`** reads all commands before it runs the first, stops at the first that fails and says which. At most 100, and none inside another. Undocumented.
- **Values named `disable_…`** follow their name where the documented text says the opposite.
- **A contact address cannot begin with `-`, `|`, `/` or `:`,** which mean something to mail programs.

Test: `cargo build --workspace && sudo PANELKEEL_E2E=1 tests/preferences.sh`. It uses the real gpg, sshd and Apache, catches the messages instead of sending them, looks for passphrases in the list of processes, and attacks one account from the other with links.
