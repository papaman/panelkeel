# Files: file manager, folders with a password, SSH keys

## What works

- **UAPI `Fileman`**, all 25 functions, and **API 2 `Fileman`**: `fileop`, `getabsdir`, `getdiskinfo`, `getedittype`, `mkdir`, `mkfile`, `savefile`, `search`.
- **Uploads** as documented, `POST …/execute/Fileman/upload_files` with a multipart form, streamed to the disk without a copy in memory. **Downloads** from `…/files/download?path=…`, our own address.
- Trash with restore, zip, tar, tar.gz, tar.bz2 and gz, text in other character sets, search.
- **Folders with a password**: UAPI `DirectoryPrivacy` (6) and API 2 `Htaccess::listuser(s)`. **Lists of files** in folders without a start page: UAPI `DirectoryIndexes` (3).
- **SSH keys**: UAPI `SSH` (6), and API 2 `SSH`: `authkey`, `delkey`, `fetchkey`, `genkey`, `importkey`, `listkeys`. Keys are made as RSA with 2048 to 4096 bits. Brought keys can also be Ed25519 and ECDSA.
- **HTML editor** for pages, from the file manager: text, headings, lists, colours, links, pictures, tables, find and replace, undo, and the source text.
- A suspended account's files can be read by nobody through the panel until it is unsuspended.

## What does not

- Uploads are not scanned for viruses.
- A name that is not UTF-8 is shown with replacement characters and cannot be worked on.
- Patterns in `search` have no look-around or back references. `.tar.Z` is refused.
- Text saved with `save_file_content` is limited by the size of a form (512 KiB). The screen sends larger texts as an upload.
- Work stops after 100 seconds, for example a very large archive. What was finished stays.
- Times in zip files are read with the server's present offset from UTC, because zip files do not store one.
- The HTML editor shows no style sheets, scripts or pictures of the page, and pastes only plain text. It was tried in Chromium only.
- No DSA keys, no RSA keys below 2048 bits, no PuTTY files, no `authorized_keys` lines with options of one's own. `abort_on_existing_key` has no effect: an existing key is renamed, never replaced.
- A folder whose `.htaccess` has access rules that we did not write is not changed, and the message says so.
- Nothing slows down guessing the password of a folder, because Apache checks it.

## How it works

The broker is root and never opens anything in a home directory. It decides who may work on whose files, and then starts `panelkeel-files HOME UID GID` for one piece of work. That program

1. opens the home directory without following a link and checks its owner,
2. locks itself into it (`chroot`),
3. becomes the account's user for good, with `no_new_privs`,
4. and only then reads the request from standard input.

So a link or `..` can lead nowhere but into the same home, and the kernel's own permissions apply: the worker can do what the customer can do in a shell, and no more. A race between a check and its use gains nothing, because there is nothing else to reach.

| File | Purpose |
|---|---|
| `/usr/libexec/panelkeel/panelkeel-files` | The worker. `PANELKEEL_FILES` names another one |
| `~/.trash`, `~/.trash/.panelkeel.json` | Deleted files, and where they came from |
| `FOLDER/.htaccess` | Only our own directives change. Every other line stays |
| `~/.htpasswds/FOLDER/passwd` | Names and `$6$` hashes. Apache must read it, so it is not secret from other websites' configuration (see below) |
| `~/.ssh/` | Keys, and `authorized_keys` |
| `~/.panelkeel/` | Files that are being written. Moved to their place when complete; what is left over goes after two hours |

## Decisions

- **One process per piece of work.** A few milliseconds, and no state that one account could leave for another.
- **The worker runs without the broker's lock**, so that a long archive does not stop the panel. An account has at most 6 pieces of work and 4 transfers at a time, the server 48 and 32.
- **Links are never followed in the last part of a path when something is deleted, moved or renamed.** A link that leaves the home is listed, and says so when it is opened.
- **Archives are packed in Rust**, not with `tar` and `unzip`, so that names in them cannot become options. Entries cannot leave the destination, and lose setuid bits.
- **Downloads never run in the panel's name.** They are attachments, except plain images, and come with a policy that allows nothing.
- Numbers for copies of the same name begin with 2. Undocumented.
- **The file of names and hashes is readable by Apache, and so by any website's `.htaccess`.** Another customer who knows the path could use it to test passwords against their own folder. They cannot read the hashes, because the home is closed to them.
- **Keys are made in the worker, as the customer**, in Rust, so no passphrase reaches an argument list.
- **The HTML editor never turns a page into markup**, because others can have written to a website. `ui/shared/html.js` reads the text itself, makes elements from a list, without the page's attributes, and shows the rest as closed boxes. Each part keeps its own text from the file, so what nobody changed is written back byte for byte. A page for which that does not hold opens as source text.
- **The port in `SSH::get_port` is what `sshd -T` says**, so included files count.

`PART=html tests/customer-screens.sh` opens a hostile page in the HTML editor.

Test: `cargo build --workspace && sudo PANELKEEL_E2E=1 tests/files.sh`. It needs Apache and OpenSSH, makes two accounts, and one of them attacks the other with links, paths, archives and folders that change while the panel works.
