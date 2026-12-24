//! Passwords for folders of a website, and lists of their files, through `.htaccess`.

use crate::{Home, Last, Outside, Result, Spot};
use panelkeel_proto::files::{Reply as AnyReply, folders::*};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};

const FILE: &str = ".htaccess";
const PASSWORDS: &str = ".htpasswds";
/// Nobody writes such long ones by hand.
const MOST: u64 = 4 << 20;
const MOST_FOLDERS: usize = 5000;
/// In front of the hash of a password that nobody can use. No password has a hash that begins so.
const CLOSED: char = '!';
/// Around the lines that send visitors of a folder away. Its name follows the first.
const AWAY: (&str, &str) = ("# PanelKeel: too many sign-ins in ", "# PanelKeel: end");

/// One directive with its lines as they are written, continued ones included.
pub(crate) struct Directive {
    pub text: String,
    /// In small letters. Empty for comments, and inside of sections such as `<Files>`.
    pub name: String,
    pub values: Vec<String>,
}

/// The words of a directive. One in quotes can have spaces and escaped quotes.
fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text.trim_start();
    while let Some(first) = rest.chars().next() {
        let quote = (first == '"' || first == '\'').then_some(first);
        let mut word = String::new();
        let mut letters = rest.char_indices().skip(quote.is_some() as usize).peekable();
        let mut end = rest.len();
        while let Some((i, c)) = letters.next() {
            match (c, quote) {
                ('\\', _) if letters.peek().is_some_and(|(_, n)| *n == '\\' || quote == Some(*n)) => {
                    word.extend(letters.next().map(|(_, n)| n));
                }
                (c, Some(q)) if c == q => {
                    end = i + 1;
                    break;
                }
                (c, None) if c.is_whitespace() => {
                    end = i;
                    break;
                }
                (c, _) => word.push(c),
            }
        }
        out.push(word);
        rest = rest[end..].trim_start();
    }
    out
}

pub(crate) fn directives(text: &str) -> Vec<Directive> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut lines = text.split_inclusive('\n');
    while let Some(line) = lines.next() {
        let mut text = line.to_owned();
        while text.trim_end_matches(['\r', '\n']).ends_with('\\') {
            let Some(next) = lines.next() else { break };
            text += next;
        }
        let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
        let line = joined.trim();
        let (mut name, mut values) = (String::new(), vec![]);
        if line.starts_with("</") {
            depth = depth.saturating_sub(1);
        } else if line.starts_with('<') {
            depth += 1;
        } else if depth == 0 && !line.starts_with('#') && !line.is_empty() {
            let mut all = words(line).into_iter();
            name = all.next().unwrap_or_default().to_ascii_lowercase();
            values = all.collect();
        }
        out.push(Directive { text, name, values });
    }
    out
}

pub(crate) fn is(value: &str, what: &str) -> bool {
    value.eq_ignore_ascii_case(what)
}

impl Directive {
    /// Whether it lets everyone in who knows a password.
    fn asks_for_user(&self) -> bool {
        self.name == "require" && self.values.first().is_some_and(|v| is(v, "valid-user") || is(v, "user"))
    }
    /// Whether it lets everyone in without one.
    fn opens(&self) -> bool {
        let says = |a: &str, b: &str| {
            self.values.first().is_some_and(|v| is(v, a))
                && (b.is_empty() || self.values.get(1).is_some_and(|v| is(v, b)))
        };
        self.name == "require" && says("all", "granted") || self.name == "satisfy" && says("any", "")
    }
    fn is_ours(&self) -> bool {
        ["authtype", "authname", "authuserfile"].contains(&self.name.as_str()) || self.asks_for_user()
    }
    fn sets_index(&self) -> bool {
        // Without a sign, the line sets other options too.
        let only = self.values.iter().all(|v| is(v.trim_start_matches(['+', '-']), "indexes"));
        self.name == "options" && !self.values.is_empty() && only
            || self.name == "indexoptions"
                && self.values.iter().any(|v| is(v.trim_start_matches(['+', '-']), "fancyindexing"))
    }
}

fn index(all: &[Directive]) -> Index {
    let mut found = Index::Inherit;
    let mut fancy = false;
    for d in all {
        for v in &d.values {
            match d.name.as_str() {
                "options" if is(v, "indexes") || is(v, "+indexes") || is(v, "all") => found = Index::Plain,
                "options" if is(v, "-indexes") || is(v, "none") => found = Index::Off,
                "indexoptions" if is(v.trim_start_matches('+'), "fancyindexing") => fancy = true,
                "indexoptions" if is(v, "-fancyindexing") => fancy = false,
                _ => {}
            }
        }
    }
    if fancy && found == Index::Plain { Index::Detailed } else { found }
}

pub(crate) fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The text without some directives, ready for more.
pub(crate) fn without(all: &[Directive], gone: impl Fn(&Directive) -> bool) -> String {
    let mut text: String = all.iter().filter(|d| !gone(d)).map(|d| d.text.as_str()).collect();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

/// The directives without the lines that send visitors of this folder away.
fn nobody_away(all: Vec<Directive>, folder: &str) -> Vec<Directive> {
    let mut inside = false;
    all.into_iter()
        .filter(|d| {
            let line = d.text.trim_end();
            let ours = inside || line.strip_prefix(AWAY.0) == Some(folder);
            inside = ours && line != AWAY.1;
            !ours
        })
        .collect()
}

/// Whether the file has rules of its own for addresses, also inside of sections, and whether it turns them off.
fn engine(all: &[Directive]) -> Option<bool> {
    let says = |line: &str| {
        let line = line.to_ascii_lowercase();
        let mut words = line.split_whitespace();
        (words.next() == Some("rewriteengine")).then(|| words.next() != Some("off"))
    };
    all.iter().flat_map(|d| d.text.lines()).filter_map(says).next_back()
}

/// For a regular expression.
fn exactly(text: &str) -> String {
    let plain = |c: char| c.is_alphanumeric() || c == '/' || c == '_' || c == '-';
    text.chars().map(|c| if plain(c) { c.to_string() } else { format!("\\{c}") }).collect()
}

fn good_user(user: &str) -> Result<()> {
    let good = |c: char| c.is_ascii_alphanumeric() || "._-@+".contains(c);
    if user.is_empty() || user.len() > 64 || !user.chars().all(good) {
        return Err("A user name has letters, numbers and . _ - @ +, up to 64 of them.".into());
    }
    Ok(())
}

fn hashed(password: &str) -> Result<String> {
    use sha_crypt::{PasswordHasher, ShaCrypt};
    if password.is_empty() || password.len() > 255 || password.chars().any(char::is_control) {
        return Err("The password must have 1 to 255 characters.".into());
    }
    let mut salt = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    let hash = ShaCrypt::default().hash_password_with_salt(password.as_bytes(), &salt);
    hash.map(|h| h.to_string()).map_err(|e| e.to_string())
}

impl Home {
    pub(crate) fn text(&self, spot: &Spot) -> Result<String> {
        match self.head(spot, MOST + 1) {
            Ok((_, bytes)) if bytes.len() as u64 > MOST => Err(format!("“{}” is too large.", self.show(spot))),
            Ok((_, bytes)) => String::from_utf8(bytes)
                .map_err(|_| format!("“{}” has characters that are not UTF-8.", self.show(spot))),
            Err(_) if fs::symlink_metadata(self.at(spot)).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) => {
                Ok(String::new())
            }
            Err(e) => Err(e),
        }
    }

    pub(crate) fn htaccess(&self, folder: &Spot) -> Result<(Spot, Vec<Directive>)> {
        // The web server follows a link here too.
        let spot = self.find(&format!("/{}", folder.0.join(FILE).to_string_lossy()), Last::Follow, Outside::Under)?;
        let text = self.text(&spot)?;
        Ok((spot, directives(&text)))
    }

    pub(crate) fn write_text(&self, spot: &Spot, text: &str) -> Result<()> {
        // The web server reads both files. Other accounts cannot get into the home.
        let mode = fs::metadata(self.at(spot)).map_or(0o644, |m| m.mode() | 0o444);
        self.put(spot, mode, |f| f.write_all(text.as_bytes()).map_err(|e| self.problem(spot, &e)))
    }

    /// The file with the passwords: the one that `.htaccess` names, or the usual one.
    fn passwords(&self, folder: &Spot, all: &[Directive]) -> Result<Spot> {
        let named = all.iter().rfind(|d| d.name == "authuserfile").and_then(|d| d.values.first());
        if let Some(named) = named
            && named.strip_prefix(&self.shown).is_some_and(|rest| rest.starts_with('/'))
        {
            return self.find(named, Last::Follow, Outside::Refuse);
        }
        Ok(Spot(std::path::Path::new(PASSWORDS).join(&folder.0).join("passwd")))
    }

    fn state(&self, folder: &Spot) -> Result<Folder> {
        let (_, all) = self.htaccess(folder)?;
        let value = |name: &str| all.iter().rfind(|d| d.name == name).and_then(|d| d.values.first());
        let protected = value("authtype").is_some_and(|v| is(v, "basic"))
            && value("authuserfile").is_some()
            && all.iter().any(Directive::asks_for_user)
            && !all.iter().any(Directive::opens);
        Ok(Folder {
            path: self.show(folder),
            protected,
            name: value("authname").cloned().unwrap_or_default(),
            users_file: self.show(&self.passwords(folder, &all)?),
            index: index(&all),
        })
    }

    fn protect(&self, folder: &Spot, name: Option<&str>) -> Result<()> {
        let (file, all) = self.htaccess(folder)?;
        let mut text = without(&all, Directive::is_ours);
        if let Some(name) = name {
            if name.trim().is_empty() || name.len() > 200 || name.chars().any(char::is_control) {
                return Err("The name must be one line with 1 to 200 characters.".into());
            }
            // One of several such lines is enough to get in.
            let other = |d: &Directive| d.name == "require" && !d.asks_for_user() || d.name == "satisfy";
            if all.iter().any(other) {
                return Err(format!(
                    "“{}” has other lines with Require or Satisfy. With them, visitors could get in without a password. Remove them first.",
                    self.show(&file)
                ));
            }
            let passwords = self.passwords(folder, &all)?;
            self.make_passwords(&passwords)?;
            let path = quoted(&self.show(&passwords));
            text += &format!("AuthType Basic\nAuthName {}\nAuthUserFile {path}\nRequire valid-user\n", quoted(name));
        } else if all.iter().all(|d| !d.is_ours()) {
            return Ok(());
        }
        self.write_text(&file, &text)
    }

    /// Without the file, the web server would answer with an error.
    fn make_passwords(&self, spot: &Spot) -> Result<()> {
        if fs::symlink_metadata(self.at(spot)).is_ok() {
            return Ok(());
        }
        let folder = spot.parent();
        // The web server goes through them, but cannot list them.
        let made = fs::DirBuilder::new().recursive(true).mode(0o711).create(self.at(&folder));
        made.map_err(|e| self.problem(&folder, &e))?;
        self.write_text(spot, "")
    }

    fn change_users(&self, folder: &Spot, user: &str, password: Option<&str>) -> Result<()> {
        good_user(user)?;
        let (_, all) = self.htaccess(folder)?;
        let spot = self.passwords(folder, &all)?;
        let text = self.text(&spot)?;
        let is_user = |l: &&str| l.split_once(':').is_some_and(|(u, _)| u == user);
        if password.is_none() && !text.lines().any(|l| is_user(&l)) {
            return Err(format!("There is no user “{user}” for this folder."));
        }
        let mut lines: Vec<String> = text.lines().filter(|l| !is_user(l)).map(str::to_owned).collect();
        if let Some(password) = password {
            lines.push(format!("{user}:{}", hashed(password)?));
        }
        self.make_passwords(&spot)?;
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        self.write_text(&spot, &text)
    }

    fn close_user(&self, folder: &Spot, user: &str) -> Result<()> {
        let (_, all) = self.htaccess(folder)?;
        let spot = self.passwords(folder, &all)?;
        let mut found = false;
        let mut text = String::new();
        for line in self.text(&spot)?.lines() {
            match line.split_once(':') {
                Some((u, hash)) if u == user => {
                    found = true;
                    text += &format!("{u}:{CLOSED}{}\n", hash.trim_start_matches(CLOSED));
                }
                _ => text += &format!("{line}\n"),
            }
        }
        if !found {
            return Err(format!("There is no user “{user}” for this folder."));
        }
        self.write_text(&spot, &text)
    }

    /// After the time, the lines have no effect any more, also if nobody removes them.
    fn turn_away(&self, folder: &Spot, users: &[String], to: &str, until: i64) -> Result<()> {
        use chrono::TimeZone;
        let name = self.show(folder);
        if name.chars().any(char::is_control) {
            return Err("The name of the folder has characters that are not allowed.".into());
        }
        // Rules in a folder replace those of the folders above. So the lines go where the rules are that count here.
        let mut place = None;
        let mut level = folder.clone();
        loop {
            let (file, before) = self.htaccess(&level)?;
            let old = before.len();
            let all = nobody_away(before, &name);
            if all.len() != old {
                self.write_text(&file, &without(&all, |_| false))?;
            }
            if place.is_none()
                && let Some(on) = engine(&all)
            {
                if !on {
                    return Err(format!(
                        "“{}” has the line “RewriteEngine off”. With it, visitors cannot be sent to another page. Remove it first.",
                        self.show(&file)
                    ));
                }
                place = Some(level.clone());
            }
            if level.0.as_os_str().is_empty() {
                break;
            }
            level = level.parent();
        }
        if users.is_empty() {
            return Ok(());
        }
        users.iter().try_for_each(|u| good_user(u))?;
        if to.is_empty() || !to.bytes().all(|b| b.is_ascii_graphic() && !b"\"\\<>".contains(&b)) {
            return Err("The address has characters that are not allowed.".into());
        }
        let until = self.zone.timestamp_opt(until, 0).single().ok_or("The time is not valid.")?;
        let place = place.unwrap_or_else(|| folder.clone());
        let below = folder.0.strip_prefix(&place.0).unwrap_or(&folder.0).to_string_lossy();
        let below = if below.is_empty() { "^".to_owned() } else { format!("^{}(/|$)", exactly(&below)) };
        let users: Vec<String> = users.iter().map(|u| exactly(u)).collect();
        let block = format!(
            "{}{name}\nRewriteEngine On\nRewriteCond %{{TIME}} <{}\nRewriteCond %{{REMOTE_USER}} ^({})$\nRewriteRule {} {} [R=302,L,NE]\n{}\n",
            AWAY.0,
            until.format("%Y%m%d%H%M%S"),
            users.join("|"),
            quoted(&below),
            to.replace('%', "\\%").replace('$', "\\$"),
            AWAY.1
        );
        let (file, all) = self.htaccess(&place)?;
        self.write_text(&file, &(block + &without(&all, |_| false)))
    }

    fn set_index(&self, folder: &Spot, index: Index) -> Result<()> {
        let (file, all) = self.htaccess(folder)?;
        let text = without(&all, Directive::sets_index)
            + match index {
                Index::Inherit => "",
                Index::Off => "Options -Indexes\n",
                Index::Plain => "Options +Indexes\nIndexOptions -FancyIndexing\n",
                Index::Detailed => "Options +Indexes\nIndexOptions +FancyIndexing\n",
            };
        self.write_text(&file, &text)
    }

    pub(crate) fn work_on_folder(&self, work: Work) -> Result<AnyReply> {
        let reply = match work {
            Work::Look { dir } => Reply::Folder(self.state(&self.folder(&dir)?)?),
            Work::LookAround { dir } => {
                let current = self.folder(&dir)?;
                let mut children = Vec::new();
                for item in fs::read_dir(self.at(&current)).map_err(|e| self.problem(&current, &e))?.flatten() {
                    if item.file_type().is_ok_and(|t| t.is_dir()) && children.len() < MOST_FOLDERS {
                        // One that is closed or gone since has nothing to say.
                        children.extend(self.state(&Spot(current.0.join(item.file_name()))));
                    }
                }
                children.sort_by(|a, b| a.path.cmp(&b.path));
                let home = self.state(&Spot(Default::default()))?;
                Reply::Around { home, parent: self.state(&current.parent())?, current: self.state(&current)?, children }
            }
            Work::Protect { dir, name } => {
                let folder = self.folder(&dir)?;
                self.protect(&folder, name.as_deref())?;
                Reply::Folder(self.state(&folder)?)
            }
            Work::Users { dir } => {
                let folder = self.folder(&dir)?;
                let (_, all) = self.htaccess(&folder)?;
                let text = self.text(&self.passwords(&folder, &all)?)?;
                let users = text.lines().filter(|l| !l.starts_with('#')).filter_map(|l| l.split_once(':'));
                Reply::Users(users.map(|(u, _)| u.to_owned()).collect())
            }
            Work::AddUser { dir, user, password } => {
                self.change_users(&self.folder(&dir)?, &user, Some(&password.0))?;
                Reply::Done
            }
            Work::DeleteUser { dir, user } => {
                self.change_users(&self.folder(&dir)?, &user, None)?;
                Reply::Done
            }
            Work::CloseUser { dir, user } => {
                self.close_user(&self.folder(&dir)?, &user)?;
                Reply::Done
            }
            Work::ClosedUsers { dir } => {
                let folder = self.folder(&dir)?;
                let (_, all) = self.htaccess(&folder)?;
                let text = self.text(&self.passwords(&folder, &all)?)?;
                let users = text.lines().filter_map(|l| l.split_once(':')).filter(|(_, hash)| hash.starts_with(CLOSED));
                Reply::Users(users.map(|(u, _)| u.to_owned()).collect())
            }
            Work::TurnAway { dir, users, to, until } => {
                self.turn_away(&self.folder(&dir)?, &users, &to, until)?;
                Reply::Done
            }
            Work::List { dir, index } => {
                let folder = self.folder(&dir)?;
                self.set_index(&folder, index)?;
                Reply::Folder(self.state(&folder)?)
            }
        };
        Ok(AnyReply::Folder(Box::new(reply)))
    }
}
