//! Pages that a website shows instead of its content: for suspended accounts,
//! for those without traffic left, and for names that nobody has here. Root
//! and each reseller have their own. The web server reads finished files, so
//! nothing runs for a visitor.

use super::*;

/// Finished pages, in a folder for each owner.
pub(crate) const FOLDER: &str = "/var/lib/panelkeel-pages";
/// The documented folder for their pictures, and its address.
pub(crate) const PICTURES: &str = "/usr/local/cpanel/img-sys";
/// Where a website has its owner's pages.
pub(crate) const ADDRESS: &str = "/panelkeel-page/";
const MOST: usize = 256 * 1024;

pub trait System {
    /// Finished pages of one owner, by file name.
    fn write_notices(&mut self, owner: &str, pages: Vec<(String, String)>) -> io::Result<()>;
    fn remove_notices(&mut self, owner: &str) -> io::Result<()>;
}

impl System for system::Linux {
    fn write_notices(&mut self, owner: &str, pages: Vec<(String, String)>) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let folder = Path::new(FOLDER).join(owner);
        std::fs::create_dir_all(&folder)?;
        for (name, text) in pages {
            let (file, new) = (folder.join(&name), folder.join(format!(".{name}.new")));
            if std::fs::read(&file).is_ok_and(|old| old == text.as_bytes()) {
                continue;
            }
            std::fs::write(&new, text)?;
            std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o644))?;
            std::fs::rename(new, file)?;
        }
        Ok(())
    }
    fn remove_notices(&mut self, owner: &str) -> io::Result<()> {
        match std::fs::remove_dir_all(Path::new(FOLDER).join(owner)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

impl System for FakeSystem {
    fn write_notices(&mut self, owner: &str, pages: Vec<(String, String)>) -> io::Result<()> {
        self.accounts.notices.extend(pages.into_iter().map(|(name, text)| ((owner.to_owned(), name), text)));
        Ok(())
    }
    fn remove_notices(&mut self, owner: &str) -> io::Result<()> {
        self.accounts.notices.retain(|(o, _), _| o != owner);
        Ok(())
    }
}

/// The name of a finished page. A page can name the protocol, so there is one for each.
pub(crate) fn file(notice: Notice, secure: bool) -> String {
    format!("{}-{}.html", notice.name(), if secure { "https" } else { "http" })
}

fn original(notice: Notice) -> String {
    let (title, text) = match notice {
        Notice::Default => ("There is no website here", "This server has no website with this name."),
        Notice::Suspended => ("Website suspended", "This account is suspended."),
        Notice::Traffic => ("Website paused", "This website has used up its traffic for this month."),
    };
    format!(
        "<!DOCTYPE html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
<meta name=\"robots\" content=\"noindex\">
<title>{title}</title>
<style>
:root {{ color-scheme: light dark }}
body {{ font: 1.125rem/1.6 system-ui, sans-serif; max-width: 34rem; margin: 20vh auto 0; padding: 0 1.5rem }}
h1 {{ font-size: 1.75rem; line-height: 1.2 }}
</style>
</head>
<body>
<h1>{title}</h1>
<p>{text}</p>
[% contact %]
</body>
</html>
"
    )
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// Puts the values in. The error is a tag that means nothing here.
fn finish(text: &str, contact: &Contact, secure: bool) -> Result<String, String> {
    let (mut out, mut rest) = (String::new(), text);
    while let Some((before, after)) = rest.split_once("[%") {
        let (tag, after) = after.split_once("%]").ok_or_else(|| after.chars().take(40).collect::<String>())?;
        out += before;
        let (name, url) = (escape(&contact.name), escape(&contact.url));
        out += &match tag.trim() {
            "data.protocol" => if secure { "https" } else { "http" }.to_owned(),
            // The other three are our own: the documentation names no tags for the contact.
            "contact.name" => name,
            "contact.url" => url,
            "contact" => match (name.is_empty(), url.is_empty()) {
                (true, true) => String::new(),
                (false, true) => format!("<p>{name}</p>"),
                (true, false) => format!("<p><a href=\"{url}\">{url}</a></p>"),
                (false, false) => format!("<p><a href=\"{url}\">{name}</a></p>"),
            },
            other => return Err(other.chars().take(40).collect()),
        };
        rest = after;
    }
    Ok(out + rest)
}

fn texts(state: &crate::store::State, owner: &str) -> Vec<NoticeText> {
    let mine = state.account_part.notices.get(owner);
    let contact = state.account_part.contacts.get(owner).cloned().unwrap_or_default();
    // Only root has names that belong to nobody.
    let all = Notice::ALL.into_iter().filter(|n| owner == "root" || *n != Notice::Default);
    all.map(|notice| {
        let own = mine.and_then(|m| m.get(&notice)).cloned();
        let (is_original, text) = (own.is_none(), own.unwrap_or_else(|| original(notice)));
        // Texts are checked before they are kept.
        let page = finish(&text, &contact, true).unwrap_or_default();
        NoticeText { notice, original: is_original, text, page }
    })
    .collect()
}

/// Writes the finished pages of one owner. The websites that show them point to the files already.
pub(crate) fn write<S: system::System>(p: &mut Inner<S>, owner: &str) -> io::Result<()> {
    let contact = p.store.state.account_part.contacts.get(owner).cloned().unwrap_or_default();
    let mut pages = Vec::new();
    for NoticeText { notice, text, .. } in texts(&p.store.state, owner) {
        for secure in [false, true] {
            let page = finish(&text, &contact, secure).map_err(|tag| io::Error::other(format!("unknown tag {tag}")))?;
            pages.push((file(notice, secure), page));
        }
    }
    p.system.write_notices(owner, pages)
}

impl<S: system::System> crate::Panel<S> {
    /// Pages of everyone who has accounts. Runs when the panel starts.
    pub fn write_notices(&self) {
        let mut p = self.lock();
        let owners: BTreeSet<String> = p.store.state.accounts.values().map(|a| a.owner.clone()).collect();
        for owner in owners.into_iter().chain(["root".to_owned()]) {
            if let Err(e) = write(&mut p, &owner) {
                panelkeel_log::error!("the pages of {owner} for suspended websites could not be written: {e}");
            }
        }
    }
}

pub(super) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    // Undocumented which privilege it takes. It is about the look, like the others with this one.
    caller.need("manage-styles")?;
    let me = if caller.is_administrator() { "root" } else { &caller.user };
    if let Op::SetNotice { notice, text } = op {
        if notice == Notice::Default && me != "root" {
            return reject("Only root decides what visitors of unknown names see.");
        }
        if let Some(text) = &text {
            if text.trim().is_empty() || text.len() > MOST || text.contains('\0') {
                return reject("The page must have some text, up to 256 kB.");
            }
            if let Err(tag) = finish(text, &Contact::default(), false) {
                return reject(format!("The page has the tag “{}”, which means nothing here.", tag.escape_debug()));
            }
        }
        let old = p.store.state.account_part.notices.clone();
        p.save(|s| {
            let mine = s.account_part.notices.entry(me.to_owned()).or_default();
            match text {
                Some(text) => drop(mine.insert(notice, text)),
                None => drop(mine.remove(&notice)),
            }
            s.account_part.notices.retain(|_, all| !all.is_empty());
        })?;
        if let Err(e) = write(p, me) {
            p.save(|s| s.account_part.notices = old)?;
            return Err(internal("write the page")(e));
        }
    }
    Ok(Reply::Notices(texts(&p.store.state, me)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_cannot_become_a_part_of_the_page() {
        let contact = Contact { name: "<b>A & B".into(), url: "https://a.example/?x='1".into() };
        let page = finish("[% data.protocol %]://x [%contact.name%] [% contact %]", &contact, true).unwrap();
        let link = "<a href=\"https://a.example/?x=&#39;1\">&lt;b&gt;A &amp; B</a>";
        assert_eq!(page, format!("https://x &lt;b&gt;A &amp; B <p>{link}</p>"));
        for bad in ["[% INCLUDE '/etc/shadow' %]", "[% contact", "[% PERL %]"] {
            assert!(finish(bad, &contact, true).is_err(), "{bad}");
        }
        for notice in Notice::ALL {
            assert!(!finish(&original(notice), &Contact::default(), false).unwrap().contains("[%"));
        }
    }
}
