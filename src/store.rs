//! What the Store on the website shows. A browser cannot read flatpak's
//! catalogue (50 MB) nor use the pictures of Flathub's server, which does not
//! let other sites do that. So this keeps the catalogue as flatpak does, cuts
//! it up, and passes on the pictures that are in it, and no others.
//!
//! `index.xml` has a few lines of every app; `app/ID.xml` the rest of it;
//! `icon/ID.png`; `media/HASH` a picture; `front.json` and `art/` the front
//! page; `reviews/ID`; `about/ID` its size and what it may do. SplashKit (`splash-store`) reads them.

use roxmltree::{Document, Node};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::Semaphore;

const LANG: (&str, &str) = ("http://www.w3.org/XML/1998/namespace", "lang");
/// Of a component, what a list needs.
const SHORT: &[&str] = &["id", "name", "summary", "developer", "developer_name", "project_license", "categories", "keywords", "branding", "bundle", "custom", "extends", "releases"];

#[derive(Default)]
pub struct Catalog {
    pub index: String,
    pub apps: HashMap<String, String>,
    /// the pictures there are, by the hash of their address
    pub media: HashMap<String, String>,
    pub icons: PathBuf,
}

pub fn hash(url: &str) -> String {
    hex::encode(&Sha256::digest(url.as_bytes())[..16])
}

fn escape(out: &mut String, t: &str, quotes: bool) {
    for c in t.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if quotes => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
}

/// A part of the catalogue again, without translations; `image` changes the address of a picture.
fn write(out: &mut String, n: Node, image: &mut dyn FnMut(&str) -> String) {
    if n.is_text() {
        let t = n.text().unwrap_or("");
        if !t.trim().is_empty() {
            escape(out, t, false);
        }
        return;
    }
    if !n.is_element() || n.has_attribute(LANG) {
        return;
    }
    let name = n.tag_name().name();
    let _ = write!(out, "<{name}");
    for a in n.attributes() {
        let _ = write!(out, " {}=\"", a.name());
        escape(out, a.value(), true);
        out.push('"');
    }
    out.push('>');
    if name == "image" {
        escape(out, &image(n.text().unwrap_or("").trim()), false);
    } else {
        n.children().for_each(|c| write(out, c, image));
    }
    let _ = write!(out, "</{name}>");
}

/// Where a component begins and ends, as `splash-store` finds them.
fn components(xml: &str) -> impl Iterator<Item = &str> {
    let mut at = 0;
    std::iter::from_fn(move || loop {
        let start = xml[at..].find("<component")? + at;
        if !xml.as_bytes().get(start + 10).is_some_and(|c| c.is_ascii_whitespace() || *c == b'>') {
            at = start + 10;
            continue;
        }
        let end = xml[start..].find("</component>")? + start + 12;
        at = end;
        return Some(&xml[start..end]);
    })
}

fn safe(id: &str) -> bool {
    !id.is_empty() && !id.starts_with('.') && id.len() < 256 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
}

pub fn cut(xml: &str, icons: PathBuf) -> Catalog {
    let mut all = Catalog { icons, ..Default::default() };
    all.index.push_str("<components>\n");
    for c in components(xml) {
        let Ok(doc) = Document::parse(c) else { continue };
        let root = doc.root_element();
        let kind = root.attribute("type").unwrap_or("");
        if !matches!(kind, "desktop" | "desktop-application" | "web-application" | "console-application" | "addon") {
            continue;
        }
        let bundle = root.children().find(|b| b.has_tag_name("bundle") && b.attribute("type") == Some("flatpak")).and_then(|b| b.text()).unwrap_or("");
        let Some(id) = bundle.trim().split('/').nth(1).filter(|i| safe(i)) else { continue };

        let _ = write!(all.index, "<component type=\"{kind}\">");
        let none = &mut |_: &str| String::new();
        for n in root.children().filter(|n| SHORT.contains(&n.tag_name().name()) || kind == "console-application" && n.has_tag_name("provides")) {
            match n.tag_name().name() {
                // only the newest, and not what is new in it
                "releases" => {
                    let when = |r: &Node| r.attribute("timestamp").and_then(|t| t.parse::<i64>().ok()).unwrap_or(0);
                    // of the same age the first in the file
                    let all_of_them: Vec<_> = n.children().filter(|r| r.has_tag_name("release")).collect();
                    if let Some(r) = all_of_them.into_iter().rev().max_by_key(when) {
                        all.index.push_str("<releases><release");
                        for a in r.attributes().filter(|a| matches!(a.name(), "timestamp" | "date" | "version")) {
                            let _ = write!(all.index, " {}=\"", a.name());
                            escape(&mut all.index, a.value(), true);
                            all.index.push('"');
                        }
                        all.index.push_str("/></releases>");
                    }
                }
                "custom" => {
                    all.index.push_str("<custom>");
                    n.children().filter(|v| v.attribute("key").is_some_and(|k| k.starts_with("splashos::") || k == "flathub::verification::verified")).for_each(|v| write(&mut all.index, v, none));
                    all.index.push_str("</custom>");
                }
                "bundle" => {
                    all.index.push_str("<bundle type=\"flatpak\">");
                    escape(&mut all.index, n.text().unwrap_or("").trim(), false);
                    all.index.push_str("</bundle>");
                }
                _ => write(&mut all.index, n, none),
            }
        }
        all.index.push_str("</component>\n");
        if kind != "addon" {
            let mut whole = String::new();
            let media = &mut all.media;
            write(&mut whole, root, &mut |url| {
                if !url.starts_with("https://") {
                    return String::new();
                }
                let h = hash(url);
                media.insert(h.clone(), url.into());
                // SplashKit puts the address of this server before it
                format!("media:{h}")
            });
            all.apps.insert(id.into(), whole);
        }
    }
    all.index.push_str("</components>\n");
    all
}

/// `108.2 MB` as flatpak writes it, with a space that does not break.
fn bytes(t: &str) -> u64 {
    let digits = t.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(t.len());
    let unit = match t[digits..].trim() {
        "kB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        _ => 1.0,
    };
    (t[..digits].parse::<f64>().unwrap_or(0.0) * unit).round() as u64
}

#[derive(Clone)]
pub struct Store {
    pub now: Arc<RwLock<Arc<Catalog>>>,
    dir: PathBuf,
    /// answers of flatpak, for as long as the catalogue is the same
    known: Arc<Mutex<HashMap<String, String>>>,
    /// so many questions to flatpak at a time
    asking: Arc<Semaphore>,
}

impl Store {
    pub fn new(dir: PathBuf) -> Store {
        Store { now: Default::default(), dir, known: Default::default(), asking: Arc::new(Semaphore::new(4)) }
    }

    pub fn get(&self) -> Arc<Catalog> {
        self.now.read().unwrap().clone()
    }

    /// Reads a folder with `appstream.xml` and `icons/`.
    pub fn read(&self, from: &Path) -> std::io::Result<()> {
        // flatpak puts a new folder in place at an update: keep to this one
        let from = from.canonicalize()?;
        let c = cut(&std::fs::read_to_string(from.join("appstream.xml"))?, from.join("icons"));
        println!("store: {} apps, {} pictures", c.apps.len(), c.media.len());
        *self.now.write().unwrap() = Arc::new(c);
        self.known.lock().unwrap().clear();
        Ok(())
    }

    fn active(&self) -> PathBuf {
        self.dir.join("flatpak/appstream/splashos/x86_64/active")
    }

    async fn flatpak(&self, args: &[&str]) -> Result<String, String> {
        let mut c = tokio::process::Command::new("flatpak");
        c.args(args).env("LC_ALL", "C.UTF-8").kill_on_drop(true);
        // the computer's own, when that is where the catalogue came from
        if self.dir.join("flatpak").exists() || args[0] == "remote-add" {
            c.env("FLATPAK_USER_DIR", self.dir.join("flatpak"));
        }
        let out = c.output().await.map_err(|e| format!("flatpak: {e}"))?;
        if out.status.success() { Ok(String::from_utf8_lossy(&out.stdout).into()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) }
    }

    /// What `flatpak` knows of an app without getting it: its size, and the
    /// file with what it may do.
    pub async fn about(&self, id: &str) -> Result<Option<String>, String> {
        if !self.get().apps.contains_key(id) {
            return Ok(None);
        }
        let known = || self.known.lock().unwrap().get(id).cloned();
        if let Some(k) = known() {
            return Ok(Some(k));
        }
        let _one = self.asking.acquire().await.map_err(|e| e.to_string())?;
        // somebody else may have asked meanwhile
        if let Some(k) = known() {
            return Ok(Some(k));
        }
        let from = if self.dir.join("flatpak").exists() { "--user" } else { "--system" };
        let (plain, rights) = (["remote-info", from, "splashos", id], ["remote-info", from, "--show-metadata", "splashos", id]);
        let (sizes, metadata) = tokio::try_join!(self.flatpak(&plain), self.flatpak(&rights))?;
        let size = |k: &str| sizes.lines().find_map(|l| l.trim().strip_prefix(k)).map_or(0, |v| bytes(v.trim()));
        let all = serde_json::json!({ "download": size("Download:"), "disk": size("Installed:"), "metadata": metadata }).to_string();
        self.known.lock().unwrap().insert(id.into(), all.clone());
        Ok(Some(all))
    }

    /// Fetches the catalogue with flatpak, which also checks who signed it.
    async fn renew(&self) -> Result<(), String> {
        let run = async |args: &[&str]| self.flatpak(args).await.map(drop);
        run(&["remote-add", "--user", "--if-not-exists", "splashos", "https://usrpkg.splashos.com/splashos.flatpakrepo"]).await?;
        run(&["update", "--user", "--appstream", "--noninteractive", "splashos"]).await
    }

    /// For as long as the server runs.
    pub async fn keep(self) {
        let mut last = PathBuf::new();
        loop {
            // what is there first: the network may take a while
            for fetch in [false, true] {
                if fetch {
                    if let Err(e) = self.renew().await {
                        eprintln!("store: {e}");
                    }
                }
                let now = self.active().canonicalize().unwrap_or_default();
                if now != last && now.join("appstream.xml").exists() {
                    let me = self.clone();
                    match tokio::task::spawn_blocking(move || me.read(&me.active())).await {
                        Ok(Ok(())) => last = now,
                        e => eprintln!("store: {e:?}"),
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(3 * 3600)).await;
        }
    }

    pub fn icon(&self, id: &str) -> Option<PathBuf> {
        let c = self.get();
        c.apps.contains_key(id).then(|| ["128x128", "64x64"].iter().map(|d| c.icons.join(d).join(format!("{id}.png"))).find(|p| p.exists())).flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<components><component type="desktop-application"><id>org.a.B</id><name>B &amp; C</name><name xml:lang="nl">Nee</name><summary>S</summary>
<description><p>Long</p><p xml:lang="nl">Lang</p></description>
<screenshots><screenshot type="default"><image type="source" width="9">https://example.org/a.png</image><image>file:///etc/passwd</image></screenshot></screenshots>
<releases><release version="1" timestamp="5"/><release version="2" timestamp="9"><description><p>New</p></description></release></releases>
<custom><value key="splashos::kind">own</value><value key="other">x</value></custom>
<bundle type="flatpak" runtime="r">app/org.a.B/x86_64/stable</bundle></component>
<component type="runtime"><id>r</id><bundle type="flatpak">runtime/r/x86_64/1</bundle></component>
<component type="desktop"><id>bad</id><bundle type="flatpak">app/..%2F/x86_64/stable</bundle></component></components>"#;

    #[test]
    fn sizes() {
        assert_eq!(["108.2\u{a0}MB", "1.5\u{202f}GB", "12 kB", "7 bytes", "?"].map(bytes), [108_200_000, 1_500_000_000, 12_000, 7, 0]);
    }

    #[test]
    fn cutting() {
        let c = cut(XML, "/icons".into());
        let h = hash("https://example.org/a.png");
        assert_eq!(c.apps.keys().collect::<Vec<_>>(), ["org.a.B"]);
        assert_eq!(c.media, HashMap::from([(h.clone(), "https://example.org/a.png".to_string())]));
        assert!(c.index.contains("<name>B &amp; C</name>") && c.index.contains(r#"<release version="2" timestamp="9"/>"#) && c.index.contains(r#"<value key="splashos::kind">own</value>"#));
        for not in ["Nee", "Long", "New", "other", "image", "runtime"] {
            assert!(!c.index.contains(not), "{not}");
        }
        let a = &c.apps["org.a.B"];
        assert!(a.contains("<p>Long</p>") && a.contains("New") && !a.contains("Lang") && a.contains(&format!("media:{h}")) && !a.contains("passwd"));
        Document::parse(&c.index).unwrap();
        Document::parse(a).unwrap();
    }
}
