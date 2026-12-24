//! Accounts. The server keeps what a device has made unreadable and cannot
//! read it: the password never comes here, only a key made of it that proves
//! who somebody is, and the account's own key comes locked with another one.
//! SplashKit (`splash-account`) is the other side; the README has the whole.

use axum::extract::{Path, Query, State};
use axum::http::{request::Parts, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

const DAY: i64 = 24 * 3600;
/// How long somebody stays signed in without coming back.
const KEEP: [(&str, i64); 2] = [("computer", 400 * DAY), ("browser", 30 * DAY)];
const ITEMS: i64 = 1000;
const ITEM: usize = 256 * 1024;

pub struct Accounts {
    db: Mutex<Connection>,
    sign_up: bool,
    failures: Mutex<HashMap<String, (u32, Instant)>>,
}

type Shared = State<Arc<Accounts>>;

/// What went wrong: a word for the program, which says it in its own words.
#[derive(Debug)]
pub struct Wrong(StatusCode, &'static str);

impl IntoResponse for Wrong {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<rusqlite::Error> for Wrong {
    fn from(e: rusqlite::Error) -> Wrong {
        eprintln!("accounts: {e}");
        Wrong(StatusCode::INTERNAL_SERVER_ERROR, "server")
    }
}

const BAD: Wrong = Wrong(StatusCode::BAD_REQUEST, "bad");
const NOBODY: Wrong = Wrong(StatusCode::UNAUTHORIZED, "session");
const NO: Wrong = Wrong(StatusCode::FORBIDDEN, "password");
const GONE: Wrong = Wrong(StatusCode::NOT_FOUND, "gone");

type Answer<T> = Result<T, Wrong>;

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn random() -> String {
    let mut b = [0; 32];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn digest(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
    }
    hex::encode(h.finalize())
}

fn same(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// A key that proves something: 32 bytes in hex.
fn is_key(k: &str) -> bool {
    k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_locked(k: &str) -> bool {
    (40..=400).contains(&k.len()) && k.is_ascii()
}

fn email(e: &str) -> Answer<String> {
    let e = e.trim().to_lowercase();
    let fine = e.len() <= 254 && !e.contains(char::is_whitespace) && !e.contains(char::is_control) && e.split_once('@').is_some_and(|(a, b)| !a.is_empty() && b.contains('.') && !b.contains('@') && !b.starts_with('.') && !b.ends_with('.'));
    if fine { Ok(e) } else { Err(Wrong(StatusCode::BAD_REQUEST, "email")) }
}

fn short(t: &str, most: usize) -> Answer<String> {
    let t = t.trim();
    if t.chars().count() <= most && !t.contains(char::is_control) { Ok(t.into()) } else { Err(BAD) }
}

#[derive(Deserialize)]
struct Device {
    name: String,
    /// computer or browser
    kind: String,
}

#[derive(Deserialize)]
struct NewAccount {
    email: String,
    name: String,
    /// proves the password
    auth: String,
    /// the account's key, locked with the password
    key: String,
    /// the same two for the recovery code
    recovery_auth: String,
    recovery_key: String,
    device: Device,
}

#[derive(Deserialize)]
struct SignIn {
    email: String,
    #[serde(default)]
    auth: String,
    #[serde(default)]
    recovery_auth: String,
    device: Device,
}

#[derive(Deserialize)]
struct Secrets {
    /// of now: the password, or the recovery code
    #[serde(default)]
    auth: String,
    #[serde(default)]
    recovery_auth: String,
    #[serde(default)]
    new_auth: String,
    #[serde(default)]
    new_key: String,
}

#[derive(Deserialize)]
struct Name {
    name: String,
}

#[derive(Serialize)]
struct Item {
    id: String,
    version: i64,
    /// None: it was taken away
    data: Option<String>,
}

#[derive(Deserialize)]
struct PutItem {
    /// the version this one is made from; 0 when it is new
    base: i64,
    data: Option<String>,
}

#[derive(Deserialize)]
struct Since {
    #[serde(default)]
    since: i64,
}

/// Who asks: the account, and the session.
struct Who {
    account: i64,
    session: i64,
}

impl axum::extract::FromRequestParts<Arc<Accounts>> for Who {
    type Rejection = Wrong;
    async fn from_request_parts(parts: &mut Parts, a: &Arc<Accounts>) -> Answer<Who> {
        let token = parts.headers.get("authorization").and_then(|h| h.to_str().ok()).and_then(|h| h.strip_prefix("Bearer ")).filter(|t| is_key(t)).ok_or(NOBODY)?;
        let db = a.db();
        let (id, account, seen, kind): (i64, i64, i64, String) = db
            .query_row("SELECT id, account, seen, kind FROM sessions WHERE token = ?", [digest(&[token])], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .optional()?
            .ok_or(NOBODY)?;
        let t = now();
        if t - seen > KEEP.iter().find(|k| k.0 == kind).map_or(DAY, |k| k.1) {
            db.execute("DELETE FROM sessions WHERE id = ?", [id])?;
            return Err(NOBODY);
        }
        // not at every question
        if t - seen > 600 {
            db.execute("UPDATE sessions SET seen = ? WHERE id = ?", [t, id])?;
        }
        Ok(Who { account, session: id })
    }
}

impl Accounts {
    pub fn open(file: &std::path::Path, sign_up: bool) -> rusqlite::Result<Accounts> {
        let db = Connection::open(file)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, created INTEGER NOT NULL,
                salt TEXT NOT NULL, auth TEXT NOT NULL, key TEXT NOT NULL, recovery_auth TEXT NOT NULL, recovery_key TEXT NOT NULL,
                clock INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT, account INTEGER NOT NULL REFERENCES accounts ON DELETE CASCADE,
                token TEXT NOT NULL UNIQUE, name TEXT NOT NULL, kind TEXT NOT NULL, created INTEGER NOT NULL, seen INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS items (
                account INTEGER NOT NULL REFERENCES accounts ON DELETE CASCADE, id TEXT NOT NULL,
                version INTEGER NOT NULL, data TEXT, PRIMARY KEY (account, id));
            CREATE INDEX IF NOT EXISTS sessions_of ON sessions (account);",
        )?;
        Ok(Accounts { db: Mutex::new(db), sign_up, failures: Default::default() })
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A copy a day, a week back.
    pub fn back_up(&self, dir: &std::path::Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let (new, to) = (dir.join("new.db"), dir.join(format!("accounts-{}.db", now() / DAY % 7)));
        let _ = std::fs::remove_file(&new);
        self.db().execute("VACUUM INTO ?", [new.to_string_lossy()]).map_err(|e| e.to_string())?;
        std::fs::rename(new, to).map_err(|e| e.to_string())
    }

    /// Guessing passwords goes slowly.
    fn may_try(&self, email: &str) -> Answer<()> {
        let mut f = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        f.retain(|_, (_, t)| t.elapsed().as_secs() < 900);
        if f.get(email).is_some_and(|(n, _)| *n >= 10) { Err(Wrong(StatusCode::TOO_MANY_REQUESTS, "wait")) } else { Ok(()) }
    }

    fn failed(&self, email: &str) {
        let mut f = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        // more addresses than anybody has: somebody is trying them all
        if f.len() < 100_000 {
            let e = f.entry(email.into()).or_insert((0, Instant::now()));
            *e = (e.0 + 1, Instant::now());
        }
    }

    fn session(db: &Connection, account: i64, d: &Device) -> Answer<String> {
        if !KEEP.iter().any(|k| k.0 == d.kind) {
            return Err(BAD);
        }
        let (token, t) = (random(), now());
        db.execute("INSERT INTO sessions (account, token, name, kind, created, seen) VALUES (?, ?, ?, ?, ?, ?)", params![account, digest(&[&token]), short(&d.name, 80)?, d.kind, t, t])?;
        Ok(token)
    }

    /// Whether the password (or recovery code) of an account is right.
    fn proves(&self, db: &Connection, account: i64, auth: &str, recovery: &str) -> Answer<()> {
        let (email, salt, a, r): (String, String, String, String) = db.query_row("SELECT email, salt, auth, recovery_auth FROM accounts WHERE id = ?", [account], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional()?.ok_or(NOBODY)?;
        self.may_try(&email)?;
        if is_key(auth) && same(&digest(&[&salt, auth]), &a) || is_key(recovery) && same(&digest(&[&salt, recovery]), &r) {
            return Ok(());
        }
        self.failed(&email);
        Err(NO)
    }
}

async fn create(State(a): Shared, Json(n): Json<NewAccount>) -> Answer<impl IntoResponse> {
    if !a.sign_up {
        return Err(Wrong(StatusCode::FORBIDDEN, "closed"));
    }
    let (email, name) = (email(&n.email)?, short(&n.name, 80)?);
    if !is_key(&n.auth) || !is_key(&n.recovery_auth) || !is_locked(&n.key) || !is_locked(&n.recovery_key) || same(&n.auth, &n.recovery_auth) {
        return Err(BAD);
    }
    let salt = random();
    let mut db = a.db();
    let t = db.transaction()?;
    let made = t.execute(
        "INSERT INTO accounts (email, name, created, salt, auth, key, recovery_auth, recovery_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        params![email, name, now(), salt, digest(&[&salt, &n.auth]), n.key, digest(&[&salt, &n.recovery_auth]), n.recovery_key],
    )?;
    if made == 0 {
        return Err(Wrong(StatusCode::CONFLICT, "taken"));
    }
    let id = t.last_insert_rowid();
    let token = Accounts::session(&t, id, &n.device)?;
    t.commit()?;
    Ok((StatusCode::CREATED, Json(json!({ "token": token, "name": name, "email": email }))))
}

async fn sign_in(State(a): Shared, Json(s): Json<SignIn>) -> Answer<impl IntoResponse> {
    let email = email(&s.email)?;
    a.may_try(&email)?;
    let db = a.db();
    let found: Option<(i64, String, String, String)> = db.query_row("SELECT id, name, key, recovery_key FROM accounts WHERE email = ?", [&email], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional()?;
    // whether there is such an account is nobody's business
    let Some((id, name, key, recovery)) = found else {
        a.failed(&email);
        return Err(NO);
    };
    a.proves(&db, id, &s.auth, &s.recovery_auth)?;
    let token = Accounts::session(&db, id, &s.device)?;
    let key = if s.auth.is_empty() { recovery } else { key };
    Ok(Json(json!({ "token": token, "name": name, "email": email, "key": key })))
}

async fn sign_out(State(a): Shared, who: Who) -> Answer<StatusCode> {
    a.db().execute("DELETE FROM sessions WHERE id = ?", [who.session])?;
    Ok(StatusCode::NO_CONTENT)
}

async fn account(State(a): Shared, who: Who) -> Answer<impl IntoResponse> {
    let (email, name, created): (String, String, i64) = a.db().query_row("SELECT email, name, created FROM accounts WHERE id = ?", [who.account], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(Json(json!({ "email": email, "name": name, "created": created })))
}

async fn rename(State(a): Shared, who: Who, Json(n): Json<Name>) -> Answer<StatusCode> {
    a.db().execute("UPDATE accounts SET name = ? WHERE id = ?", params![short(&n.name, 80)?, who.account])?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(State(a): Shared, who: Who, Json(s): Json<Secrets>) -> Answer<StatusCode> {
    let db = a.db();
    a.proves(&db, who.account, &s.auth, &s.recovery_auth)?;
    db.execute("DELETE FROM accounts WHERE id = ?", [who.account])?;
    Ok(StatusCode::NO_CONTENT)
}

/// Another password; every other device has to sign in again.
async fn password(State(a): Shared, who: Who, Json(s): Json<Secrets>) -> Answer<StatusCode> {
    replace(&a, who, s, "auth", "key", true)
}

/// Another recovery code.
async fn recovery(State(a): Shared, who: Who, Json(s): Json<Secrets>) -> Answer<StatusCode> {
    replace(&a, who, s, "recovery_auth", "recovery_key", false)
}

fn replace(a: &Accounts, who: Who, s: Secrets, auth: &str, key: &str, others: bool) -> Answer<StatusCode> {
    if !is_key(&s.new_auth) || !is_locked(&s.new_key) {
        return Err(BAD);
    }
    let mut db = a.db();
    a.proves(&db, who.account, &s.auth, &s.recovery_auth)?;
    let t = db.transaction()?;
    let salt: String = t.query_row("SELECT salt FROM accounts WHERE id = ?", [who.account], |r| r.get(0))?;
    t.execute(&format!("UPDATE accounts SET {auth} = ?, {key} = ? WHERE id = ?"), params![digest(&[&salt, &s.new_auth]), s.new_key, who.account])?;
    if others {
        t.execute("DELETE FROM sessions WHERE account = ? AND id != ?", [who.account, who.session])?;
    }
    t.commit()?;
    Ok(StatusCode::NO_CONTENT)
}

async fn devices(State(a): Shared, who: Who) -> Answer<impl IntoResponse> {
    let db = a.db();
    let mut q = db.prepare("SELECT id, name, kind, created, seen FROM sessions WHERE account = ? ORDER BY seen DESC, id DESC")?;
    let all = q
        .query_map([who.account], |r| {
            let id: i64 = r.get(0)?;
            Ok(json!({ "id": id, "name": r.get::<_, String>(1)?, "kind": r.get::<_, String>(2)?, "created": r.get::<_, i64>(3)?, "seen": r.get::<_, i64>(4)?, "this": id == who.session }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(all))
}

async fn put_out(State(a): Shared, who: Who, Path(id): Path<i64>) -> Answer<StatusCode> {
    match a.db().execute("DELETE FROM sessions WHERE id = ? AND account = ?", [id, who.account])? {
        0 => Err(GONE),
        _ => Ok(StatusCode::NO_CONTENT),
    }
}

/// What changed after `since`, and where that ends.
async fn items(State(a): Shared, who: Who, Query(s): Query<Since>) -> Answer<impl IntoResponse> {
    let db = a.db();
    let clock: i64 = db.query_row("SELECT clock FROM accounts WHERE id = ?", [who.account], |r| r.get(0))?;
    let mut q = db.prepare("SELECT id, version, data FROM items WHERE account = ? AND version > ? ORDER BY version")?;
    let all = q.query_map([who.account, s.since], |r| Ok(Item { id: r.get(0)?, version: r.get(1)?, data: r.get(2)? }))?.collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "clock": clock, "items": all })))
}

async fn put_item(State(a): Shared, who: Who, Path(id): Path<String>, Json(i): Json<PutItem>) -> Answer<impl IntoResponse> {
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BAD);
    }
    if i.data.as_ref().is_some_and(|d| d.len() > ITEM) {
        return Err(Wrong(StatusCode::PAYLOAD_TOO_LARGE, "large"));
    }
    let mut db = a.db();
    let t = db.transaction()?;
    let old: i64 = t.query_row("SELECT version FROM items WHERE account = ? AND id = ?", params![who.account, id], |r| r.get(0)).optional()?.unwrap_or(0);
    if old != i.base {
        // another device was first: look at that one, and try again
        return Err(Wrong(StatusCode::CONFLICT, "changed"));
    }
    if old == 0 && t.query_row("SELECT count(*) FROM items WHERE account = ?", [who.account], |r| r.get::<_, i64>(0))? >= ITEMS {
        return Err(Wrong(StatusCode::INSUFFICIENT_STORAGE, "full"));
    }
    t.execute("UPDATE accounts SET clock = clock + 1 WHERE id = ?", [who.account])?;
    let version: i64 = t.query_row("SELECT clock FROM accounts WHERE id = ?", [who.account], |r| r.get(0))?;
    t.execute("INSERT INTO items (account, id, version, data) VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET version = excluded.version, data = excluded.data", params![who.account, id, version, i.data])?;
    t.commit()?;
    Ok(Json(json!({ "version": version })))
}

pub fn routes(a: Arc<Accounts>) -> Router {
    Router::new()
        .route("/account", post(create).get(account).patch(rename).delete(remove))
        .route("/account/password", put(password))
        .route("/account/recovery", put(recovery))
        .route("/session", post(sign_in).delete(sign_out))
        .route("/devices", get(devices))
        .route("/devices/{id}", delete(put_out))
        .route("/items", get(items))
        .route("/items/{id}", put(put_item))
        .with_state(a)
}
