//! The accounts, asked as a device does.
use axum::body::{to_bytes, Body};
use axum::http::Request;
use axum::Router;
use serde_json::{json, Value};
use splash_cloud::{accounts::Accounts, app, store::Store};
use std::sync::Arc;
use tower::ServiceExt;

fn server(sign_up: bool) -> Router {
    app(Arc::new(Accounts::open(":memory:".as_ref(), sign_up).unwrap()), Store::new("/nothing".into())).unwrap()
}

async fn ask(s: &Router, method: &str, path: &str, token: &str, body: Value) -> (u16, Value) {
    let r = Request::builder().method(method).uri(format!("/api/v1{path}")).header("content-type", "application/json").header("authorization", format!("Bearer {token}"));
    let r = s.clone().oneshot(r.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    assert_eq!(r.headers()["cache-control"], "no-store");
    let status = r.status().as_u16();
    (status, serde_json::from_slice(&to_bytes(r.into_body(), 1 << 20).await.unwrap()).unwrap_or(Value::Null))
}

fn key(c: char) -> String {
    c.to_string().repeat(64)
}

fn new(email: &str) -> Value {
    json!({"email": email, "name": "Ann", "auth": key('a'), "key": "k".repeat(80), "recovery_auth": key('b'), "recovery_key": "r".repeat(80), "device": {"name": "Laptop", "kind": "computer"}})
}

fn enter(email: &str, auth: &str) -> Value {
    json!({"email": email, "auth": auth, "device": {"name": "Web", "kind": "browser"}})
}

fn text(v: &Value) -> String {
    v.as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_life() {
    let s = server(true);
    let (code, a) = ask(&s, "POST", "/account", "", new(" Ann@Example.org ")).await;
    assert_eq!((code, a["email"].as_str()), (201, Some("ann@example.org")));
    let laptop = text(&a["token"]);
    assert_eq!(ask(&s, "POST", "/account", "", new("ann@example.org")).await, (409, json!({"error": "taken"})));

    // another device, with the password and with the code
    assert_eq!(ask(&s, "POST", "/session", "", enter("ann@example.org", &key('c'))).await.0, 403);
    assert_eq!(ask(&s, "POST", "/session", "", enter("bob@example.org", &key('a'))).await, (403, json!({"error": "password"})));
    let (code, w) = ask(&s, "POST", "/session", "", enter("ann@example.org", &key('a'))).await;
    assert_eq!((code, text(&w["key"])), (200, "k".repeat(80)));
    let web = text(&w["token"]);
    let (_, r) = ask(&s, "POST", "/session", "", json!({"email": "ann@example.org", "recovery_auth": key('b'), "device": {"name": "New", "kind": "computer"}})).await;
    assert_eq!(text(&r["key"]), "r".repeat(80));
    let rescued = text(&r["token"]);

    let (_, d) = ask(&s, "GET", "/devices", &web, Value::Null).await;
    assert_eq!(d.as_array().unwrap().iter().map(|d| (d["name"].as_str().unwrap(), d["this"] == true)).collect::<Vec<_>>(), [("New", false), ("Web", true), ("Laptop", false)]);

    // another password: only the device that did it stays
    let next = json!({"recovery_auth": key('b'), "new_auth": key('d'), "new_key": "n".repeat(80)});
    assert_eq!(ask(&s, "PUT", "/account/password", &rescued, json!({"auth": key('c'), "new_auth": key('d'), "new_key": "n".repeat(80)})).await.0, 403);
    assert_eq!(ask(&s, "PUT", "/account/password", &rescued, next).await.0, 204);
    assert_eq!(ask(&s, "GET", "/account", &laptop, Value::Null).await, (401, json!({"error": "session"})));
    assert_eq!(ask(&s, "POST", "/session", "", enter("ann@example.org", &key('a'))).await.0, 403);
    assert_eq!(text(&ask(&s, "POST", "/session", "", enter("ann@example.org", &key('d'))).await.1["key"]), "n".repeat(80));

    assert_eq!(ask(&s, "PATCH", "/account", &rescued, json!({"name": "Anna"})).await.0, 204);
    assert_eq!(ask(&s, "GET", "/account", &rescued, Value::Null).await.1["name"], "Anna");

    // gone, with everything
    assert_eq!(ask(&s, "DELETE", "/account", &rescued, json!({"auth": key('a')})).await.0, 403);
    assert_eq!(ask(&s, "DELETE", "/account", &rescued, json!({"auth": key('d')})).await.0, 204);
    assert_eq!(ask(&s, "GET", "/account", &rescued, Value::Null).await.0, 401);
}

#[tokio::test]
async fn things_kept() {
    let s = server(true);
    let ann = text(&ask(&s, "POST", "/account", "", new("ann@example.org")).await.1["token"]);
    let bob = text(&ask(&s, "POST", "/account", "", new("bob@example.org")).await.1["token"]);
    let (x, y) = (format!("/items/{}", "1".repeat(32)), format!("/items/{}", "2".repeat(32)));
    assert_eq!(ask(&s, "PUT", &x, &ann, json!({"base": 0, "data": "one"})).await, (200, json!({"version": 1})));
    assert_eq!(ask(&s, "PUT", &y, &ann, json!({"base": 0, "data": "two"})).await.1["version"], 2);
    // two devices at once: the second one has to look first
    assert_eq!(ask(&s, "PUT", &x, &ann, json!({"base": 0, "data": "late"})).await, (409, json!({"error": "changed"})));
    assert_eq!(ask(&s, "PUT", &x, &ann, json!({"base": 1, "data": null})).await.1["version"], 3);
    let (_, all) = ask(&s, "GET", "/items?since=2", &ann, Value::Null).await;
    assert_eq!(all, json!({"clock": 3, "items": [{"id": "1".repeat(32), "version": 3, "data": null}]}));
    // everybody has their own
    assert_eq!(ask(&s, "GET", "/items", &bob, Value::Null).await.1["items"], json!([]));
    let id = ask(&s, "GET", "/devices", &ann, Value::Null).await.1[0]["id"].to_string();
    assert_eq!(ask(&s, "DELETE", &format!("/devices/{id}"), &bob, Value::Null).await.0, 404);
    assert_eq!(ask(&s, "DELETE", &format!("/devices/{id}"), &ann, Value::Null).await.0, 204);
    assert_eq!(ask(&s, "GET", "/items", &ann, Value::Null).await.0, 401);
    assert_eq!(ask(&s, "PUT", "/items/x", &bob, json!({"base": 0, "data": "x"})).await.0, 400);
    assert_eq!(ask(&s, "PUT", &x, &bob, json!({"base": 0, "data": "x".repeat(300_000)})).await.0, 413);
}

#[tokio::test]
async fn nonsense() {
    let s = server(true);
    for e in ["", "x", "a@b", "a b@c.d", "@c.d", "a@.d", "a@b@c.d"] {
        assert_eq!(ask(&s, "POST", "/account", "", new(e)).await, (400, json!({"error": "email"})), "{e}");
    }
    let mut n = new("a@b.c");
    n["auth"] = json!("password");
    assert_eq!(ask(&s, "POST", "/account", "", n).await.0, 400);
    assert_eq!(ask(&server(false), "POST", "/account", "", new("a@b.c")).await, (403, json!({"error": "closed"})));
    for t in ["", "x", &key('a')] {
        assert_eq!(ask(&s, "GET", "/items", t, Value::Null).await.0, 401);
    }
    // guessing
    ask(&s, "POST", "/account", "", new("a@b.c")).await;
    for _ in 0..10 {
        assert_eq!(ask(&s, "POST", "/session", "", enter("a@b.c", &key('c'))).await.0, 403);
    }
    assert_eq!(ask(&s, "POST", "/session", "", enter("a@b.c", &key('a'))).await, (429, json!({"error": "wait"})));
}

/// Files, as they are: not JSON.
#[tokio::test]
async fn files() {
    let dir = std::env::temp_dir().join(format!("splash-cloud-files-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let s = app(Arc::new(Accounts::open(&dir.join("accounts.db"), true).unwrap()), Store::new("/nothing".into())).unwrap();
    let ann = text(&ask(&s, "POST", "/account", "", new("ann@example.org")).await.1["token"]);
    let bob = text(&ask(&s, "POST", "/account", "", new("bob@example.org")).await.1["token"]);
    let file = |method: &'static str, id: String, token: String, body: Vec<u8>| {
        let s = s.clone();
        async move {
            let r = Request::builder().method(method).uri(format!("/api/v1/files/{id}")).header("authorization", format!("Bearer {token}")).body(Body::from(body)).unwrap();
            let r = s.oneshot(r).await.unwrap();
            (r.status().as_u16(), to_bytes(r.into_body(), 16 << 20).await.unwrap().to_vec())
        }
    };
    let id = "0123456789abcdef".repeat(2);
    // larger than what goes in an item
    let picture: Vec<u8> = (0..3 << 20).map(|i| (i % 251) as u8).collect();
    assert_eq!(file("PUT", id.clone(), ann.clone(), picture.clone()).await.0, 204);
    assert_eq!(file("GET", id.clone(), ann.clone(), vec![]).await, (200, picture.clone()));
    // of nobody else
    assert_eq!(file("GET", id.clone(), bob.clone(), vec![]).await.0, 404);
    assert_eq!(file("DELETE", id.clone(), bob.clone(), vec![]).await.0, 204);
    assert_eq!(file("GET", id.clone(), "x".into(), vec![]).await.0, 401);
    assert_eq!(file("PUT", "..%2Faccounts.db".into(), ann.clone(), vec![1]).await.0, 400);
    assert_eq!(file("PUT", id.clone(), ann.clone(), vec![0; (8 << 20) + 1]).await.0, 413);
    // only so much
    for i in 0..62 {
        assert_eq!(file("PUT", format!("{i:032x}"), bob.clone(), vec![0; 8 << 20]).await.0, 204, "{i}");
    }
    assert_eq!(file("PUT", format!("{:032x}", 99), bob.clone(), vec![0; 8 << 20]).await.0, 507);
    assert_eq!(file("DELETE", id.clone(), ann.clone(), vec![]).await.0, 204);
    assert_eq!(file("GET", id.clone(), ann.clone(), vec![]).await.0, 404);
    // with the account
    assert_eq!(std::fs::read_dir(dir.join("files/2")).unwrap().count(), 62);
    assert_eq!(ask(&s, "DELETE", "/account", &bob, json!({"auth": key('a')})).await.0, 204);
    assert!(!dir.join("files/2").exists());
    std::fs::remove_dir_all(dir).unwrap();
}

/// A device that waits hears of a change at once, and only of its own account.
#[tokio::test]
async fn waiting() {
    use std::time::{Duration, Instant};
    let s = server(true);
    let ann = text(&ask(&s, "POST", "/account", "", new("ann@example.org")).await.1["token"]);
    let bob = text(&ask(&s, "POST", "/account", "", new("bob@example.org")).await.1["token"]);
    let put = |who: String, c: char| {
        let s = s.clone();
        async move { ask(&s, "PUT", &format!("/items/{}", c.to_string().repeat(32)), &who, json!({"base": 0, "data": "x"})).await.0 }
    };
    // nothing for a second, also when somebody else is busy
    let t = Instant::now();
    let (r, _) = tokio::join!(ask(&s, "GET", "/items?since=0&wait=1", &ann, Value::Null), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        put(bob.clone(), 'a').await
    });
    assert_eq!(r.1, json!({"clock": 0, "items": []}));
    assert!(t.elapsed() >= Duration::from_millis(990));
    // at once
    let t = Instant::now();
    let (r, _) = tokio::join!(ask(&s, "GET", "/items?since=0&wait=20", &ann, Value::Null), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        put(ann.clone(), 'b').await
    });
    assert_eq!(r.1["items"].as_array().unwrap().len(), 1);
    // it was there already
    assert_eq!(ask(&s, "GET", "/items?since=0&wait=20", &ann, Value::Null).await.1["clock"], 1);
    assert!(t.elapsed() < Duration::from_secs(5));
    // signed out while it waited
    let (r, _) = tokio::join!(ask(&s, "GET", "/items?since=1&wait=1", &ann, Value::Null), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        ask(&s, "DELETE", "/session", &ann, Value::Null).await
    });
    assert_eq!(r.0, 401);
}
