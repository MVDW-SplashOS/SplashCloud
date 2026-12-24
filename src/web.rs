//! The addresses: `/api/v1/…` are the accounts, `/store/…` is the Store.

use crate::accounts::{self, Accounts};
use crate::store::Store;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use std::sync::Arc;
use std::time::Duration;
use tower_http::compression::CompressionLayer;
use tower_http::cors::{Any, CorsLayer};
use tower_http::set_header::SetResponseHeaderLayer;

const PACKAGES: &str = "https://usrpkg.splashos.com/store";
const REVIEWS: &str = "https://odrs.gnome.org/1.0/reviews/api/fetch";
const PICTURE: u64 = 25 << 20;

#[derive(Clone)]
struct Shop {
    store: Store,
    http: reqwest::Client,
}

type Shared = State<Arc<Shop>>;

fn answer(kind: &str, seconds: u32, body: impl Into<Body>) -> Response {
    ([(header::CONTENT_TYPE, kind.to_string()), (header::CACHE_CONTROL, format!("public, max-age={seconds}"))], body.into()).into_response()
}

const NONE: StatusCode = StatusCode::NOT_FOUND;
const FAR: StatusCode = StatusCode::BAD_GATEWAY;

async fn index(State(s): Shared) -> Result<Response, StatusCode> {
    let c = s.store.get();
    // it has only just started
    if c.apps.is_empty() { Err(StatusCode::SERVICE_UNAVAILABLE) } else { Ok(answer("application/xml", 1800, c.index.clone())) }
}

async fn one(State(s): Shared, Path(file): Path<String>) -> Result<Response, StatusCode> {
    let id = file.strip_suffix(".xml").ok_or(NONE)?;
    Ok(answer("application/xml", 1800, s.store.get().apps.get(id).ok_or(NONE)?.clone()))
}

async fn icon(State(s): Shared, Path(file): Path<String>) -> Result<Response, StatusCode> {
    let path = file.strip_suffix(".png").and_then(|id| s.store.icon(id)).ok_or(NONE)?;
    Ok(answer("image/png", 86400, tokio::fs::read(path).await.map_err(|_| NONE)?))
}

/// Passes on what another server has, when it is what it should be.
async fn pass(s: &Shop, url: &str, kinds: &[&str], seconds: u32) -> Result<Response, StatusCode> {
    let r = s.http.get(url).send().await.map_err(|_| FAR)?;
    if !r.status().is_success() {
        return Err(if r.status() == 404 { NONE } else { FAR });
    }
    let kind = r.headers().get(header::CONTENT_TYPE).and_then(|k| k.to_str().ok()).unwrap_or("").to_string();
    if !kinds.iter().any(|k| kind.starts_with(k)) || r.content_length().is_some_and(|n| n > PICTURE) {
        return Err(FAR);
    }
    Ok(answer(&kind, seconds, Body::from_stream(r.bytes_stream())))
}

/// Only pictures; SVG can have a program in it.
const PICTURES: &[&str] = &["image/png", "image/jpeg", "image/webp", "image/gif", "image/avif"];

async fn media(State(s): Shared, Path(hash): Path<String>) -> Result<Response, StatusCode> {
    let url = s.store.get().media.get(&hash).ok_or(NONE)?.clone();
    pass(&s, &url, PICTURES, 604800).await
}

async fn front(State(s): Shared) -> Result<Response, StatusCode> {
    pass(&s, &format!("{PACKAGES}/front.json"), &["application/json"], 1800).await
}

async fn art(State(s): Shared, Path(name): Path<String>) -> Result<Response, StatusCode> {
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) || name.starts_with('.') {
        return Err(NONE);
    }
    pass(&s, &format!("{PACKAGES}/art/{name}"), PICTURES, 604800).await
}

/// What people wrote about an app, as the service of GNOME and KDE has it.
async fn reviews(State(s): Shared, Path(id): Path<String>) -> Result<Response, StatusCode> {
    if !s.store.get().apps.contains_key(&id) {
        return Err(NONE);
    }
    let ask = serde_json::json!({ "user_hash": "0".repeat(40), "app_id": id, "locale": "en_US", "distro": "SplashOS", "version": "unknown", "limit": 30 });
    let r = s.http.post(REVIEWS).header(header::CONTENT_TYPE, "application/json").body(ask.to_string()).send().await.map_err(|_| FAR)?;
    if !r.status().is_success() {
        return Err(FAR);
    }
    Ok(answer("application/json", 3600, r.bytes().await.map_err(|_| FAR)?))
}

async fn about(State(s): Shared, Path(id): Path<String>) -> Result<Response, StatusCode> {
    let a = s.store.about(&id).await.map_err(|e| {
        eprintln!("about {id}: {e}");
        FAR
    })?;
    Ok(answer("application/json", 1800, a.ok_or(NONE)?))
}

pub fn app(accounts: Arc<Accounts>, store: Store) -> Result<Router, reqwest::Error> {
    let http = reqwest::Client::builder().user_agent("splash-cloud").timeout(Duration::from_secs(30)).https_only(true).build()?;
    let shop = Router::new()
        .route("/index.xml", get(index))
        .route("/app/{file}", get(one))
        .route("/icon/{file}", get(icon))
        .route("/media/{hash}", get(media))
        .route("/front.json", get(front))
        .route("/art/{name}", get(art))
        .route("/reviews/{id}", get(reviews))
        .route("/about/{id}", get(about))
        .with_state(Arc::new(Shop { store, http }));
    let private = SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // who somebody is goes with every question in a header, never in a cookie:
    // another site cannot ask in their name
    let cors = CorsLayer::new().allow_origin(Any).allow_methods([Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE]).allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]).max_age(Duration::from_secs(86400));
    Ok(Router::new()
        .route("/health", get(|| async { "ok" }))
        .nest("/api/v1", accounts::routes(accounts).layer(private).layer(DefaultBodyLimit::max(512 * 1024)))
        .nest("/store", shop)
        .layer(CompressionLayer::new())
        .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
        .layer(cors))
}
