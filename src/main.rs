use splash_cloud::{accounts::Accounts, app, store::Store};
use std::path::PathBuf;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let var = |k: &str, or: &str| std::env::var(k).ok().filter(|v| !v.is_empty()).unwrap_or(or.into());
    // for the health check of Docker, whose image has no curl
    if std::env::args().nth(1).as_deref() == Some("--health") {
        let ok = reqwest::get(format!("http://127.0.0.1:{}/health", var("PORT", "8080"))).await.is_ok_and(|r| r.status().is_success());
        std::process::exit(if ok { 0 } else { 1 });
    }
    let data = PathBuf::from(var("DATA", "data"));
    std::fs::create_dir_all(&data)?;
    let accounts = Arc::new(Accounts::open(&data.join("accounts.db"), var("SIGN_UP", "closed") == "open")?);
    let store = Store::new(data.clone());
    match std::env::var("CATALOG") {
        // a folder with a catalogue, for trying things out
        Ok(dir) if !dir.is_empty() => store.read(dir.as_ref())?,
        _ => drop(tokio::spawn(store.clone().keep())),
    }
    let (a, dir) = (accounts.clone(), data.join("backup"));
    tokio::spawn(async move {
        loop {
            let (a, dir) = (a.clone(), dir.clone());
            if let Ok(Err(e)) = tokio::task::spawn_blocking(move || a.back_up(&dir)).await {
                eprintln!("backup: {e}");
            }
            tokio::time::sleep(std::time::Duration::from_secs(12 * 3600)).await;
        }
    });
    let l = tokio::net::TcpListener::bind((var("HOST", "0.0.0.0"), var("PORT", "8080").parse::<u16>()?)).await?;
    println!("listening on {}", l.local_addr()?);
    axum::serve(l, app(accounts, store)?).with_graceful_shutdown(async {
        let mut t = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signals");
        tokio::select! { _ = t.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
    }).await?;
    Ok(())
}
