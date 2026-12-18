//! MyS3Tele: an S3-compatible gateway whose bytes live in a pluggable backend
//! (Telegram by default) and whose names live in a local SQLite metadata DB.

mod auth;
mod backup;
mod connections;
mod console;
mod meta;
mod migrate;
mod s3;
mod store;

use std::env;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use s3s::Body;
use s3s::service::S3ServiceBuilder;
use tokio::net::TcpListener;
use tracing::{error, info};

use store::BlobStore;
use store::crypt::{EncryptedStore, MasterKey};
use store::local::LocalStore;
use store::stores::Stores;
use store::telegram::{self, MAX_SEGMENT, TelegramStore};

type BoxError = Box<dyn Error + Send + Sync>;

fn var(name: &str) -> Result<String, BoxError> {
    env::var(name).map_err(|_| format!("environment variable {name} is required").into())
}

fn var_or(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_owned())
}

fn parsed<T: std::str::FromStr>(name: &str, default: &str) -> Result<T, BoxError> {
    var_or(name, default).parse().map_err(|_| format!("{name} has an invalid value").into())
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();
    let session = migrate::Paths::from_env().session;
    match env::args().nth(1).as_deref() {
        Some("login") => telegram::login(&session, parsed("TG_API_ID", "")?, &var("TG_API_HASH")?).await,
        Some("restore") => restore(session).await,
        Some("import") => import(),
        None | Some("serve") => serve(session).await,
        Some(other) => Err(format!("unknown command {other:?}; use `serve`, `login`, `restore [n]` or `import <file>`").into()),
    }
}

/// The master key from MYS3_ENCRYPTION_KEY, else from the key file the console writes.
fn load_key() -> Result<Option<(String, &'static str)>, BoxError> {
    if let Ok(key) = env::var("MYS3_ENCRYPTION_KEY") {
        return Ok(Some((key, "environment")));
    }
    let file = var_or("MYS3_KEY_FILE", "mys3tele.key");
    match std::fs::read_to_string(&file) {
        Ok(key) => Ok(Some((key, "key file"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {file}: {e}").into()),
    }
}

/// `restore [n]`: rebuilds MYS3_DB from the n-th newest backup in the store (default 0).
async fn restore(session: PathBuf) -> Result<(), BoxError> {
    let index = env::args().nth(2).map_or(Ok(0), |n| n.parse()).map_err(|_| "backup number must be 0, 1, 2, ...")?;
    let (store, _, _) = backend(&session).await?.ok_or("set MYS3_BACKEND (and its settings) to the backend that holds the backups")?;
    let key = load_key()?;
    let store: Arc<dyn BlobStore> = match &key {
        Some((key, _)) => Arc::new(EncryptedStore::new(store, MasterKey::parse(key)?)),
        None => store,
    };
    let db_path = migrate::Paths::from_env().db;
    backup::restore(&*store, &db_path, index).await.map_err(|e| match key {
        None => format!("{e} (encrypted backups also need MYS3_ENCRYPTION_KEY or the key file)"),
        Some(_) => e,
    })?;
    println!("Restored backup {index} to {db_path}. Start `serve` with the same encryption key.");
    Ok(())
}

/// `import <file>`: unpacks a console export onto this machine, before its first `serve`.
fn import() -> Result<(), BoxError> {
    let file = env::args().nth(2).ok_or("usage: mys3tele import <export file>")?;
    let password = read_password("Export password: ")?;
    let paths = migrate::Paths::from_env();
    for path in migrate::import(Path::new(&file), &password, &paths)? {
        println!("wrote {}", path.display());
    }
    println!(
        "\nNext:\n  1. Stop the old server for good: two servers sharing a Telegram session can get it revoked.\n  \
         2. Review {env}, then `source {env}` and run `mys3tele serve`.",
        env = paths.env_file.display()
    );
    Ok(())
}

/// One line from stdin, not echoed when stdin is a terminal.
fn read_password(prompt: &str) -> Result<String, BoxError> {
    use std::io::{IsTerminal, Write};
    use std::process::Command;
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let terminal = std::io::stdin().is_terminal();
    if terminal {
        let _ = Command::new("stty").arg("-echo").status();
        // Ctrl-C would otherwise leave the terminal without echo.
        tokio::spawn(async {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = Command::new("stty").arg("echo").status();
                std::process::exit(130);
            }
        });
    }
    let mut line = String::new();
    let read = std::io::stdin().read_line(&mut line);
    if terminal {
        let _ = Command::new("stty").arg("echo").status();
        eprintln!();
    }
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

/// The backend configured by environment variables, if any. Without MYS3_BACKEND it is
/// Telegram when MYS3_TG_CHANNEL is set (as before connections existed), else none.
/// A Telegram backend is also returned as itself, to take helper bots.
async fn backend(session: &Path) -> Result<Option<(Arc<dyn BlobStore>, &'static str, Option<Arc<TelegramStore>>)>, BoxError> {
    let implied = if env::var("MYS3_TG_CHANNEL").is_ok() { "telegram" } else { "none" };
    Ok(Some(match var_or("MYS3_BACKEND", implied).as_str() {
        "none" => return Ok(None),
        "telegram" => {
            let store = Arc::new(env_telegram(session).await?);
            (Arc::clone(&store) as Arc<dyn BlobStore>, "telegram", Some(store))
        }
        "local" => (Arc::new(LocalStore::new(var_or("MYS3_LOCAL_DIR", "data")).await?), "local", None),
        other => return Err(format!("unknown MYS3_BACKEND {other:?}; use `telegram`, `local` or `none`").into()),
    }))
}

async fn env_telegram(session: &Path) -> Result<TelegramStore, BoxError> {
    TelegramStore::new(
        session,
        parsed("TG_API_ID", "")?,
        parsed("MYS3_TG_CHANNEL", "")?,
        parsed("MYS3_TG_SEGMENT_BYTES", &MAX_SEGMENT.to_string())?,
        parsed("MYS3_TG_CONCURRENCY", "2")?,
    )
    .await
}

async fn serve(session: PathBuf) -> Result<(), BoxError> {
    let paths = migrate::Paths::from_env();
    let db_path = paths.db.clone();
    let meta = Arc::new(meta::Meta::open(&db_path).await?);
    let key = load_key()?;
    let master = match &key {
        Some((key, source)) => {
            let master = MasterKey::parse(key)?;
            master.bind(&meta).await?;
            Some((master, *source))
        }
        None => None,
    };
    let (default, backend, env_pool) = match backend(&session).await? {
        Some((store, name, pool)) => {
            let required = name == "telegram" && var_or("MYS3_ENCRYPTION", "on") != "off";
            let (store, encrypted) = store::crypt::configure(store, &meta, key.as_ref().map(|(k, _)| k.as_str()), required).await?;
            (Some(store), Some(if encrypted { format!("{name} (encrypted)") } else { name.to_owned() }), pool)
        }
        None => (None, None, None),
    };
    let stores = Arc::new(Stores::new(default));
    let connections = Arc::new(connections::Connections::new(
        Arc::clone(&meta),
        Arc::clone(&stores),
        paths.conn_dir.clone(),
        paths.key_file.clone(),
        master,
    ));
    if let Some(pool) = env_pool {
        connections.attach_pool(None, pool).await?;
    }
    connections.open_all().await?;
    // No anonymous mode: every S3 request must be SigV4-signed with the root key or an app key.
    let auth = Arc::new(auth::KeyAuth::new(var("MYS3_ACCESS_KEY")?, var("MYS3_SECRET_KEY")?, Arc::clone(&meta))?);
    let free_delay = Duration::from_secs(parsed("MYS3_FREE_DELAY_SECS", "300")?);
    let backup_every = Duration::from_secs(parsed("MYS3_BACKUP_INTERVAL_SECS", "3600")?);
    if !backup_every.is_zero() {
        let (meta, stores, scratch) = (Arc::clone(&meta), Arc::clone(&stores), format!("{db_path}.backup"));
        tokio::spawn(async move {
            loop {
                // Looked up each time: the first connection may be added while running.
                match stores.backup_store() {
                    None => {}
                    Some(store) => match backup::run(&meta, &*store, &scratch).await {
                        Ok(true) => info!("metadata DB backed up"),
                        Ok(false) => {}
                        Err(e) => error!("metadata DB backup failed: {e}"),
                    },
                }
                tokio::time::sleep(backup_every).await;
            }
        });
    }
    let gateway = s3::Gateway { meta, stores, free_delay };

    let janitor = gateway.clone();
    // Sweeps at least once a minute, sooner when freed blobs become due sooner.
    let tick = free_delay.clamp(Duration::from_secs(1), Duration::from_secs(60));
    tokio::spawn(async move {
        loop {
            janitor.expire_uploads().await;
            janitor.collect_garbage().await;
            tokio::time::sleep(tick).await;
        }
    });

    let s3_listener = listen("MYS3_ADDR", "127.0.0.1:9000").await?;
    let console_listener = listen("MYS3_CONSOLE_ADDR", "127.0.0.1:9001").await?;
    let s3_port = s3_listener.local_addr()?.port();
    let console = Arc::new(console::Console::new(gateway.clone(), Arc::clone(&auth), backend, paths, connections, s3_port));
    let service = {
        let mut b = S3ServiceBuilder::new(gateway);
        b.set_auth(auth::Shared(Arc::clone(&auth)));
        b.set_access(auth::Shared(auth));
        b.build()
    };
    let console_service = service_fn(move |req: Request<Incoming>| {
        let console = Arc::clone(&console);
        async move { Ok::<_, std::convert::Infallible>(console.handle(req.map(Body::from)).await) }
    });

    if !console_listener.local_addr()?.ip().is_loopback() {
        // shortcut: no TLS; the console carries login codes and cloud credentials, so serve it on
        // loopback or put it behind a TLS reverse proxy.
        tracing::warn!("the console is reachable from the network over plain HTTP; put it behind TLS");
    }
    info!("S3 gateway listening on http://{}", s3_listener.local_addr()?);
    info!("console listening on http://{}", console_listener.local_addr()?);
    tokio::select! {
        () = accept_loop(s3_listener, service) => {}
        () = accept_loop(console_listener, console_service) => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    info!("shutting down");
    Ok(())
}

/// Binds the address in env var `name`, naming it in the error (e.g. a port already in use).
async fn listen(name: &str, default: &str) -> Result<TcpListener, BoxError> {
    let addr = var_or(name, default);
    TcpListener::bind(&addr).await.map_err(|e| format!("cannot listen on {addr} ({name}): {e}").into())
}

async fn accept_loop<S>(listener: TcpListener, service: S)
where
    S: hyper::service::Service<Request<Incoming>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Into<BoxError>,
{
    let http = ConnBuilder::new(TokioExecutor::new());
    loop {
        let socket = match listener.accept().await {
            Ok((socket, _)) => socket,
            Err(e) => {
                error!("accept failed: {e}");
                continue;
            }
        };
        let conn = http.serve_connection(TokioIo::new(socket), service.clone()).into_owned();
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                error!("connection error: {e}");
            }
        });
    }
}
