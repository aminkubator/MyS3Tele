//! MyS3Tele: an S3-compatible gateway whose bytes live in a pluggable backend
//! (Telegram by default) and whose names live in a local SQLite metadata DB.

mod auth;
mod backup;
mod console;
mod meta;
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
use store::local::LocalStore;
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
    let session = PathBuf::from(var_or("MYS3_TG_SESSION", "telegram.session"));
    match env::args().nth(1).as_deref() {
        Some("login") => telegram::login(&session, parsed("TG_API_ID", "")?, &var("TG_API_HASH")?).await,
        Some("restore") => restore(session).await,
        None | Some("serve") => serve(session).await,
        Some(other) => Err(format!("unknown command {other:?}; use `serve`, `login` or `restore [n]`").into()),
    }
}

/// `restore [n]`: rebuilds MYS3_DB from the n-th newest backup in the store (default 0).
async fn restore(session: PathBuf) -> Result<(), BoxError> {
    let index = env::args().nth(2).map_or(Ok(0), |n| n.parse()).map_err(|_| "backup number must be 0, 1, 2, ...")?;
    let (store, _) = backend(&session).await?;
    let key = env::var("MYS3_ENCRYPTION_KEY").ok();
    let store: Arc<dyn BlobStore> = match &key {
        Some(key) => Arc::new(store::crypt::EncryptedStore::new(store, key)?),
        None => store,
    };
    let db_path = var_or("MYS3_DB", "mys3tele.db");
    backup::restore(&*store, &db_path, index).await.map_err(|e| match key {
        None => format!("{e} (encrypted backups also need MYS3_ENCRYPTION_KEY)"),
        Some(_) => e,
    })?;
    println!("Restored backup {index} to {db_path}. Start `serve` with the same MYS3_ENCRYPTION_KEY.");
    Ok(())
}

async fn backend(session: &Path) -> Result<(Arc<dyn BlobStore>, &'static str), BoxError> {
    Ok(match var_or("MYS3_BACKEND", "telegram").as_str() {
        "telegram" => (
            Arc::new(
                TelegramStore::new(
                    session,
                    parsed("TG_API_ID", "")?,
                    parsed("MYS3_TG_CHANNEL", "")?,
                    parsed("MYS3_TG_SEGMENT_BYTES", &MAX_SEGMENT.to_string())?,
                    parsed("MYS3_TG_CONCURRENCY", "2")?,
                )
                .await?,
            ),
            "telegram",
        ),
        "local" => (Arc::new(LocalStore::new(var_or("MYS3_LOCAL_DIR", "data")).await?), "local"),
        other => return Err(format!("unknown MYS3_BACKEND {other:?}; use `telegram` or `local`").into()),
    })
}

async fn serve(session: PathBuf) -> Result<(), BoxError> {
    let (store, backend) = backend(&session).await?;
    let db_path = var_or("MYS3_DB", "mys3tele.db");
    let meta = Arc::new(meta::Meta::open(&db_path).await?);
    let key = env::var("MYS3_ENCRYPTION_KEY").ok();
    let required = backend == "telegram" && var_or("MYS3_ENCRYPTION", "on") != "off";
    let (store, encrypted) = store::crypt::configure(store, &meta, key.as_deref(), required).await?;
    let backend = if encrypted { format!("{backend} (encrypted)") } else { backend.to_owned() };
    // No anonymous mode: every S3 request must be SigV4-signed with the root key or an app key.
    let auth = Arc::new(auth::KeyAuth::new(var("MYS3_ACCESS_KEY")?, var("MYS3_SECRET_KEY")?, Arc::clone(&meta))?);
    let free_delay = Duration::from_secs(parsed("MYS3_FREE_DELAY_SECS", "300")?);
    let backup_every = Duration::from_secs(parsed("MYS3_BACKUP_INTERVAL_SECS", "3600")?);
    if !backup_every.is_zero() {
        let (meta, store, scratch) = (Arc::clone(&meta), Arc::clone(&store), format!("{db_path}.backup"));
        tokio::spawn(async move {
            loop {
                match backup::run(&meta, &*store, &scratch).await {
                    Ok(true) => info!("metadata DB backed up"),
                    Ok(false) => {}
                    Err(e) => error!("metadata DB backup failed: {e}"),
                }
                tokio::time::sleep(backup_every).await;
            }
        });
    }
    let gateway = s3::Gateway { meta, store, free_delay };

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

    let console = Arc::new(console::Console::new(gateway.clone(), Arc::clone(&auth), backend, db_path));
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

    let s3_listener = listen("MYS3_ADDR", "127.0.0.1:9000").await?;
    let console_listener = listen("MYS3_CONSOLE_ADDR", "127.0.0.1:9001").await?;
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
