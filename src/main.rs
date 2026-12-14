//! MyS3Tele: an S3-compatible gateway whose bytes live in a pluggable backend
//! (Telegram by default) and whose names live in a local SQLite metadata DB.

mod meta;
mod s3;
mod store;

use std::env;
use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use s3s::auth::SimpleAuth;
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
        None | Some("serve") => serve(session).await,
        Some(other) => Err(format!("unknown command {other:?}; use `serve` or `login`").into()),
    }
}

async fn serve(session: PathBuf) -> Result<(), BoxError> {
    // No anonymous mode: every request must be SigV4-signed with these keys.
    let auth = SimpleAuth::from_single(var("MYS3_ACCESS_KEY")?, var("MYS3_SECRET_KEY")?);

    let store: Arc<dyn BlobStore> = match var_or("MYS3_BACKEND", "telegram").as_str() {
        "telegram" => Arc::new(
            TelegramStore::new(
                &session,
                parsed("TG_API_ID", "")?,
                parsed("MYS3_TG_CHANNEL", "")?,
                parsed("MYS3_TG_SEGMENT_BYTES", &MAX_SEGMENT.to_string())?,
                parsed("MYS3_TG_CONCURRENCY", "2")?,
            )
            .await?,
        ),
        "local" => Arc::new(LocalStore::new(var_or("MYS3_LOCAL_DIR", "data")).await?),
        other => return Err(format!("unknown MYS3_BACKEND {other:?}; use `telegram` or `local`").into()),
    };
    let meta = Arc::new(meta::Meta::open(&var_or("MYS3_DB", "mys3tele.db")).await?);
    let free_delay = Duration::from_secs(parsed("MYS3_FREE_DELAY_SECS", "300")?);
    let gateway = s3::Gateway { meta, store, free_delay };

    let janitor = gateway.clone();
    tokio::spawn(async move {
        loop {
            janitor.expire_uploads().await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });

    let service = {
        let mut b = S3ServiceBuilder::new(gateway);
        b.set_auth(auth);
        b.build()
    };

    let listener = TcpListener::bind(var_or("MYS3_ADDR", "127.0.0.1:9000")).await?;
    info!("S3 gateway listening on http://{}", listener.local_addr()?);
    let http = ConnBuilder::new(TokioExecutor::new());
    let mut ctrl_c = std::pin::pin!(tokio::signal::ctrl_c());
    loop {
        let socket = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((socket, _)) => socket,
                Err(e) => { error!("accept failed: {e}"); continue; }
            },
            _ = ctrl_c.as_mut() => break,
        };
        let conn = http.serve_connection(TokioIo::new(socket), service.clone()).into_owned();
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                error!("connection error: {e}");
            }
        });
    }
    info!("shutting down");
    Ok(())
}
