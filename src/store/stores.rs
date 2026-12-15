//! Routes blobs to the backend that holds them. Blobs in a console-added connection have refs
//! `@<id>:<inner ref>`; refs without the prefix belong to the environment-configured backend,
//! so data written before connections existed needs no migration.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, RwLock};

use super::{BlobStore, ByteStream};

/// An opened connection, or why it could not be opened (shown in the console).
pub type Opened = Result<Arc<dyn BlobStore>, String>;

pub struct Stores {
    default: Option<Arc<dyn BlobStore>>,
    conns: RwLock<BTreeMap<i64, Opened>>,
}

fn split(blob: &str) -> io::Result<(Option<i64>, &str)> {
    let Some(rest) = blob.strip_prefix('@') else { return Ok((None, blob)) };
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "bad blob ref");
    let (id, inner) = rest.split_once(':').ok_or_else(bad)?;
    Ok((Some(id.parse().map_err(|_| bad())?), inner))
}

impl Stores {
    pub fn new(default: Option<Arc<dyn BlobStore>>) -> Self {
        Self { default, conns: RwLock::default() }
    }

    pub fn set(&self, id: i64, opened: Opened) {
        self.conns.write().expect("stores lock").insert(id, opened);
    }

    pub fn remove(&self, id: i64) {
        self.conns.write().expect("stores lock").remove(&id);
    }

    pub fn default_store(&self) -> Option<Arc<dyn BlobStore>> {
        self.default.clone()
    }

    /// `None` when the connection is unknown to this process.
    pub fn opened(&self, id: i64) -> Option<Opened> {
        self.conns.read().expect("stores lock").get(&id).cloned()
    }

    fn store(&self, conn: Option<i64>) -> io::Result<Arc<dyn BlobStore>> {
        let unavailable = |why: &str| io::Error::new(io::ErrorKind::NotConnected, why.to_owned());
        match conn {
            None => self.default.clone().ok_or_else(|| unavailable("no backend is configured by environment variables")),
            Some(id) => match self.opened(id) {
                Some(Ok(store)) => Ok(store),
                Some(Err(e)) => Err(unavailable(&format!("connection {id} is not available: {e}"))),
                None => Err(unavailable(&format!("connection {id} does not exist"))),
            },
        }
    }

    /// Where buckets created over S3, and DB backups, go: the environment-configured backend,
    /// else the oldest working connection. `None` when there is no working backend at all.
    pub fn fallback(&self) -> Option<Option<i64>> {
        if self.default.is_some() {
            return Some(None);
        }
        let conns = self.conns.read().expect("stores lock");
        conns.iter().find(|(_, opened)| opened.is_ok()).map(|(&id, _)| Some(id))
    }

    pub fn backup_store(&self) -> Option<Arc<dyn BlobStore>> {
        self.fallback().and_then(|conn| self.store(conn).ok())
    }

    pub async fn put(&self, conn: Option<i64>, data: ByteStream, size: u64) -> io::Result<String> {
        let inner = self.store(conn)?.put(data, size).await?;
        Ok(match conn {
            Some(id) => format!("@{id}:{inner}"),
            None => inner,
        })
    }

    pub async fn get(&self, blob: &str, offset: u64, len: u64) -> io::Result<ByteStream> {
        let (conn, inner) = split(blob)?;
        self.store(conn)?.get(inner, offset, len).await
    }

    /// Deletes per backend, so one that is down does not hold back the others. On failure,
    /// returns the refs that may remain and the last error.
    pub async fn delete(&self, blobs: &[String]) -> Result<(), (Vec<String>, io::Error)> {
        let (mut failed, mut last) = (Vec::new(), None);
        let mut by_conn: BTreeMap<Option<i64>, (Vec<String>, Vec<String>)> = BTreeMap::new();
        for blob in blobs {
            match split(blob) {
                Ok((conn, inner)) => {
                    let (refs, inners) = by_conn.entry(conn).or_default();
                    refs.push(blob.clone());
                    inners.push(inner.to_owned());
                }
                Err(e) => {
                    failed.push(blob.clone());
                    last = Some(e);
                }
            }
        }
        for (conn, (refs, inners)) in by_conn {
            let deleted = match self.store(conn) {
                Ok(store) => store.delete(&inners).await,
                Err(e) => Err(e),
            };
            if let Err(e) = deleted {
                failed.extend(refs);
                last = Some(e);
            }
        }
        match last {
            None => Ok(()),
            Some(e) => Err((failed, e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::local::LocalStore;
    use futures::{StreamExt, TryStreamExt, stream};

    async fn local() -> (Arc<dyn BlobStore>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("mys3tele-stores-{}", uuid::Uuid::new_v4()));
        (Arc::new(LocalStore::new(dir.clone()).await.unwrap()), dir)
    }

    fn body(text: &'static str) -> ByteStream {
        stream::once(async move { Ok(bytes::Bytes::from_static(text.as_bytes())) }).boxed()
    }

    #[tokio::test]
    async fn refs_route_to_the_backend_that_holds_them() {
        let ((env, env_dir), (conn, conn_dir)) = (local().await, local().await);
        let stores = Stores::new(Some(env));
        stores.set(7, Ok(conn));
        stores.set(8, Err("login expired".into()));

        let old = stores.put(None, body("env"), 3).await.unwrap();
        let new = stores.put(Some(7), body("conn"), 4).await.unwrap();
        assert!(!old.starts_with('@') && new.starts_with("@7:"));
        for (blob, want) in [(&old, "env"), (&new, "conn")] {
            let got: Vec<bytes::Bytes> = stores.get(blob, 0, want.len() as u64).await.unwrap().try_collect().await.unwrap();
            assert_eq!(got.concat(), want.as_bytes());
        }
        assert_eq!(std::fs::read_dir(&conn_dir).unwrap().count(), 1, "the new blob lives in the connection");

        let down = "@8:gone".to_owned();
        let (failed, _) = stores.delete(&[old, down.clone(), new]).await.unwrap_err();
        assert_eq!(failed, [down], "only the blob on the broken connection is left");
        assert_eq!(std::fs::read_dir(&env_dir).unwrap().count() + std::fs::read_dir(&conn_dir).unwrap().count(), 0);

        let err = stores.put(Some(8), body("x"), 1).await.unwrap_err();
        assert!(err.to_string().contains("login expired"), "{err}");
        assert!(stores.get("@9:x", 0, 1).await.is_err(), "unknown connection");
        assert!(stores.get("@x:y", 0, 1).await.is_err(), "malformed ref");
    }

    #[tokio::test]
    async fn fallback_prefers_the_environment_backend_then_the_oldest_working_connection() {
        let stores = Stores::new(None);
        assert_eq!(stores.fallback(), None);
        stores.set(3, Err("down".into()));
        stores.set(5, Ok(local().await.0));
        stores.set(9, Ok(local().await.0));
        assert_eq!(stores.fallback(), Some(Some(5)));
        assert_eq!(Stores::new(Some(local().await.0)).fallback(), Some(None));
    }
}
