//! Metadata DB backups kept in the blob store itself, so a lost DB can be rebuilt from the
//! backend alone (plus the encryption key, which also seals the backups).
//!
//! Each backup is a `VACUUM INTO` snapshot stored as an ordinary blob. The store's pointer
//! (on Telegram: one pinned message) lists the newest `KEEP` backups as
//! `<size> <sha256> <blob ref>` lines, so `restore` needs nothing but the store, and an
//! unchanged DB is never stored twice, even across restarts.

use std::io;
use std::path::Path;

use bytes::Bytes;
use futures::{StreamExt, TryStreamExt, stream};
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::meta::Meta;
use crate::store::{BlobStore, POINTER_TAG};

const KEEP: usize = 7;
const SQLITE_HEADER: &[u8] = b"SQLite format 3\0";

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

struct Backup {
    size: u64,
    sha256: String,
    blob: String,
}

/// The listed backups, newest first.
fn parse_pointer(text: &str) -> io::Result<Vec<Backup>> {
    let mut lines = text.lines();
    if lines.next() != Some(POINTER_TAG) {
        return Err(invalid("store pointer is not a mys3tele backup list"));
    }
    lines
        .filter(|l| !l.is_empty())
        .map(|line| {
            let mut parts = line.splitn(3, ' ');
            let (Some(size), Some(sha256), Some(blob)) = (parts.next(), parts.next(), parts.next()) else {
                return Err(invalid("bad backup line"));
            };
            let size = size.parse().map_err(|_| invalid("bad backup size"))?;
            Ok(Backup { size, sha256: sha256.to_owned(), blob: blob.to_owned() })
        })
        .collect()
}

fn format_pointer(backups: &[Backup]) -> String {
    let lines = backups.iter().map(|b| format!("{} {} {}", b.size, b.sha256, b.blob));
    std::iter::once(POINTER_TAG.to_owned()).chain(lines).collect::<Vec<_>>().join("\n")
}

/// Stores a snapshot of the DB unless it equals the newest listed backup, then keeps only
/// the newest `KEEP`. `scratch` is a temporary file path. Returns whether it uploaded.
pub async fn run(meta: &Meta, store: &dyn BlobStore, scratch: &str) -> io::Result<bool> {
    let _ = tokio::fs::remove_file(scratch).await; // VACUUM INTO refuses an existing file
    meta.snapshot(scratch).await.map_err(io::Error::other)?;
    // shortcut: the snapshot is read into memory; fine for metadata DBs up to a few hundred MB.
    let data = tokio::fs::read(scratch).await;
    let _ = tokio::fs::remove_file(scratch).await;
    let data = data?;
    let sha256: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
    // Read the list first: if it is unreadable, nothing is uploaded and nothing leaks.
    let mut backups = match store.pointer().await? {
        Some(text) => parse_pointer(&text)?,
        None => Vec::new(),
    };
    if backups.first().is_some_and(|newest| newest.sha256 == sha256) {
        return Ok(false);
    }
    let size = data.len() as u64;
    let blob = store.put(stream::once(async move { Ok(Bytes::from(data)) }).boxed(), size).await?;
    backups.insert(0, Backup { size, sha256, blob: blob.clone() });
    let dropped: Vec<String> = backups.drain(KEEP.min(backups.len())..).map(|b| b.blob).collect();
    if let Err(e) = store.set_pointer(&format_pointer(&backups)).await {
        let _ = store.delete(&[blob]).await;
        return Err(e);
    }
    if let Err(e) = store.delete(&dropped).await {
        warn!("could not delete old DB backups: {e}");
    }
    Ok(true)
}

/// Writes backup `index` (0 = newest) from the store to `db_path`. Refuses to touch an
/// existing DB, or a leftover WAL that SQLite would replay onto the restored file.
pub async fn restore(store: &dyn BlobStore, db_path: &str, index: usize) -> Result<(), String> {
    for path in [db_path.to_owned(), format!("{db_path}-wal"), format!("{db_path}-shm")] {
        if Path::new(&path).exists() {
            return Err(format!("{path} already exists; move it away before restoring"));
        }
    }
    let text = store.pointer().await.map_err(|e| e.to_string())?.ok_or("no DB backup found in this store")?;
    let backups = parse_pointer(&text).map_err(|e| e.to_string())?;
    let backup = backups.get(index).ok_or_else(|| format!("there are only {} backups", backups.len()))?;
    let read = async { store.get(&backup.blob, 0, backup.size).await?.try_collect::<Vec<Bytes>>().await };
    let data = read.await.map_err(|e| format!("could not read backup {index}: {e}"))?.concat();
    if !data.starts_with(SQLITE_HEADER) {
        return Err(format!("backup {index} is not an SQLite database"));
    }
    let tmp = format!("{db_path}.restore");
    tokio::fs::write(&tmp, data).await.map_err(|e| e.to_string())?;
    tokio::fs::rename(&tmp, db_path).await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::crypt::{EncryptedStore, MasterKey};
    use crate::store::local::LocalStore;
    use std::sync::Arc;

    struct Env {
        dir: std::path::PathBuf,
        store: Arc<dyn BlobStore>,
    }

    impl Env {
        async fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("mys3tele-backup-{}", uuid::Uuid::new_v4()));
            let inner: Arc<dyn BlobStore> = Arc::new(LocalStore::new(dir.join("blobs")).await.unwrap());
            let store = Arc::new(EncryptedStore::new(inner, MasterKey::parse("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap()));
            Self { dir, store }
        }

        fn path(&self, name: &str) -> String {
            self.dir.join(name).to_str().unwrap().to_owned()
        }

        fn blob_files(&self) -> usize {
            std::fs::read_dir(self.dir.join("blobs")).unwrap().count()
        }
    }

    #[tokio::test]
    async fn backs_up_only_changes_and_restores_any_kept_version() {
        let env = Env::new().await;
        let meta = Meta::open(&env.path("live.db")).await.unwrap();
        let scratch = env.path("scratch");

        meta.create_bucket("first", None).await.unwrap();
        assert!(run(&meta, &*env.store, &scratch).await.unwrap());
        // Each call stands for a fresh process: nothing is remembered between them.
        assert!(!run(&meta, &*env.store, &scratch).await.unwrap(), "unchanged DB is skipped");
        meta.create_bucket("second", None).await.unwrap();
        assert!(run(&meta, &*env.store, &scratch).await.unwrap());

        for (index, want) in [(0, 2), (1, 1)] {
            let path = env.path(&format!("restored{index}.db"));
            restore(&*env.store, &path, index).await.unwrap();
            assert_eq!(Meta::open(&path).await.unwrap().list_buckets().await.unwrap().len(), want);
        }
        assert!(restore(&*env.store, &env.path("x.db"), 2).await.is_err(), "no third backup");
    }

    #[tokio::test]
    async fn keeps_only_the_newest_backups() {
        let env = Env::new().await;
        let meta = Meta::open(&env.path("live.db")).await.unwrap();
        for i in 0..KEEP + 2 {
            meta.create_bucket(&format!("bucket-{i}"), None).await.unwrap();
            run(&meta, &*env.store, &env.path("scratch")).await.unwrap();
        }
        let listed = parse_pointer(&env.store.pointer().await.unwrap().unwrap()).unwrap();
        assert_eq!(listed.len(), KEEP);
        assert_eq!(env.blob_files(), KEEP + 1, "old backups deleted; +1 is the pointer file");
    }

    #[tokio::test]
    async fn restore_refuses_to_overwrite_or_guess() {
        let env = Env::new().await;
        assert!(restore(&*env.store, &env.path("a.db"), 0).await.unwrap_err().contains("no DB backup"));

        let meta = Meta::open(&env.path("live.db")).await.unwrap();
        run(&meta, &*env.store, &env.path("scratch")).await.unwrap();
        std::fs::write(env.path("b.db-wal"), b"stale").unwrap();
        assert!(restore(&*env.store, &env.path("b.db"), 0).await.unwrap_err().contains("-wal"));
        assert!(restore(&*env.store, &env.path("live.db"), 0).await.unwrap_err().contains("already exists"));

        env.store.set_pointer("something else").await.unwrap();
        assert!(restore(&*env.store, &env.path("c.db"), 0).await.is_err());
        assert!(run(&meta, &*env.store, &env.path("scratch")).await.is_err(), "unknown pointer is left alone");
        assert_eq!(env.blob_files(), 2, "the failed run uploaded nothing");
    }
}
