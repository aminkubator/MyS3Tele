//! Blobs as files in one directory. Used for development and tests.

use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};

use futures::StreamExt;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::{ReaderStream, StreamReader};
use uuid::Uuid;

use super::{BlobStore, ByteStream};

/// Not a UUID, so it can never collide with a blob file.
const POINTER: &str = "pointer";

pub struct LocalStore {
    root: PathBuf,
}

impl LocalStore {
    pub async fn new(root: impl AsRef<Path>) -> io::Result<Self> {
        fs::create_dir_all(root.as_ref()).await?;
        Ok(Self { root: root.as_ref().to_path_buf() })
    }

    /// Blob refs are UUIDs we generated; anything else must never reach the filesystem.
    fn path(&self, blob: &str) -> io::Result<PathBuf> {
        let id = Uuid::try_parse(blob).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad blob ref"))?;
        Ok(self.root.join(id.hyphenated().to_string()))
    }
}

#[async_trait::async_trait]
impl BlobStore for LocalStore {
    async fn put(&self, data: ByteStream, size: u64) -> io::Result<String> {
        let id = Uuid::new_v4().hyphenated().to_string();
        let tmp = self.root.join(format!("{id}.part"));
        let result = async {
            let mut file = fs::File::create(&tmp).await?;
            if tokio::io::copy_buf(&mut StreamReader::new(data), &mut file).await? != size {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "body length differs from declared size"));
            }
            file.sync_all().await?;
            fs::rename(&tmp, self.root.join(&id)).await
        }
        .await;
        if result.is_err() {
            let _ = fs::remove_file(&tmp).await;
        }
        result.map(|()| id)
    }

    async fn get(&self, blob: &str, offset: u64, len: u64) -> io::Result<ByteStream> {
        let mut file = fs::File::open(self.path(blob)?).await?;
        file.seek(SeekFrom::Start(offset)).await?;
        Ok(ReaderStream::with_capacity(file.take(len), 256 * 1024).boxed())
    }

    async fn delete(&self, blobs: &[String]) -> io::Result<()> {
        for blob in blobs {
            match fs::remove_file(self.path(blob)?).await {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                other => other?,
            }
        }
        Ok(())
    }

    async fn pointer(&self) -> io::Result<Option<String>> {
        match fs::read_to_string(self.root.join(POINTER)).await {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            other => other.map(Some),
        }
    }

    async fn set_pointer(&self, text: &str) -> io::Result<()> {
        // Written aside and renamed, so a crash never leaves a half-written pointer.
        let tmp = self.root.join(format!("{POINTER}.part"));
        fs::write(&tmp, text).await?;
        fs::rename(&tmp, self.root.join(POINTER)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use futures::stream;

    fn body(parts: &'static [&'static [u8]]) -> ByteStream {
        stream::iter(parts.iter().map(|p| Ok(Bytes::from_static(p)))).boxed()
    }

    async fn read(store: &LocalStore, blob: &str, offset: u64, len: u64) -> Vec<u8> {
        let chunks: Vec<Bytes> = futures::TryStreamExt::try_collect(store.get(blob, offset, len).await.unwrap()).await.unwrap();
        chunks.concat()
    }

    #[tokio::test]
    async fn round_trip_range_and_delete() {
        let dir = std::env::temp_dir().join(format!("mys3tele-test-{}", Uuid::new_v4()));
        let store = LocalStore::new(&dir).await.unwrap();

        let blob = store.put(body(&[b"hello ", b"world"]), 11).await.unwrap();
        assert_eq!(read(&store, &blob, 0, 11).await, b"hello world");
        assert_eq!(read(&store, &blob, 6, 3).await, b"wor");

        // A short body must be rejected and leave nothing behind.
        assert!(store.put(body(&[b"abc"]), 4).await.is_err());

        store.delete(std::slice::from_ref(&blob)).await.unwrap();
        store.delete(&[blob]).await.unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[tokio::test]
    async fn rejects_path_traversal_refs() {
        let store = LocalStore::new(std::env::temp_dir()).await.unwrap();
        assert!(store.get("../etc/passwd", 0, 1).await.is_err());
        assert!(store.delete(&["../../x".into()]).await.is_err());
    }
}
