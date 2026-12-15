//! Blobs as files in any rclone remote (Google Drive, S3, Dropbox, OneDrive, SFTP, ...), via the
//! `rclone` program. A blob is the file `<folder>/<uuid>`; blob ref = the uuid.
//!
//! The remotes, credentials included, live in one rclone config file encrypted with a password
//! derived from the master key, so the file alone gives nothing away. rclone runs as a child
//! process with arguments passed directly (no shell), and never prompts.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use futures::{StreamExt, TryStreamExt, stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio_util::io::{ReaderStream, StreamReader};
use uuid::Uuid;

use super::{BlobStore, ByteStream};

const POINTER: &str = "pointer";

/// An rclone command against `config`, unlocked with `password`.
pub fn rclone(config: &Path, password: &str) -> Command {
    let mut cmd = Command::new("rclone");
    cmd.arg("--config").arg(config).args(["--ask-password=false", "--log-level", "ERROR"]);
    cmd.env("RCLONE_CONFIG_PASS", password).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.kill_on_drop(true);
    cmd
}

fn failed(stderr: &[u8]) -> io::Error {
    let text = String::from_utf8_lossy(stderr);
    io::Error::other(format!("rclone: {}", text.trim().lines().last().unwrap_or("failed")))
}

/// Runs `cmd` to the end; stdout on success.
pub async fn run(cmd: &mut Command) -> io::Result<Vec<u8>> {
    let out = cmd.output().await?;
    if out.status.success() { Ok(out.stdout) } else { Err(failed(&out.stderr)) }
}

fn blob_name(blob: &str) -> io::Result<String> {
    Uuid::try_parse(blob)
        .map(|id| id.hyphenated().to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad blob ref"))
}

pub struct RcloneStore {
    config: PathBuf,
    password: String,
    /// `remote:` or `remote:folder`.
    target: String,
    label: String,
}

impl RcloneStore {
    pub fn new(config: PathBuf, password: String, remote: &str, folder: &str, label: String) -> Self {
        // A leading '/' is meaningful (an absolute path on local or SFTP remotes): keep it.
        let target = format!("{remote}:{}", folder.trim_end_matches('/'));
        Self { config, password, target, label }
    }

    fn cmd(&self) -> Command {
        rclone(&self.config, &self.password)
    }

    fn file(&self, name: &str) -> String {
        if self.target.ends_with(':') { format!("{}{name}", self.target) } else { format!("{}/{name}", self.target) }
    }

    /// Streams `data` (exactly `size` bytes) into the file `name`.
    async fn write(&self, name: &str, data: ByteStream, size: u64) -> io::Result<()> {
        let mut child = self.cmd().arg("rcat").arg("--size").arg(size.to_string()).arg(self.file(name)).stdin(Stdio::piped()).spawn()?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let copied = tokio::io::copy(&mut StreamReader::new(data), &mut stdin).await;
        drop(stdin);
        let out = child.wait_with_output().await?;
        if copied? != size {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "body length differs from declared size"));
        }
        if out.status.success() { Ok(()) } else { Err(failed(&out.stderr)) }
    }

    /// Creates the folder, so an empty remote passes `connection`.
    pub async fn prepare(&self) -> io::Result<()> {
        run(self.cmd().arg("mkdir").arg(&self.target)).await.map(drop)
    }
}

#[async_trait::async_trait]
impl BlobStore for RcloneStore {
    async fn put(&self, data: ByteStream, size: u64) -> io::Result<String> {
        let id = Uuid::new_v4().hyphenated().to_string();
        self.write(&id, data, size).await?;
        Ok(id)
    }

    async fn get(&self, blob: &str, offset: u64, len: u64) -> io::Result<ByteStream> {
        let mut child = self
            .cmd()
            .args(["cat", "--offset", &offset.to_string(), "--count", &len.to_string()])
            .arg(self.file(&blob_name(blob)?))
            .spawn()?;
        let stdout = child.stdout.take().expect("piped stdout");
        let mut stderr = child.stderr.take().expect("piped stderr");
        // rclone only reports a failure (e.g. a missing file) through its exit status.
        let done = stream::once(async move {
            let mut text = Vec::new();
            stderr.read_to_end(&mut text).await?;
            if child.wait().await?.success() { Ok(None) } else { Err(failed(&text)) }
        });
        Ok(ReaderStream::new(stdout).map_ok(Some).chain(done).try_filter_map(|b| async move { Ok(b) }).boxed())
    }

    async fn delete(&self, blobs: &[String]) -> io::Result<()> {
        if blobs.is_empty() {
            return Ok(()); // an empty list must never reach `rclone delete`
        }
        let names = blobs.iter().map(|b| blob_name(b)).collect::<io::Result<Vec<_>>>()?;
        // Only the listed files go; missing ones are skipped, so a repeated delete is fine.
        let mut child = self.cmd().args(["delete", "--files-from-raw", "-", "--max-depth", "1"]).arg(&self.target).stdin(Stdio::piped()).spawn()?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(names.join("\n").as_bytes()).await?;
        drop(stdin);
        let out = child.wait_with_output().await?;
        if out.status.success() { Ok(()) } else { Err(failed(&out.stderr)) }
    }

    async fn pointer(&self) -> io::Result<Option<String>> {
        let out = self.cmd().arg("cat").arg(self.file(POINTER)).output().await?;
        match out.status.code() {
            Some(0) => String::from_utf8(out.stdout).map(Some).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pointer is not UTF-8")),
            Some(3 | 4) => Ok(None), // directory or file not found
            _ => Err(failed(&out.stderr)),
        }
    }

    async fn set_pointer(&self, text: &str) -> io::Result<()> {
        let body = bytes::Bytes::from(text.to_owned());
        self.write(POINTER, stream::once(async move { Ok(body) }).boxed(), text.len() as u64).await
    }

    async fn connection(&self) -> Option<io::Result<String>> {
        Some(run(self.cmd().args(["lsf", "--max-depth", "1", "--files-only"]).arg(&self.target)).await.map(|_| self.label.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs against rclone's own `local` remote type when rclone is installed.
    async fn store() -> Option<(RcloneStore, PathBuf)> {
        if std::process::Command::new("rclone").arg("version").output().is_err() {
            eprintln!("rclone not installed; skipping");
            return None;
        }
        let dir = std::env::temp_dir().join(format!("mys3tele-rclone-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("rclone.conf");
        let password = "test-password".to_owned();
        run(rclone(&config, &password).args(["config", "create", "t", "local", "--non-interactive"])).await.unwrap();
        let store = RcloneStore::new(config, password, "t", dir.join("data").to_str().unwrap(), "test".into());
        store.prepare().await.unwrap();
        Some((store, dir.join("data")))
    }

    fn body(text: &'static str) -> ByteStream {
        stream::once(async move { Ok(bytes::Bytes::from_static(text.as_bytes())) }).boxed()
    }

    async fn read(store: &RcloneStore, blob: &str, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        let parts: Vec<bytes::Bytes> = store.get(blob, offset, len).await?.try_collect().await?;
        Ok(parts.concat())
    }

    #[tokio::test]
    async fn blobs_round_trip_and_deletes_touch_only_listed_files() {
        let Some((store, data)) = store().await else { return };
        assert_eq!(store.connection().await.unwrap().unwrap(), "test");
        let a = store.put(body("hello world"), 11).await.unwrap();
        let b = store.put(body("second"), 6).await.unwrap();
        assert_eq!(read(&store, &a, 6, 5).await.unwrap(), b"world");
        assert!(store.put(body("short"), 9).await.is_err(), "declared size must match");

        assert_eq!(store.pointer().await.unwrap(), None);
        store.set_pointer("list v1").await.unwrap();
        assert_eq!(store.pointer().await.unwrap().as_deref(), Some("list v1"));

        store.delete(std::slice::from_ref(&a)).await.unwrap();
        store.delete(std::slice::from_ref(&a)).await.unwrap(); // already gone: fine
        store.delete(&[]).await.unwrap();
        assert!(read(&store, &a, 0, 1).await.is_err(), "deleted blob is unreadable");
        assert_eq!(read(&store, &b, 0, 6).await.unwrap(), b"second", "others survive");
        assert!(data.join(POINTER).exists());

        for bad in ["../x", "pointer", ""] {
            assert!(store.delete(&[bad.to_owned()]).await.is_err(), "{bad}");
            assert!(store.get(bad, 0, 1).await.is_err(), "{bad}");
        }
    }
}
