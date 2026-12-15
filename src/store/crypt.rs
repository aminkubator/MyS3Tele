//! Encryption at rest for any backend: blobs are sealed before they leave this process.
//!
//! Each blob gets a random 32-byte salt and its own key, `HMAC-SHA256(master, DOMAIN || salt)`.
//! The plaintext is cut into 64 KiB chunks, each sealed with ChaCha20-Poly1305 under that
//! key: nonce = chunk index, associated data = "is last chunk". So chunks cannot be
//! reordered, dropped or cut off without failing authentication, and a range read only
//! fetches and opens the chunks it needs.
//!
//! Ref format: `enc1:<salt hex>:<plaintext size>:<inner ref>`. Refs without the prefix
//! were stored before encryption was enabled and are read as plaintext.

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use futures::{StreamExt, stream};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::io::AsyncReadExt;
use tokio_util::io::StreamReader;

use super::{BlobStore, ByteStream};
use crate::meta::Meta;

const PREFIX: &str = "enc1:";
const CHUNK: u64 = 64 * 1024;
const TAG: u64 = 16;
const KEY_DOMAIN: &[u8] = b"mys3tele/blob-key/v1";
const CHECK_DOMAIN: &[u8] = b"mys3tele/key-check/v1";
/// Settings row holding a fingerprint of the master key the DB's blobs were sealed with.
const KEY_CHECK: &str = "encryption_key_check";

/// The 32-byte master key every blob key (and other derived secret) comes from.
// shortcut: the master key stays in plain process memory (no zeroize/mlock); fine unless the host itself is hostile.
#[derive(Clone)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    /// `b64`: 32 random bytes, base64 (e.g. `openssl rand -base64 32`).
    pub fn parse(b64: &str) -> Result<Self, String> {
        let key = base64_simd::STANDARD.decode_to_vec(b64.trim()).map_err(|_| "the encryption key is not base64")?;
        Ok(Self(key.try_into().map_err(|_| "the encryption key must decode to exactly 32 bytes")?))
    }

    /// The form `parse` reads.
    pub fn encode(&self) -> String {
        base64_simd::STANDARD.encode_to_string(self.0)
    }

    fn mac(&self, domain: &[u8], data: &[u8]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256>>::new_from_slice(&self.0).expect("HMAC takes any key length");
        mac.update(domain);
        mac.update(data);
        mac.finalize().into_bytes().into()
    }

    /// A secret for another purpose (e.g. a config file password), independent of blob keys.
    pub fn derive(&self, domain: &[u8]) -> String {
        hex(&self.mac(domain, b""))
    }

    /// Identifies the master key without revealing it.
    fn key_check(&self) -> String {
        self.derive(CHECK_DOMAIN)
    }

    /// Refuses a key other than the one this DB's blobs were sealed with; remembers the first one.
    pub async fn bind(&self, meta: &Meta) -> Result<(), String> {
        match meta.setting(KEY_CHECK).await.map_err(|e| e.to_string())? {
            Some(check) if check != self.key_check() => Err("the encryption key differs from the key this metadata DB was written with".into()),
            Some(_) => Ok(()),
            None => meta.set_setting(KEY_CHECK, &self.key_check()).await.map_err(|e| e.to_string()),
        }
    }
}

pub struct EncryptedStore {
    inner: Arc<dyn BlobStore>,
    master: MasterKey,
}

fn chunks(size: u64) -> u64 {
    size.div_ceil(CHUNK).max(1)
}

fn plain_len(size: u64, i: u64) -> u64 {
    (size - i * CHUNK).min(CHUNK)
}

fn sealed_len(size: u64, i: u64) -> u64 {
    plain_len(size, i) + TAG
}

fn nonce(i: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&i.to_be_bytes());
    Nonce::from(n)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn bad_ref() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "bad encrypted blob ref")
}

/// `(salt, plaintext size, inner ref)` from an `enc1:` ref body.
fn parse(rest: &str) -> io::Result<([u8; 32], u64, &str)> {
    let mut parts = rest.splitn(3, ':');
    let (Some(salt_hex), Some(size), Some(inner)) = (parts.next(), parts.next(), parts.next()) else { return Err(bad_ref()) };
    if salt_hex.len() != 64 || !salt_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad_ref());
    }
    let mut salt = [0u8; 32];
    for (i, byte) in salt.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&salt_hex[2 * i..2 * i + 2], 16).map_err(|_| bad_ref())?;
    }
    Ok((salt, size.parse().map_err(|_| bad_ref())?, inner))
}

impl EncryptedStore {
    pub fn new(inner: Arc<dyn BlobStore>, master: MasterKey) -> Self {
        Self { inner, master }
    }

    fn cipher(&self, salt: &[u8; 32]) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(&self.master.mac(KEY_DOMAIN, salt).into())
    }
}

/// Wraps `store` in encryption as configured, refusing setups that would lose or leak data:
/// a key that differs from the one the DB was written with, a DB with encrypted blobs but no
/// key, or no key at all when `required` (the Telegram backend unless explicitly opted out).
pub async fn configure(
    store: Arc<dyn BlobStore>,
    meta: &Meta,
    key: Option<&str>,
    required: bool,
) -> Result<(Arc<dyn BlobStore>, bool), String> {
    let Some(key) = key else {
        return match (meta.setting(KEY_CHECK).await.map_err(|e| e.to_string())?, required) {
            (Some(_), _) => Err("this metadata DB holds encrypted blobs: set MYS3_ENCRYPTION_KEY or the key file".into()),
            (None, true) => Err("the telegram backend needs an encryption key (or MYS3_ENCRYPTION=off to store plaintext)".into()),
            (None, false) => Ok((store, false)),
        };
    };
    let master = MasterKey::parse(key)?;
    master.bind(meta).await?;
    Ok((Arc::new(EncryptedStore::new(store, master)), true))
}

#[async_trait::async_trait]
impl BlobStore for EncryptedStore {
    async fn put(&self, data: ByteStream, size: u64) -> io::Result<String> {
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(io::Error::other)?;
        let (cipher, n) = (self.cipher(&salt), chunks(size));
        let sealed = stream::try_unfold((StreamReader::new(data), cipher, 0), move |(mut reader, cipher, i)| async move {
            if i == n {
                // Sealing stops at `size`: anything after it would be silently dropped.
                if reader.read(&mut [0u8; 1]).await? != 0 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "body longer than declared size"));
                }
                return Ok(None);
            }
            let mut buf = vec![0; plain_len(size, i) as usize];
            reader.read_exact(&mut buf).await?;
            let last = [u8::from(i + 1 == n)];
            let sealed = cipher.encrypt(&nonce(i), Payload { msg: &buf, aad: &last }).map_err(|_| io::Error::other("seal failed"))?;
            Ok(Some((Bytes::from(sealed), (reader, cipher, i + 1))))
        });
        let inner = self.inner.put(sealed.boxed(), size + n * TAG).await?;
        Ok(format!("{PREFIX}{}:{size}:{inner}", hex(&salt)))
    }

    async fn get(&self, blob: &str, offset: u64, len: u64) -> io::Result<ByteStream> {
        let Some(rest) = blob.strip_prefix(PREFIX) else { return self.inner.get(blob, offset, len).await };
        let (salt, size, inner) = parse(rest)?;
        if offset.checked_add(len).is_none_or(|end| end > size) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "range outside blob"));
        }
        if len == 0 {
            return Ok(stream::empty().boxed());
        }
        let (first, last) = (offset / CHUNK, (offset + len - 1) / CHUNK);
        let fetch = (first..=last).map(|i| sealed_len(size, i)).sum();
        let source = self.inner.get(inner, first * (CHUNK + TAG), fetch).await?;
        let (cipher, n) = (self.cipher(&salt), chunks(size));
        let opened = stream::try_unfold((StreamReader::new(source), cipher, first), move |(mut reader, cipher, i)| async move {
            if i > last {
                return Ok(None);
            }
            let mut buf = vec![0; sealed_len(size, i) as usize];
            reader.read_exact(&mut buf).await?;
            let is_last = [u8::from(i + 1 == n)];
            let plain = cipher
                .decrypt(&nonce(i), Payload { msg: &buf, aad: &is_last })
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "encrypted blob failed authentication"))?;
            let start = if i == first { (offset - i * CHUNK) as usize } else { 0 };
            let end = if i == last { (offset + len - i * CHUNK) as usize } else { plain.len() };
            Ok(Some((Bytes::from(plain).slice(start..end), (reader, cipher, i + 1))))
        });
        Ok(opened.boxed())
    }

    async fn delete(&self, blobs: &[String]) -> io::Result<()> {
        let inner = blobs
            .iter()
            .map(|b| match b.strip_prefix(PREFIX) {
                Some(rest) => parse(rest).map(|(_, _, inner)| inner.to_owned()),
                None => Ok(b.clone()),
            })
            .collect::<io::Result<Vec<_>>>()?;
        self.inner.delete(&inner).await
    }

    async fn connection(&self) -> Option<io::Result<String>> {
        self.inner.connection().await
    }

    /// The pointer only names blobs (salts and sizes are not secret), so it stays plaintext.
    async fn pointer(&self) -> io::Result<Option<String>> {
        self.inner.pointer().await
    }

    async fn set_pointer(&self, text: &str) -> io::Result<()> {
        self.inner.set_pointer(text).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::local::LocalStore;
    use futures::TryStreamExt;

    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="; // bytes 0..32
    const OTHER: &str = "HwECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    async fn local() -> (Arc<dyn BlobStore>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("mys3tele-crypt-{}", uuid::Uuid::new_v4()));
        (Arc::new(LocalStore::new(&dir).await.unwrap()), dir)
    }

    fn body(data: &[u8], piece: usize) -> ByteStream {
        let parts: Vec<io::Result<Bytes>> = data.chunks(piece.max(1)).map(|c| Ok(Bytes::copy_from_slice(c))).collect();
        stream::iter(parts).boxed()
    }

    async fn read(store: &dyn BlobStore, blob: &str, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        let parts: Vec<Bytes> = store.get(blob, offset, len).await?.try_collect().await?;
        Ok(parts.concat())
    }

    #[tokio::test]
    async fn round_trips_and_ranges_across_chunks() {
        let (inner, dir) = local().await;
        let store = EncryptedStore::new(inner, MasterKey::parse(KEY).unwrap());
        let c = CHUNK as usize;
        for size in [0, 1, c - 1, c, c + 1, 3 * c + 5] {
            let data: Vec<u8> = (0..size).map(|i| (i * 7 % 251) as u8).collect();
            let blob = store.put(body(&data, 1000), size as u64).await.unwrap();
            assert_eq!(read(&store, &blob, 0, size as u64).await.unwrap(), data, "size {size}");
            for (off, len) in [(0, 1), (c - 1, 2), (c, c), (1, 2 * c), (size.saturating_sub(3), 3)] {
                if off + len <= size {
                    assert_eq!(read(&store, &blob, off as u64, len as u64).await.unwrap(), &data[off..off + len]);
                }
            }
            assert!(store.get(&blob, size as u64, 1).await.is_err());
        }
        // Nothing readable on disk.
        for entry in std::fs::read_dir(&dir).unwrap() {
            let on_disk = std::fs::read(entry.unwrap().path()).unwrap();
            assert!(!on_disk.windows(8).any(|w| w == [0, 7, 14, 21, 28, 35, 42, 49]));
        }
    }

    #[tokio::test]
    async fn tampering_wrong_key_and_bad_lengths_fail() {
        let (inner, dir) = local().await;
        let store = EncryptedStore::new(Arc::clone(&inner), MasterKey::parse(KEY).unwrap());
        let data = vec![42u8; 2 * CHUNK as usize];
        let blob = store.put(body(&data, 4096), data.len() as u64).await.unwrap();

        let other = EncryptedStore::new(Arc::clone(&inner), MasterKey::parse(OTHER).unwrap());
        assert!(read(&other, &blob, 0, 10).await.is_err());

        let file = std::fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
        let mut bytes = std::fs::read(&file).unwrap();
        bytes[CHUNK as usize + 100] ^= 1; // inside the second chunk
        std::fs::write(&file, bytes).unwrap();
        assert!(read(&store, &blob, 0, 10).await.is_ok(), "first chunk is untouched");
        assert!(read(&store, &blob, 0, data.len() as u64).await.is_err());

        assert!(store.put(body(&data, 4096), data.len() as u64 + 1).await.is_err(), "short body");
        assert!(store.put(body(&data, 4096), data.len() as u64 - 1).await.is_err(), "long body");
        assert!(store.get("enc1:zz:1:x", 0, 1).await.is_err());
        let plus_salt = format!("enc1:+f{}:1:x", "0".repeat(62));
        assert!(store.get(&plus_salt, 0, 1).await.is_err());
    }

    #[tokio::test]
    async fn plaintext_refs_pass_through_and_delete_unwraps() {
        let (inner, dir) = local().await;
        let plain = inner.put(body(b"old", 3), 3).await.unwrap();
        let store = EncryptedStore::new(Arc::clone(&inner), MasterKey::parse(KEY).unwrap());
        assert_eq!(read(&store, &plain, 0, 3).await.unwrap(), b"old");
        let sealed = store.put(body(b"new", 3), 3).await.unwrap();
        store.delete(&[plain, sealed]).await.unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn configure_refuses_unsafe_setups() {
        let meta = Meta::open(":memory:").await.unwrap();
        let (inner, _dir) = local().await;
        let wrap = |key, required| configure(Arc::clone(&inner), &meta, key, required);
        assert!(wrap(None, true).await.is_err(), "telegram without a key");
        assert!(!wrap(None, false).await.unwrap().1, "explicit opt-out");
        assert!(wrap(Some("not base64!"), false).await.is_err());
        assert!(wrap(Some(KEY), false).await.unwrap().1);
        assert!(wrap(Some(KEY), false).await.is_ok(), "same key again");
        assert!(wrap(Some(OTHER), false).await.is_err(), "different key");
        assert!(wrap(None, false).await.is_err(), "key dropped after encrypting");
    }
}
