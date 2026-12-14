//! Credentials: one root key from the environment, plus app keys created in the console.
//!
//! An app key's secret is `HMAC-SHA256(root secret, access key)`, so the DB holds only
//! access key IDs: a leaked DB reveals no secret, and deleting the row revokes the key.
//! Changing the root secret therefore changes every app secret too.

use std::sync::Arc;

use hmac::{Hmac, KeyInit, Mac};
use s3s::access::{S3Access, S3AccessContext};
use s3s::auth::{S3Auth, SecretKey};
use s3s::dto::{CopyObjectInput, CopySource};
use s3s::path::S3Path;
use s3s::{S3Request, S3Result, s3_error};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tracing::warn;

use crate::meta::Meta;

pub struct KeyAuth {
    root_access: String,
    root_secret: String,
    meta: Arc<Meta>,
}

/// Keeps app secrets distinct from any other use of the root secret.
const DOMAIN: &[u8] = b"mys3tele/access-key/";

fn eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

impl KeyAuth {
    pub fn new(
        root_access: String,
        root_secret: String,
        meta: Arc<Meta>,
    ) -> Result<Self, &'static str> {
        // SigV4 security rests on the secret: refuse ones short enough to guess.
        if root_secret.len() < 16 {
            return Err("MYS3_SECRET_KEY must be at least 16 characters");
        }
        Ok(Self {
            root_access,
            root_secret,
            meta,
        })
    }

    pub fn secret_for(&self, access_key: &str) -> String {
        let mut mac = <Hmac<Sha256>>::new_from_slice(self.root_secret.as_bytes())
            .expect("HMAC takes any key length");
        mac.update(DOMAIN);
        mac.update(access_key.as_bytes());
        mac.finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Console login: only the root key may administer.
    pub fn is_root(&self, access_key: &str, secret: &str) -> bool {
        eq(access_key, &self.root_access) & eq(secret, &self.root_secret)
    }

    /// A fresh access key ID: `MYS3` + 16 random hex digits.
    pub fn new_access_key() -> String {
        let id = uuid::Uuid::new_v4()
            .simple()
            .to_string()
            .to_ascii_uppercase();
        format!("MYS3{}", &id[..16])
    }

    /// The root key and unrestricted app keys may use any bucket; restricted keys only theirs.
    pub async fn allows(&self, access_key: &str, bucket: &str) -> S3Result<()> {
        if eq(access_key, &self.root_access) {
            return Ok(());
        }
        match self.meta.key_allows(access_key, bucket).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(s3_error!(AccessDenied, "this access key may not use this bucket")),
            Err(e) => {
                warn!("bucket permission lookup failed: {e}");
                Err(s3_error!(InternalError))
            }
        }
    }
}

/// Hands one `KeyAuth` to s3s as both signature check and access check (s3s owns each).
pub struct Shared(pub Arc<KeyAuth>);

#[async_trait::async_trait]
impl S3Auth for Shared {
    async fn get_secret_key(&self, access_key: &str) -> S3Result<SecretKey> {
        self.0.get_secret_key(access_key).await
    }
}

#[async_trait::async_trait]
impl S3Access for Shared {
    async fn check(&self, cx: &mut S3AccessContext<'_>) -> S3Result<()> {
        let Some(creds) = cx.credentials() else {
            return Err(s3_error!(AccessDenied, "Signature is required"));
        };
        match cx.s3_path() {
            // ListBuckets: the gateway filters the result per key.
            S3Path::Root => Ok(()),
            S3Path::Bucket { bucket } | S3Path::Object { bucket, .. } => {
                self.0.allows(&creds.access_key, bucket).await
            }
        }
    }

    /// The copy source is a second bucket that the path does not show.
    async fn copy_object(&self, req: &mut S3Request<CopyObjectInput>) -> S3Result<()> {
        let (Some(creds), CopySource::Bucket { bucket, .. }) =
            (&req.credentials, &req.input.copy_source)
        else {
            return Ok(());
        };
        self.0.allows(&creds.access_key, bucket).await
    }
}

#[async_trait::async_trait]
impl S3Auth for KeyAuth {
    async fn get_secret_key(&self, access_key: &str) -> S3Result<SecretKey> {
        if eq(access_key, &self.root_access) {
            return Ok(SecretKey::from(self.root_secret.as_str()));
        }
        match self.meta.key_exists(access_key).await {
            Ok(true) => Ok(SecretKey::from(self.secret_for(access_key))),
            Ok(false) => Err(s3_error!(InvalidAccessKeyId)),
            Err(e) => {
                warn!("access key lookup failed: {e}");
                Err(s3_error!(InternalError))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn auth() -> KeyAuth {
        let meta = Arc::new(Meta::open(":memory:").await.unwrap());
        KeyAuth::new("root".into(), "root-secret-123456".into(), meta).unwrap()
    }

    #[tokio::test]
    async fn app_keys_resolve_only_while_they_exist() {
        let auth = auth().await;
        let key = KeyAuth::new_access_key();
        assert!(auth.get_secret_key(&key).await.is_err());
        auth.meta.create_key(&key, "app", &[]).await.unwrap();
        assert_eq!(
            auth.get_secret_key(&key).await.unwrap().expose(),
            auth.secret_for(&key)
        );
        auth.meta.delete_key(&key).await.unwrap();
        assert!(auth.get_secret_key(&key).await.is_err());
        assert_eq!(
            auth.get_secret_key("root").await.unwrap().expose(),
            "root-secret-123456"
        );
    }

    #[tokio::test]
    async fn restricted_keys_stay_in_their_buckets() {
        let auth = auth().await;
        auth.meta.create_key("ONE", "one", &["pics".into()]).await.unwrap();
        auth.meta.create_key("ALL", "all", &[]).await.unwrap();
        assert!(auth.allows("ONE", "pics").await.is_ok());
        assert!(auth.allows("ONE", "docs").await.is_err());
        assert!(auth.allows("ALL", "docs").await.is_ok());
        assert!(auth.allows("root", "docs").await.is_ok());
    }

    #[tokio::test]
    async fn secrets_differ_per_key_and_root() {
        let a = auth().await;
        let b = KeyAuth::new(
            "root".into(),
            "other-secret-123456".into(),
            Arc::clone(&a.meta),
        )
        .unwrap();
        assert_eq!(a.secret_for("K1").len(), 64);
        assert_ne!(a.secret_for("K1"), a.secret_for("K2"));
        assert_ne!(a.secret_for("K1"), b.secret_for("K1"));
        assert!(a.is_root("root", "root-secret-123456"));
        assert!(!a.is_root("root", "root-secret-12345"));
        assert!(!a.is_root("K1", &a.secret_for("K1")));
        assert!(KeyAuth::new("r".into(), "short".into(), Arc::clone(&a.meta)).is_err());
    }
}
