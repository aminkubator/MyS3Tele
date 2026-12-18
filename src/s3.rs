//! S3 operations on top of `Meta` (names, ETags, listings) and `Stores` (bytes).
//! Operations not implemented here answer `NotImplemented` (s3s default).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::{StreamExt, TryStreamExt, stream};
use s3s::checksum::ChecksumHasher;
use s3s::crypto::{Checksum as _, Md5};
use s3s::dto::*;
use s3s::{S3, S3Error, S3Request, S3Response, S3Result, TrailingHeaders, s3_error};
use sync_wrapper::SyncStream;
use tracing::warn;

use crate::meta::{Meta, ObjectMeta, Piece};
use crate::store::plan_reads;
use crate::store::stores::Stores;

struct Page {
    max_keys: i32,
    contents: Vec<Object>,
    common_prefixes: Vec<CommonPrefix>,
    /// Resume point when truncated (V2 NextContinuationToken, V1 NextMarker).
    next: Option<String>,
}

/// Multipart uploads idle longer than this are aborted by `expire_uploads`.
const UPLOAD_MAX_AGE_SECS: i64 = 7 * 24 * 3600;

#[derive(Clone)]
pub struct Gateway {
    pub meta: Arc<Meta>,
    pub stores: Arc<Stores>,
    /// How long freed blobs stay readable, so in-flight GETs and racing copies finish first.
    pub free_delay: Duration,
}

fn internal(e: impl std::fmt::Display) -> S3Error {
    warn!("internal error: {e}");
    s3_error!(InternalError)
}

/// A failed backend write: `503 SlowDown` when the backend is rate-limiting (S3 SDKs retry it).
fn write_failed(e: std::io::Error) -> S3Error {
    warn!("blob upload failed: {e}");
    if e.kind() == std::io::ErrorKind::ResourceBusy {
        return s3_error!(SlowDown, "the storage backend asks to slow down; retry later");
    }
    s3_error!(InternalError, "storage backend write failed")
}

/// User metadata (`x-amz-meta-*`) as stored: a JSON object, `None` when empty. Capped at 2 KiB of
/// names and values, as S3 does, so clients cannot grow the DB through headers.
fn metadata_json(metadata: Option<Metadata>) -> S3Result<Option<String>> {
    let Some(metadata) = metadata.filter(|m| !m.is_empty()) else { return Ok(None) };
    if metadata.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > 2048 {
        return Err(s3_error!(MetadataTooLarge, "user metadata is limited to 2 KiB"));
    }
    serde_json::to_string(&metadata).map(Some).map_err(internal)
}

fn metadata_of(json: Option<String>) -> Option<Metadata> {
    json.and_then(|json| serde_json::from_str(&json).ok())
}

fn hex(md5: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(md5))
}

fn timestamp(secs: i64) -> Timestamp {
    Timestamp::from(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs.max(0) as u64))
}

/// S3 multipart ETag: MD5 over the concatenated binary part MD5s, plus `-<count>`.
fn multipart_etag(part_etags: &[&str]) -> Option<String> {
    let mut md5 = Md5::new();
    for etag in part_etags {
        if etag.len() != 32 || !etag.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        md5.update(&u128::from_str_radix(etag, 16).ok()?.to_be_bytes());
    }
    Some(format!("{}-{}", hex(md5.finalize()), part_etags.len()))
}

type EnableHasher = fn(&mut ChecksumHasher);

/// `(name, field, enable hasher)` for every checksum algorithm S3 defines.
fn checksum_fields(c: &mut Checksum) -> [(&'static str, &mut Option<String>, EnableHasher); 10] {
    [
        ("crc32", &mut c.checksum_crc32, |h| h.crc32 = Some(Default::default())),
        ("crc32c", &mut c.checksum_crc32c, |h| h.crc32c = Some(Default::default())),
        ("crc64nvme", &mut c.checksum_crc64nvme, |h| h.crc64nvme = Some(Default::default())),
        ("md5", &mut c.checksum_md5, |h| h.md5 = Some(Default::default())),
        ("sha1", &mut c.checksum_sha1, |h| h.sha1 = Some(Default::default())),
        ("sha256", &mut c.checksum_sha256, |h| h.sha256 = Some(Default::default())),
        ("sha512", &mut c.checksum_sha512, |h| h.sha512 = Some(Default::default())),
        ("xxhash128", &mut c.checksum_xxhash128, |h| h.xxhash128 = Some(Default::default())),
        ("xxhash3", &mut c.checksum_xxhash3, |h| h.xxhash3 = Some(Default::default())),
        ("xxhash64", &mut c.checksum_xxhash64, |h| h.xxhash64 = Some(Default::default())),
    ]
}

/// What the client claims the body hashes to. Values may also arrive later as
/// aws-chunked trailers: s3s verifies the trailer signature but not the digests.
struct Integrity {
    expected: Checksum,
    algorithm: Option<String>,
    content_md5: Option<String>,
}

/// Works for both `PutObjectInput` and `UploadPartInput`, which share these fields.
macro_rules! integrity_of {
    ($input:expr) => {
        Integrity {
            expected: Checksum {
                checksum_crc32: $input.checksum_crc32.take(),
                checksum_crc32c: $input.checksum_crc32c.take(),
                checksum_crc64nvme: $input.checksum_crc64nvme.take(),
                checksum_md5: $input.checksum_md5.take(),
                checksum_sha1: $input.checksum_sha1.take(),
                checksum_sha256: $input.checksum_sha256.take(),
                checksum_sha512: $input.checksum_sha512.take(),
                checksum_xxhash128: $input.checksum_xxhash128.take(),
                checksum_xxhash3: $input.checksum_xxhash3.take(),
                checksum_xxhash64: $input.checksum_xxhash64.take(),
                checksum_type: None,
            },
            algorithm: $input.checksum_algorithm.take().map(|a| a.as_str().to_ascii_lowercase()),
            content_md5: $input.content_md5.take(),
        }
    };
}

impl Gateway {
    /// Deletes blobs queued for deletion at least `free_delay` ago (so in-flight GETs and racing
    /// copies finish first). The queue lives in the DB, so a restart or a failed delete only
    /// postpones the delete to the next sweep.
    pub async fn collect_garbage(&self) {
        let cutoff = crate::meta::now() - self.free_delay.as_secs() as i64;
        loop {
            let due = match self.meta.due_garbage(cutoff, 100).await {
                Ok(due) if due.is_empty() => return,
                Ok(due) => due,
                Err(e) => return warn!("could not read the deletion queue: {e}"),
            };
            let failed = match self.stores.delete(&due).await {
                Ok(()) => Vec::new(),
                Err((failed, e)) => {
                    warn!(blobs = failed.len(), "could not delete unreferenced blobs, will retry: {e}");
                    failed
                }
            };
            let deleted: Vec<String> = due.into_iter().filter(|b| !failed.contains(b)).collect();
            if let Err(e) = self.meta.forget_garbage(&deleted).await {
                return warn!("could not update the deletion queue: {e}");
            }
            if !failed.is_empty() {
                // To the back of the queue, so a backend that is down does not block the rest.
                if let Err(e) = self.meta.postpone_garbage(&failed).await {
                    warn!("could not update the deletion queue: {e}");
                }
                return; // next tick
            }
        }
    }

    /// Deletes a blob that was stored but never recorded, so nothing else can know its ref.
    async fn drop_unrecorded(&self, blob: String) {
        if let Err((_, e)) = self.stores.delete(std::slice::from_ref(&blob)).await {
            warn!(%blob, "could not delete unrecorded blob: {e}");
        }
    }

    /// Aborts multipart uploads older than `UPLOAD_MAX_AGE_SECS` (clients that crashed mid-upload).
    pub async fn expire_uploads(&self) {
        let cutoff = crate::meta::now() - UPLOAD_MAX_AGE_SECS;
        let stale = match self.meta.stale_uploads(cutoff).await {
            Ok(ids) => ids,
            Err(e) => return warn!("could not list stale uploads: {e}"),
        };
        for id in stale {
            if let Err(e) = self.meta.abort_upload(&id).await {
                warn!(%id, "could not expire upload: {e}");
            }
        }
    }

    /// Records a freshly stored piece in the DB; if that fails, the piece is deleted instead of leaking.
    async fn commit<T>(&self, piece: &Piece, write: impl Future<Output = crate::meta::Result<T>>) -> S3Result<T> {
        match write.await {
            Ok(v) => Ok(v),
            Err(e) => {
                self.drop_unrecorded(piece.blob.clone()).await;
                Err(internal(e))
            }
        }
    }

    async fn require_bucket(&self, bucket: &str) -> S3Result<()> {
        if !self.meta.bucket_exists(bucket).await.map_err(internal)? {
            return Err(s3_error!(NoSuchBucket));
        }
        Ok(())
    }

    /// Fails unless the pending upload exists and belongs to this bucket and key.
    async fn upload(&self, id: &str, bucket: &str, key: &str) -> S3Result<()> {
        self.meta.upload(id, bucket, key).await.map_err(internal)?.ok_or_else(|| s3_error!(NoSuchUpload))?;
        Ok(())
    }

    async fn object(&self, bucket: &str, key: &str) -> S3Result<ObjectMeta> {
        self.meta.object(bucket, key).await.map_err(internal)?.ok_or_else(|| s3_error!(NoSuchKey))
    }

    /// Shared by ListObjects V1 and V2. Returns the effective max-keys and one page.
    async fn list(
        &self,
        bucket: &str,
        prefix: &str,
        delimiter: Option<&str>,
        after: Option<&str>,
        max_keys: Option<i32>,
    ) -> S3Result<Page> {
        self.require_bucket(bucket).await?;
        let max_keys = max_keys.unwrap_or(1000).clamp(0, 1000);
        let listing = self.meta.list(bucket, prefix, delimiter, after, max_keys as usize).await.map_err(internal)?;
        let contents = listing
            .objects
            .into_iter()
            .map(|o| Object {
                key: Some(o.key),
                size: Some(o.size as i64),
                e_tag: Some(ETag::Strong(o.etag)),
                last_modified: Some(timestamp(o.modified)),
                storage_class: Some(ObjectStorageClass::from_static(ObjectStorageClass::STANDARD)),
                ..Default::default()
            })
            .collect();
        let common_prefixes = listing.prefixes.into_iter().map(|p| CommonPrefix { prefix: Some(p) }).collect();
        Ok(Page { max_keys, contents, common_prefixes, next: listing.next })
    }

    /// Streams the body into the backend of `bucket`'s connection while hashing it, then checks
    /// every digest the client sent. Returns the stored piece and its hex MD5.
    async fn ingest(
        &self,
        bucket: &str,
        body: Option<StreamingBlob>,
        content_length: Option<i64>,
        mut integrity: Integrity,
        trailers: Option<TrailingHeaders>,
    ) -> S3Result<(Piece, String)> {
        let body = body.ok_or_else(|| s3_error!(IncompleteBody))?;
        let size = content_length
            .and_then(|n| u64::try_from(n).ok())
            .ok_or_else(|| s3_error!(MissingContentLength))?;

        let mut hasher = ChecksumHasher::default();
        for (_, value, enable) in checksum_fields(&mut integrity.expected) {
            if value.is_some() {
                enable(&mut hasher);
            }
        }
        if let Some(alg) = &integrity.algorithm {
            let (_, _, enable) = checksum_fields(&mut integrity.expected)
                .into_iter()
                .find(|(name, ..)| name == alg)
                .ok_or_else(|| s3_error!(NotImplemented, "unsupported checksum algorithm"))?;
            enable(&mut hasher);
        }

        let state = Arc::new(Mutex::new((Md5::new(), hasher)));
        let tap = Arc::clone(&state);
        let data = body
            .inspect_ok(move |bytes| {
                let mut s = tap.lock().expect("hasher lock");
                s.0.update(bytes);
                s.1.update(bytes);
            })
            .map_err(std::io::Error::other)
            .boxed();
        let conn = self.meta.bucket_connection(bucket).await.map_err(internal)?;
        let blob = self.stores.put(conn, data, size).await.map_err(write_failed)?;

        let (md5, hasher) = std::mem::replace(&mut *state.lock().expect("hasher lock"), (Md5::new(), ChecksumHasher::default()));
        let md5 = md5.finalize();
        let mut actual = hasher.finalize();
        if let Some(headers) = trailers.and_then(|t| t.take()) {
            for (name, value, _) in checksum_fields(&mut integrity.expected) {
                if let Some(v) = headers.get(format!("x-amz-checksum-{name}")) {
                    *value = Some(v.to_str().map_err(|_| s3_error!(InvalidArgument))?.to_owned());
                }
            }
        }
        let md5_ok = integrity
            .content_md5
            .as_deref()
            .is_none_or(|b64| base64_simd::STANDARD.decode_to_vec(b64).is_ok_and(|d| d == md5));
        let sums_ok = checksum_fields(&mut integrity.expected)
            .into_iter()
            .zip(checksum_fields(&mut actual))
            .all(|((_, want, _), (_, got, _))| want.is_none() || *want == *got);
        if !(md5_ok && sums_ok) {
            self.drop_unrecorded(blob).await;
            return Err(s3_error!(BadDigest));
        }
        Ok((Piece { blob, size }, hex(md5)))
    }
}

#[async_trait::async_trait]
impl S3 for Gateway {
    async fn create_bucket(&self, req: S3Request<CreateBucketInput>) -> S3Result<S3Response<CreateBucketOutput>> {
        // S3 clients cannot pick a connection: new buckets go to the default backend.
        let conn = self.stores.fallback().ok_or_else(|| s3_error!(InvalidRequest, "no storage backend is configured; add a connection in the console"))?;
        if !self.meta.create_bucket(&req.input.bucket, conn).await.map_err(internal)? {
            return Err(s3_error!(BucketAlreadyOwnedByYou));
        }
        Ok(S3Response::new(CreateBucketOutput::default()))
    }

    async fn delete_bucket(&self, req: S3Request<DeleteBucketInput>) -> S3Result<S3Response<DeleteBucketOutput>> {
        self.require_bucket(&req.input.bucket).await?;
        if !self.meta.delete_bucket(&req.input.bucket).await.map_err(internal)? {
            return Err(s3_error!(BucketNotEmpty));
        }
        Ok(S3Response::new(DeleteBucketOutput::default()))
    }

    async fn head_bucket(&self, req: S3Request<HeadBucketInput>) -> S3Result<S3Response<HeadBucketOutput>> {
        self.require_bucket(&req.input.bucket).await?;
        Ok(S3Response::new(HeadBucketOutput::default()))
    }

    async fn list_buckets(&self, req: S3Request<ListBucketsInput>) -> S3Result<S3Response<ListBucketsOutput>> {
        let mut buckets = self.meta.list_buckets().await.map_err(internal)?;
        // A key limited to some buckets must not learn the names of the others.
        if let Some(creds) = &req.credentials {
            let allowed = self.meta.key_buckets(&creds.access_key).await.map_err(internal)?;
            if !allowed.is_empty() {
                buckets.retain(|(name, ..)| allowed.contains(name));
            }
        }
        let buckets = buckets
            .into_iter()
            .map(|(name, created, _)| Bucket { name: Some(name), creation_date: Some(timestamp(created)), ..Default::default() })
            .collect();
        Ok(S3Response::new(ListBucketsOutput { buckets: Some(buckets), ..Default::default() }))
    }

    async fn put_object(&self, req: S3Request<PutObjectInput>) -> S3Result<S3Response<PutObjectOutput>> {
        let mut input = req.input;
        self.require_bucket(&input.bucket).await?;
        let metadata = metadata_json(input.metadata.take())?;
        let integrity = integrity_of!(input);
        let (piece, etag) = self.ingest(&input.bucket, input.body.take(), input.content_length, integrity, req.trailing_headers).await?;
        let write = self.meta.put_object(
            &input.bucket,
            &input.key,
            &etag,
            input.content_type.as_deref(),
            metadata.as_deref(),
            std::slice::from_ref(&piece),
            None,
        );
        self.commit(&piece, write).await?;
        Ok(S3Response::new(PutObjectOutput { e_tag: Some(ETag::Strong(etag)), ..Default::default() }))
    }

    async fn get_object(&self, req: S3Request<GetObjectInput>) -> S3Result<S3Response<GetObjectOutput>> {
        let input = req.input;
        let obj = self.object(&input.bucket, &input.key).await?;
        let (range, content_range) = match input.range {
            None => (0..obj.size, None),
            Some(r) => {
                let r = r.check(obj.size).map_err(|_| s3_error!(InvalidRange))?;
                let content_range = format!("bytes {}-{}/{}", r.start, r.end - 1, obj.size);
                (r, Some(content_range))
            }
        };
        let sizes: Vec<u64> = obj.pieces.iter().map(|p| p.size).collect();
        let store = Arc::clone(&self.stores);
        let reads = plan_reads(&sizes, range.clone()).into_iter().map(move |(i, off, len)| (obj.pieces[i].blob.clone(), off, len));
        // Pieces are opened one after another, only when the previous one is drained.
        let body = stream::iter(reads)
            .then(move |(blob, off, len)| {
                let store = Arc::clone(&store);
                async move { store.get(&blob, off, len).await }
            })
            .try_flatten();
        Ok(S3Response::new(GetObjectOutput {
            body: Some(StreamingBlob::wrap(SyncStream::new(body))),
            content_length: Some((range.end - range.start) as i64),
            content_range,
            content_type: obj.content_type,
            metadata: metadata_of(obj.metadata),
            e_tag: Some(ETag::Strong(obj.etag)),
            last_modified: Some(timestamp(obj.modified)),
            accept_ranges: Some("bytes".into()),
            ..Default::default()
        }))
    }

    async fn head_object(&self, req: S3Request<HeadObjectInput>) -> S3Result<S3Response<HeadObjectOutput>> {
        let obj = self.object(&req.input.bucket, &req.input.key).await?;
        Ok(S3Response::new(HeadObjectOutput {
            content_length: Some(obj.size as i64),
            content_type: obj.content_type,
            metadata: metadata_of(obj.metadata),
            e_tag: Some(ETag::Strong(obj.etag)),
            last_modified: Some(timestamp(obj.modified)),
            accept_ranges: Some("bytes".into()),
            ..Default::default()
        }))
    }

    async fn delete_object(&self, req: S3Request<DeleteObjectInput>) -> S3Result<S3Response<DeleteObjectOutput>> {
        self.require_bucket(&req.input.bucket).await?;
        self.meta.delete_objects(&req.input.bucket, &[&req.input.key]).await.map_err(internal)?;
        Ok(S3Response::new(DeleteObjectOutput::default()))
    }

    async fn delete_objects(&self, req: S3Request<DeleteObjectsInput>) -> S3Result<S3Response<DeleteObjectsOutput>> {
        let input = req.input;
        self.require_bucket(&input.bucket).await?;
        let keys: Vec<&str> = input.delete.objects.iter().map(|o| o.key.as_str()).collect();
        self.meta.delete_objects(&input.bucket, &keys).await.map_err(internal)?;
        let quiet = input.delete.quiet.unwrap_or(false);
        let deleted = input.delete.objects.into_iter().map(|o| DeletedObject { key: Some(o.key), ..Default::default() }).collect();
        Ok(S3Response::new(DeleteObjectsOutput { deleted: (!quiet).then_some(deleted), ..Default::default() }))
    }

    /// Metadata-only: blobs are immutable, so the copy shares them.
    async fn copy_object(&self, req: S3Request<CopyObjectInput>) -> S3Result<S3Response<CopyObjectOutput>> {
        let input = req.input;
        let CopySource::Bucket { bucket: src_bucket, key: src_key, .. } = &input.copy_source else {
            return Err(s3_error!(NotImplemented, "access point copy sources are not supported"));
        };
        self.require_bucket(&input.bucket).await?;
        let src = self.object(src_bucket, src_key).await?;
        let replace = input.metadata_directive.as_ref().is_some_and(|d| d.as_str() == MetadataDirective::REPLACE);
        let (content_type, metadata) =
            if replace { (input.content_type, metadata_json(input.metadata)?) } else { (src.content_type, src.metadata) };
        self.meta
            .put_object(&input.bucket, &input.key, &src.etag, content_type.as_deref(), metadata.as_deref(), &src.pieces, None)
            .await
            .map_err(internal)?;
        let result = CopyObjectResult {
            e_tag: Some(ETag::Strong(src.etag)),
            last_modified: Some(Timestamp::from(std::time::SystemTime::now())),
            ..Default::default()
        };
        Ok(S3Response::new(CopyObjectOutput { copy_object_result: Some(result), ..Default::default() }))
    }

    async fn list_objects(&self, req: S3Request<ListObjectsInput>) -> S3Result<S3Response<ListObjectsOutput>> {
        let input = req.input;
        let prefix = input.prefix.as_deref().unwrap_or_default();
        let page = self.list(&input.bucket, prefix, input.delimiter.as_deref(), input.marker.as_deref(), input.max_keys).await?;
        Ok(S3Response::new(ListObjectsOutput {
            name: Some(input.bucket),
            prefix: input.prefix,
            delimiter: input.delimiter,
            marker: input.marker,
            max_keys: Some(page.max_keys),
            is_truncated: Some(page.next.is_some()),
            next_marker: page.next,
            contents: Some(page.contents),
            common_prefixes: Some(page.common_prefixes),
            ..Default::default()
        }))
    }

    async fn list_objects_v2(&self, req: S3Request<ListObjectsV2Input>) -> S3Result<S3Response<ListObjectsV2Output>> {
        let input = req.input;
        let prefix = input.prefix.as_deref().unwrap_or_default();
        // The token is simply the last key or prefix returned, so it resumes like StartAfter.
        let after = input.continuation_token.as_deref().or(input.start_after.as_deref());
        let page = self.list(&input.bucket, prefix, input.delimiter.as_deref(), after, input.max_keys).await?;
        Ok(S3Response::new(ListObjectsV2Output {
            name: Some(input.bucket),
            prefix: input.prefix,
            delimiter: input.delimiter,
            start_after: input.start_after,
            continuation_token: input.continuation_token,
            max_keys: Some(page.max_keys),
            key_count: Some((page.contents.len() + page.common_prefixes.len()) as i32),
            is_truncated: Some(page.next.is_some()),
            next_continuation_token: page.next,
            contents: Some(page.contents),
            common_prefixes: Some(page.common_prefixes),
            ..Default::default()
        }))
    }

    async fn create_multipart_upload(
        &self,
        req: S3Request<CreateMultipartUploadInput>,
    ) -> S3Result<S3Response<CreateMultipartUploadOutput>> {
        let input = req.input;
        self.require_bucket(&input.bucket).await?;
        let metadata = metadata_json(input.metadata)?;
        let id = self.meta.create_upload(&input.bucket, &input.key, input.content_type.as_deref(), metadata.as_deref()).await.map_err(internal)?;
        Ok(S3Response::new(CreateMultipartUploadOutput {
            bucket: Some(input.bucket),
            key: Some(input.key),
            upload_id: Some(id),
            ..Default::default()
        }))
    }

    async fn upload_part(&self, req: S3Request<UploadPartInput>) -> S3Result<S3Response<UploadPartOutput>> {
        let mut input = req.input;
        self.upload(&input.upload_id, &input.bucket, &input.key).await?;
        if !(1..=10_000).contains(&input.part_number) {
            return Err(s3_error!(InvalidArgument, "part number must be 1..=10000"));
        }
        let integrity = integrity_of!(input);
        let (piece, etag) = self.ingest(&input.bucket, input.body.take(), input.content_length, integrity, req.trailing_headers).await?;
        self.commit(&piece, self.meta.put_part(&input.upload_id, input.part_number, &piece, &etag)).await?;
        Ok(S3Response::new(UploadPartOutput { e_tag: Some(ETag::Strong(etag)), ..Default::default() }))
    }

    async fn complete_multipart_upload(
        &self,
        req: S3Request<CompleteMultipartUploadInput>,
    ) -> S3Result<S3Response<CompleteMultipartUploadOutput>> {
        let input = req.input;
        let (bucket, key) = (input.bucket, input.key);
        let wanted = input.multipart_upload.and_then(|m| m.parts).unwrap_or_default();
        if wanted.is_empty() {
            return Err(s3_error!(MalformedXML, "no parts given"));
        }
        let Some((content_type, metadata)) = self.meta.upload(&input.upload_id, &bucket, &key).await.map_err(internal)? else {
            // A retry after a successful complete (e.g. the response was lost) must succeed too:
            // the request's part ETags reproduce the stored object's ETag.
            let sent: Option<Vec<&str>> = wanted.iter().map(|p| p.e_tag.as_ref().map(|e| e.value())).collect();
            let done = self.meta.object(&bucket, &key).await.map_err(internal)?;
            return match (sent.and_then(|s| multipart_etag(&s)), done) {
                (Some(etag), Some(obj)) if etag == obj.etag => Ok(S3Response::new(CompleteMultipartUploadOutput {
                    bucket: Some(bucket),
                    key: Some(key),
                    e_tag: Some(ETag::Strong(etag)),
                    ..Default::default()
                })),
                _ => Err(s3_error!(NoSuchUpload)),
            };
        };
        let stored: HashMap<i32, _> = self.meta.parts(&input.upload_id).await.map_err(internal)?.into_iter().map(|p| (p.number, p)).collect();
        let mut pieces = Vec::with_capacity(wanted.len());
        let mut etags = Vec::with_capacity(wanted.len());
        let mut last = 0;
        for part in &wanted {
            let number = part.part_number.ok_or_else(|| s3_error!(InvalidPart))?;
            if number <= last {
                return Err(s3_error!(InvalidPartOrder));
            }
            last = number;
            let have = stored.get(&number).ok_or_else(|| s3_error!(InvalidPart))?;
            if part.e_tag.as_ref().is_some_and(|e| e.value() != have.etag) {
                return Err(s3_error!(InvalidPart, "ETag mismatch for part {number}"));
            }
            pieces.push(have.piece.clone());
            etags.push(have.etag.as_str());
        }
        let etag = multipart_etag(&etags).ok_or_else(|| internal("stored part ETag is not an MD5"))?;
        self.meta
            .put_object(&bucket, &key, &etag, content_type.as_deref(), metadata.as_deref(), &pieces, Some(&input.upload_id))
            .await
            .map_err(internal)?;
        Ok(S3Response::new(CompleteMultipartUploadOutput {
            bucket: Some(bucket),
            key: Some(key),
            e_tag: Some(ETag::Strong(etag)),
            ..Default::default()
        }))
    }

    async fn abort_multipart_upload(
        &self,
        req: S3Request<AbortMultipartUploadInput>,
    ) -> S3Result<S3Response<AbortMultipartUploadOutput>> {
        let input = req.input;
        self.upload(&input.upload_id, &input.bucket, &input.key).await?;
        self.meta.abort_upload(&input.upload_id).await.map_err(internal)?;
        Ok(S3Response::new(AbortMultipartUploadOutput::default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use s3s::S3ErrorCode;

    #[test]
    fn multipart_etag_matches_aws() {
        // md5("a") and md5("b"); AWS computes md5(raw1 || raw2) + "-2".
        let etag = multipart_etag(&["0cc175b9c0f1b6a831c399e269772661", "92eb5ffee6ae2fec3ad71c777531578f"]).unwrap();
        let mut md5 = Md5::new();
        md5.update(&[0x0c, 0xc1, 0x75, 0xb9, 0xc0, 0xf1, 0xb6, 0xa8, 0x31, 0xc3, 0x99, 0xe2, 0x69, 0x77, 0x26, 0x61]);
        md5.update(&[0x92, 0xeb, 0x5f, 0xfe, 0xe6, 0xae, 0x2f, 0xec, 0x3a, 0xd7, 0x1c, 0x77, 0x75, 0x31, 0x57, 0x8f]);
        assert_eq!(etag, format!("{}-2", hex(md5.finalize())));
        assert!(multipart_etag(&["zz"]).is_none());
        assert!(multipart_etag(&["zz0175b9c0f1b6a831c399e269772661"]).is_none());
    }

    #[test]
    fn user_metadata_is_capped_at_2_kib() {
        let meta = |value: &str| Some(Metadata::from([("k".to_owned(), value.to_owned())]));
        assert_eq!(metadata_json(meta("v")).unwrap().as_deref(), Some(r#"{"k":"v"}"#));
        assert_eq!(metadata_json(Some(Metadata::new())).unwrap(), None);
        assert_eq!(*metadata_json(meta(&"v".repeat(2048))).unwrap_err().code(), S3ErrorCode::MetadataTooLarge);
        assert_eq!(metadata_of(Some(r#"{"k":"v"}"#.into())), meta("v"));
    }

    #[test]
    fn rate_limited_writes_ask_clients_to_retry() {
        let busy = std::io::Error::new(std::io::ErrorKind::ResourceBusy, "flood");
        assert_eq!(*write_failed(busy).code(), S3ErrorCode::SlowDown);
        assert_eq!(*write_failed(std::io::Error::other("disk")).code(), S3ErrorCode::InternalError);
    }
}
