//! Pluggable blob backends. A backend stores opaque, immutable byte blobs and
//! knows nothing about S3: buckets, keys, ETags and listings live in `meta`.

pub mod crypt;
pub mod local;
pub mod rclone;
pub mod stores;
pub mod telegram;

use std::io;
use std::ops::Range;

use bytes::Bytes;
use futures::stream::BoxStream;

pub type ByteStream = BoxStream<'static, io::Result<Bytes>>;

/// First line of every pointer this program writes, so a backend can tell it from other text.
pub const POINTER_TAG: &str = "mys3tele-db-backup v1";

#[async_trait::async_trait]
pub trait BlobStore: Send + Sync {
    /// Stores exactly `size` bytes from `data` and returns an opaque reference to them.
    async fn put(&self, data: ByteStream, size: u64) -> io::Result<String>;
    /// Streams `len` bytes of the blob starting at `offset`.
    async fn get(&self, blob: &str, offset: u64, len: u64) -> io::Result<ByteStream>;
    /// Removes the blobs. Removing a blob that is already gone is not an error.
    async fn delete(&self, blobs: &[String]) -> io::Result<()>;
    /// A short text kept beside the blobs and found without the metadata DB (it lists the DB
    /// backups). `None` until first set.
    async fn pointer(&self) -> io::Result<Option<String>>;
    async fn set_pointer(&self, text: &str) -> io::Result<()>;
    /// A live check of the backend's connection for the console, describing what it reached.
    /// `None` when there is nothing to check (e.g. a local directory).
    async fn connection(&self) -> Option<io::Result<String>> {
        None
    }
}

/// Maps the byte range `want` of a concatenation of pieces with the given sizes
/// to `(piece index, offset in piece, length)` reads, in order.
pub fn plan_reads(sizes: &[u64], want: Range<u64>) -> Vec<(usize, u64, u64)> {
    let mut reads = Vec::new();
    let mut start = 0;
    for (i, &size) in sizes.iter().enumerate() {
        let end = start + size;
        let (lo, hi) = (want.start.max(start), want.end.min(end));
        if lo < hi {
            reads.push((i, lo - start, hi - lo));
        }
        start = end;
    }
    reads
}

#[cfg(test)]
mod tests {
    use super::plan_reads;

    #[test]
    fn plan_reads_spans_pieces() {
        let sizes = [10, 5, 10];
        assert_eq!(plan_reads(&sizes, 0..25), vec![(0, 0, 10), (1, 0, 5), (2, 0, 10)]);
        assert_eq!(plan_reads(&sizes, 8..12), vec![(0, 8, 2), (1, 0, 2)]);
        assert_eq!(plan_reads(&sizes, 15..16), vec![(2, 0, 1)]);
        assert_eq!(plan_reads(&sizes, 3..3), vec![]);
        assert_eq!(plan_reads(&[0, 4], 0..4), vec![(1, 0, 4)]);
    }
}
