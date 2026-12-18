//! Metadata DB: the single source of truth for buckets, keys, ETags and which
//! blobs make up each object. Lose this file and the stored blobs are unreadable.

use std::time::{SystemTime, UNIX_EPOCH};

use libsql::{Connection, params};
use tokio::sync::Mutex;

pub type Result<T> = std::result::Result<T, libsql::Error>;

const SCHEMA: &str = "
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS buckets (name TEXT PRIMARY KEY, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS objects (
    id INTEGER PRIMARY KEY,
    bucket TEXT NOT NULL REFERENCES buckets(name),
    key TEXT NOT NULL,
    size INTEGER NOT NULL,
    etag TEXT NOT NULL,
    content_type TEXT,
    modified INTEGER NOT NULL,
    UNIQUE (bucket, key)
);
CREATE TABLE IF NOT EXISTS pieces (
    object_id INTEGER NOT NULL REFERENCES objects(id) ON DELETE CASCADE,
    idx INTEGER NOT NULL,
    blob TEXT NOT NULL,
    size INTEGER NOT NULL,
    PRIMARY KEY (object_id, idx)
);
CREATE INDEX IF NOT EXISTS pieces_blob ON pieces(blob);
CREATE TABLE IF NOT EXISTS uploads (
    id TEXT PRIMARY KEY,
    bucket TEXT NOT NULL REFERENCES buckets(name),
    key TEXT NOT NULL,
    content_type TEXT,
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS parts (
    upload_id TEXT NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    number INTEGER NOT NULL,
    blob TEXT NOT NULL,
    size INTEGER NOT NULL,
    etag TEXT NOT NULL,
    PRIMARY KEY (upload_id, number)
);
CREATE INDEX IF NOT EXISTS parts_blob ON parts(blob);
CREATE TABLE IF NOT EXISTS access_keys (access_key TEXT PRIMARY KEY, name TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS key_buckets (
    access_key TEXT NOT NULL REFERENCES access_keys(access_key) ON DELETE CASCADE,
    bucket TEXT NOT NULL,
    PRIMARY KEY (access_key, bucket)
);
CREATE TABLE IF NOT EXISTS garbage (blob TEXT PRIMARY KEY, freed INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS connections (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    config TEXT NOT NULL,
    created INTEGER NOT NULL
);
";

/// One stored blob and its length; an object is the concatenation of its pieces.
#[derive(Clone)]
pub struct Piece {
    pub blob: String,
    pub size: u64,
}

pub struct ObjectMeta {
    pub size: u64,
    pub etag: String,
    pub content_type: Option<String>,
    /// User metadata as a JSON object.
    pub metadata: Option<String>,
    pub modified: i64,
    pub pieces: Vec<Piece>,
}

pub struct Listed {
    pub key: String,
    pub size: u64,
    pub etag: String,
    pub modified: i64,
}

#[derive(Default)]
pub struct Listing {
    pub objects: Vec<Listed>,
    pub prefixes: Vec<String>,
    /// Set when the listing was cut at `max`: the last key or prefix returned,
    /// to be passed back as `after` (V2 token, V1 marker).
    pub next: Option<String>,
}

pub struct Part {
    pub number: i32,
    pub piece: Piece,
    pub etag: String,
}

pub struct AccessKey {
    pub access_key: String,
    pub name: String,
    pub created: i64,
    /// Buckets this key may use; empty means every bucket.
    pub buckets: Vec<String>,
}

/// A storage backend added from the console. Blobs it holds have refs prefixed `@<id>:`.
pub struct Profile {
    pub id: i64,
    pub name: String,
    pub kind: String,
    /// Kind-specific settings as JSON; never secrets (those stay in owner-only files).
    pub config: String,
    pub buckets: i64,
}

pub struct Stats {
    pub access_keys: i64,
    /// One row per connection that has buckets or blobs.
    pub usage: Vec<Usage>,
}

/// What one connection holds. `connection` is `None` for the environment-configured backend.
pub struct Usage {
    pub connection: Option<i64>,
    pub buckets: i64,
    pub objects: i64,
    /// Bytes actually held by the backend: shared (copied) blobs count once.
    pub bytes: i64,
    pub uploads: i64,
}

pub struct Meta {
    // shortcut: one connection serialises all DB access; fine for SQLite, revisit with Postgres or heavy write load.
    conn: Mutex<Connection>,
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn size_of(v: u64) -> Result<i64> {
    i64::try_from(v).map_err(|_| libsql::Error::ToSqlConversionFailure("size too large".into()))
}

/// The smallest string greater than every string that starts with `s`, if any.
fn next_after(s: &str) -> Option<String> {
    let mut out = s.to_owned();
    while let Some(c) = out.pop() {
        // Skips the surrogate gap; a trailing char::MAX carries over to the previous char.
        if let Some(next) = (c as u32 + 1..=char::MAX as u32).find_map(char::from_u32) {
            out.push(next);
            return Some(out);
        }
    }
    None
}

async fn rows<T>(
    conn: &Connection,
    sql: &str,
    params: impl libsql::params::IntoParams,
    f: impl Fn(&libsql::Row) -> Result<T>,
) -> Result<Vec<T>> {
    let mut rows = conn.query(sql, params).await?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().await? {
        out.push(f(&row)?);
    }
    Ok(out)
}

async fn exists(conn: &Connection, sql: &str, params: impl libsql::params::IntoParams) -> Result<bool> {
    conn.query(sql, params).await?.next().await?.expect("EXISTS returns one row").get(0)
}

/// Of the given blobs, those no object or pending part still points at.
async fn unreferenced(conn: &Connection, mut blobs: Vec<String>) -> Result<Vec<String>> {
    blobs.sort();
    blobs.dedup();
    let mut free = Vec::new();
    for blob in blobs {
        let sql = "SELECT EXISTS(SELECT 1 FROM pieces WHERE blob = ?1) OR EXISTS(SELECT 1 FROM parts WHERE blob = ?1)";
        if !exists(conn, sql, params![blob.as_str()]).await? {
            free.push(blob);
        }
    }
    Ok(free)
}

/// Queues the given blobs that nothing references any more for deletion. Called inside the
/// transaction that dropped the references, so a crash can never lose track of them.
async fn discard(conn: &Connection, blobs: Vec<String>) -> Result<()> {
    for blob in unreferenced(conn, blobs).await? {
        conn.execute("INSERT OR REPLACE INTO garbage VALUES (?1, ?2)", params![blob.as_str(), now()]).await?;
    }
    Ok(())
}

/// Deletes an object row and returns the blobs it pointed at.
async fn remove_object(conn: &Connection, bucket: &str, key: &str) -> Result<Vec<String>> {
    let sql = "SELECT p.blob FROM pieces p JOIN objects o ON o.id = p.object_id WHERE o.bucket = ?1 AND o.key = ?2";
    let blobs = rows(conn, sql, params![bucket, key], |r| r.get(0)).await?;
    conn.execute("DELETE FROM objects WHERE bucket = ?1 AND key = ?2", params![bucket, key]).await?;
    Ok(blobs)
}

/// Deletes a multipart upload and its parts and returns the parts' blobs.
async fn remove_upload(conn: &Connection, id: &str) -> Result<Vec<String>> {
    let blobs = rows(conn, "SELECT blob FROM parts WHERE upload_id = ?1", params![id], |r| r.get(0)).await?;
    conn.execute("DELETE FROM uploads WHERE id = ?1", params![id]).await?;
    Ok(blobs)
}

impl Meta {
    pub async fn open(path: &str) -> Result<Self> {
        let conn = libsql::Builder::new_local(path).build().await?.connect()?;
        conn.execute_batch(SCHEMA).await?;
        // Added after the first release: NULL means the backend configured by environment variables.
        if !exists(&conn, "SELECT EXISTS(SELECT 1 FROM pragma_table_info('buckets') WHERE name = 'connection')", ()).await? {
            conn.execute("ALTER TABLE buckets ADD COLUMN connection INTEGER REFERENCES connections(id)", ()).await?;
        }
        // Added later: user metadata (`x-amz-meta-*`) as a JSON object, NULL when there is none.
        // One transaction: the check looks at `objects` only, so both columns must land together.
        if !exists(&conn, "SELECT EXISTS(SELECT 1 FROM pragma_table_info('objects') WHERE name = 'metadata')", ()).await? {
            conn.execute_batch("BEGIN; ALTER TABLE objects ADD COLUMN metadata TEXT; ALTER TABLE uploads ADD COLUMN metadata TEXT; COMMIT;").await?;
        }
        Ok(Self { conn: Mutex::new(conn) })
    }

    /// `connection` is where the bucket's data goes: `None` is the environment-configured backend.
    pub async fn create_bucket(&self, name: &str, connection: Option<i64>) -> Result<bool> {
        let conn = self.conn.lock().await;
        let sql = "INSERT OR IGNORE INTO buckets (name, created, connection) VALUES (?1, ?2, ?3)";
        let n = conn.execute(sql, params![name, now(), connection]).await?;
        Ok(n == 1)
    }

    /// The connection a bucket stores its data in (`None`: the environment-configured backend).
    pub async fn bucket_connection(&self, name: &str) -> Result<Option<i64>> {
        let conn = self.conn.lock().await;
        let row = conn.query("SELECT connection FROM buckets WHERE name = ?1", params![name]).await?.next().await?;
        row.map_or(Ok(None), |r| r.get(0))
    }

    /// `None` when the name is taken.
    pub async fn create_connection(&self, name: &str, kind: &str, config: &str) -> Result<Option<i64>> {
        let conn = self.conn.lock().await;
        let sql = "INSERT OR IGNORE INTO connections (name, kind, config, created) VALUES (?1, ?2, ?3, ?4)";
        let n = conn.execute(sql, params![name, kind, config, now()]).await?;
        Ok((n == 1).then(|| conn.last_insert_rowid()))
    }

    pub async fn connections(&self) -> Result<Vec<Profile>> {
        let conn = self.conn.lock().await;
        let sql = "SELECT c.id, c.name, c.kind, c.config, (SELECT COUNT(*) FROM buckets b WHERE b.connection = c.id) \
                   FROM connections c ORDER BY c.id";
        rows(&conn, sql, (), |r| Ok(Profile { id: r.get(0)?, name: r.get(1)?, kind: r.get(2)?, config: r.get(3)?, buckets: r.get(4)? })).await
    }

    /// `Ok(false)` while a bucket uses the connection or it still holds blobs (copies across
    /// buckets share blobs, and queued deletes still need it).
    pub async fn delete_connection(&self, id: i64) -> Result<bool> {
        let conn = self.conn.lock().await;
        let prefix = format!("@{id}:%");
        let sql = "SELECT EXISTS(SELECT 1 FROM buckets WHERE connection = ?1) OR EXISTS(SELECT 1 FROM pieces WHERE blob LIKE ?2) \
                   OR EXISTS(SELECT 1 FROM parts WHERE blob LIKE ?2) OR EXISTS(SELECT 1 FROM garbage WHERE blob LIKE ?2)";
        if exists(&conn, sql, params![id, prefix]).await? {
            return Ok(false);
        }
        conn.execute("DELETE FROM connections WHERE id = ?1", params![id]).await?;
        Ok(true)
    }

    pub async fn bucket_exists(&self, name: &str) -> Result<bool> {
        let conn = self.conn.lock().await;
        exists(&conn, "SELECT EXISTS(SELECT 1 FROM buckets WHERE name = ?1)", params![name]).await
    }

    /// `Ok(false)` when the bucket still holds objects or pending uploads.
    pub async fn delete_bucket(&self, name: &str) -> Result<bool> {
        let conn = self.conn.lock().await;
        let sql = "SELECT EXISTS(SELECT 1 FROM objects WHERE bucket = ?1) OR EXISTS(SELECT 1 FROM uploads WHERE bucket = ?1)";
        let busy = exists(&conn, sql, params![name]).await?;
        if !busy {
            conn.execute("DELETE FROM buckets WHERE name = ?1", params![name]).await?;
        }
        Ok(!busy)
    }

    /// `(name, created, connection)` in name order.
    pub async fn list_buckets(&self) -> Result<Vec<(String, i64, Option<i64>)>> {
        let conn = self.conn.lock().await;
        rows(&conn, "SELECT name, created, connection FROM buckets ORDER BY name", (), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).await
    }

    pub async fn object(&self, bucket: &str, key: &str) -> Result<Option<ObjectMeta>> {
        let conn = self.conn.lock().await;
        let sql = "SELECT id, size, etag, content_type, modified, metadata FROM objects WHERE bucket = ?1 AND key = ?2";
        let Some(row) = conn.query(sql, params![bucket, key]).await?.next().await? else { return Ok(None) };
        let id: i64 = row.get(0)?;
        let sql = "SELECT blob, size FROM pieces WHERE object_id = ?1 ORDER BY idx";
        let pieces = rows(&conn, sql, params![id], |p| Ok(Piece { blob: p.get(0)?, size: p.get(1)? })).await?;
        Ok(Some(ObjectMeta {
            size: row.get(1)?,
            etag: row.get(2)?,
            content_type: row.get(3)?,
            metadata: row.get(5)?,
            modified: row.get(4)?,
            pieces,
        }))
    }

    /// Makes `key` point at `pieces`, replacing any previous version. When
    /// `upload_id` is given, that multipart upload is consumed in the same
    /// transaction. Freed blobs go to the deletion queue.
    #[allow(clippy::too_many_arguments)] // one per column written; a struct would only rename them
    pub async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        etag: &str,
        content_type: Option<&str>,
        metadata: Option<&str>,
        pieces: &[Piece],
        upload_id: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().await;
        let tx = conn.transaction().await?;
        let mut maybe_free = remove_object(&tx, bucket, key).await?;
        let size = size_of(pieces.iter().map(|p| p.size).sum())?;
        tx.execute(
            "INSERT INTO objects (bucket, key, size, etag, content_type, modified, metadata) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![bucket, key, size, etag, content_type, now(), metadata],
        )
        .await?;
        let id = tx.last_insert_rowid();
        for (idx, p) in pieces.iter().enumerate() {
            tx.execute("INSERT INTO pieces VALUES (?1, ?2, ?3, ?4)", params![id, idx as i64, p.blob.as_str(), size_of(p.size)?])
                .await?;
        }
        if let Some(upload_id) = upload_id {
            maybe_free.extend(remove_upload(&tx, upload_id).await?);
        }
        discard(&tx, maybe_free).await?;
        tx.commit().await
    }

    /// Deletes the keys (missing ones are fine) in one transaction.
    pub async fn delete_objects(&self, bucket: &str, keys: &[&str]) -> Result<()> {
        let conn = self.conn.lock().await;
        let tx = conn.transaction().await?;
        let mut maybe_free = Vec::new();
        for key in keys {
            maybe_free.extend(remove_object(&tx, bucket, key).await?);
        }
        discard(&tx, maybe_free).await?;
        tx.commit().await
    }

    /// One page of keys under `prefix`, in key order, resuming after `after`
    /// (a key or a common prefix from an earlier page, or any S3 marker).
    /// With a delimiter, keys sharing a prefix up to the delimiter are rolled up.
    pub async fn list(
        &self,
        bucket: &str,
        prefix: &str,
        delimiter: Option<&str>,
        after: Option<&str>,
        max: usize,
    ) -> Result<Listing> {
        let delimiter = delimiter.filter(|d| !d.is_empty());
        let rolled_up = |key: &str| -> Option<String> {
            let d = delimiter?;
            let at = key.strip_prefix(prefix)?.find(d)?;
            Some(key[..prefix.len() + at + d.len()].to_owned())
        };
        // Resume point: `(cursor, inclusive)`. A marker inside a rolled-up prefix
        // resumes past the whole prefix, as AWS does.
        let start = match after {
            Some(a) if a >= prefix => match rolled_up(a) {
                Some(cp) => next_after(&cp).map(|c| (c, true)),
                None => Some((a.to_owned(), false)),
            },
            _ => Some((prefix.to_owned(), true)),
        };
        let mut out = Listing::default();
        let Some((mut cursor, mut inclusive)) = start else { return Ok(out) };
        let upper = next_after(prefix).filter(|_| !prefix.is_empty());
        let mut last = None;
        let conn = self.conn.lock().await;
        'page: loop {
            let op = if inclusive { ">=" } else { ">" };
            let sql = format!(
                "SELECT key, size, etag, modified FROM objects WHERE bucket = ?1 AND key {op} ?2 \
                 AND (?3 IS NULL OR key < ?3) ORDER BY key LIMIT 1000"
            );
            let mut rows = conn.query(&sql, params![bucket, cursor.as_str(), upper.as_deref()]).await?;
            let mut seen = false;
            while let Some(row) = rows.next().await? {
                seen = true;
                if out.objects.len() + out.prefixes.len() >= max {
                    out.next = last;
                    return Ok(out);
                }
                let key: String = row.get(0)?;
                if let Some(cp) = rolled_up(&key) {
                    let Some(past) = next_after(&cp) else {
                        out.prefixes.push(cp);
                        return Ok(out);
                    };
                    (cursor, inclusive) = (past, true);
                    last = Some(cp.clone());
                    out.prefixes.push(cp);
                    continue 'page; // re-query from past the whole prefix
                }
                last = Some(key.clone());
                out.objects.push(Listed { size: row.get(1)?, etag: row.get(2)?, modified: row.get(3)?, key: key.clone() });
                (cursor, inclusive) = (key, false);
            }
            if !seen {
                return Ok(out);
            }
        }
    }

    /// Up to `limit` queued blobs freed at or before `cutoff` that are still unreferenced.
    /// Queued blobs something references again (a racing copy) leave the queue.
    pub async fn due_garbage(&self, cutoff: i64, limit: u32) -> Result<Vec<String>> {
        let conn = self.conn.lock().await;
        let tx = conn.transaction().await?;
        let due = rows(&tx, "SELECT blob FROM garbage WHERE freed <= ?1 ORDER BY freed LIMIT ?2", params![cutoff, limit], |r| r.get(0)).await?;
        let free = unreferenced(&tx, due.clone()).await?;
        for blob in due.iter().filter(|b| !free.contains(b)) {
            tx.execute("DELETE FROM garbage WHERE blob = ?1", params![blob.as_str()]).await?;
        }
        tx.commit().await?;
        Ok(free)
    }

    /// Drops blobs from the queue once the backend has deleted them.
    /// Restarts the delay of blobs a backend could not delete, which moves them behind the rest.
    pub async fn postpone_garbage(&self, blobs: &[String]) -> Result<()> {
        let conn = self.conn.lock().await;
        let tx = conn.transaction().await?;
        discard(&tx, blobs.to_vec()).await?;
        tx.commit().await
    }

    pub async fn forget_garbage(&self, blobs: &[String]) -> Result<()> {
        let conn = self.conn.lock().await;
        let tx = conn.transaction().await?;
        for blob in blobs {
            tx.execute("DELETE FROM garbage WHERE blob = ?1", params![blob.as_str()]).await?;
        }
        tx.commit().await
    }

    /// IDs of multipart uploads started before `cutoff` (unix seconds).
    pub async fn stale_uploads(&self, cutoff: i64) -> Result<Vec<String>> {
        let conn = self.conn.lock().await;
        rows(&conn, "SELECT id FROM uploads WHERE created < ?1", params![cutoff], |r| r.get(0)).await
    }

    pub async fn create_upload(&self, bucket: &str, key: &str, content_type: Option<&str>, metadata: Option<&str>) -> Result<String> {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let conn = self.conn.lock().await;
        let sql = "INSERT INTO uploads (id, bucket, key, content_type, created, metadata) VALUES (?1, ?2, ?3, ?4, ?5, ?6)";
        conn.execute(sql, params![id.as_str(), bucket, key, content_type, now(), metadata]).await?;
        Ok(id)
    }

    /// The pending upload `id` for exactly this bucket and key: `Some((content_type, metadata))`.
    pub async fn upload(&self, id: &str, bucket: &str, key: &str) -> Result<Option<(Option<String>, Option<String>)>> {
        let conn = self.conn.lock().await;
        let sql = "SELECT content_type, metadata FROM uploads WHERE id = ?1 AND bucket = ?2 AND key = ?3";
        Ok(rows(&conn, sql, params![id, bucket, key], |r| Ok((r.get(0)?, r.get(1)?))).await?.pop())
    }

    /// Records a part (replacing a re-sent one). Freed blobs go to the deletion queue.
    pub async fn put_part(&self, upload_id: &str, number: i32, piece: &Piece, etag: &str) -> Result<()> {
        let conn = self.conn.lock().await;
        let tx = conn.transaction().await?;
        let sql = "SELECT blob FROM parts WHERE upload_id = ?1 AND number = ?2";
        let old = rows(&tx, sql, params![upload_id, number], |r| r.get(0)).await?;
        tx.execute(
            "INSERT OR REPLACE INTO parts VALUES (?1, ?2, ?3, ?4, ?5)",
            params![upload_id, number, piece.blob.as_str(), size_of(piece.size)?, etag],
        )
        .await?;
        discard(&tx, old).await?;
        tx.commit().await
    }

    pub async fn parts(&self, upload_id: &str) -> Result<Vec<Part>> {
        let conn = self.conn.lock().await;
        let sql = "SELECT number, blob, size, etag FROM parts WHERE upload_id = ?1 ORDER BY number";
        rows(&conn, sql, params![upload_id], |r| {
            Ok(Part { number: r.get(0)?, piece: Piece { blob: r.get(1)?, size: r.get(2)? }, etag: r.get(3)? })
        })
        .await
    }

    /// Records an app key limited to `buckets` (empty: every bucket). Its secret is
    /// derived (see `auth`), so none is stored.
    pub async fn create_key(&self, access_key: &str, name: &str, buckets: &[String]) -> Result<()> {
        let conn = self.conn.lock().await;
        let tx = conn.transaction().await?;
        tx.execute("INSERT INTO access_keys VALUES (?1, ?2, ?3)", params![access_key, name, now()]).await?;
        for bucket in buckets {
            tx.execute("INSERT OR IGNORE INTO key_buckets VALUES (?1, ?2)", params![access_key, bucket.as_str()]).await?;
        }
        tx.commit().await
    }

    pub async fn keys(&self) -> Result<Vec<AccessKey>> {
        let conn = self.conn.lock().await;
        // Bucket names cannot contain ',' (S3 naming rules), so it is a safe separator.
        let sql = "SELECT k.access_key, k.name, k.created, COALESCE(GROUP_CONCAT(b.bucket, ','), '') \
                   FROM access_keys k LEFT JOIN key_buckets b USING (access_key) \
                   GROUP BY k.access_key ORDER BY k.created, k.access_key";
        rows(&conn, sql, (), |r| {
            let joined: String = r.get(3)?;
            let mut buckets: Vec<String> = joined.split(',').filter(|b| !b.is_empty()).map(str::to_owned).collect();
            buckets.sort();
            Ok(AccessKey { access_key: r.get(0)?, name: r.get(1)?, created: r.get(2)?, buckets })
        })
        .await
    }

    /// Buckets `access_key` is limited to; empty for unrestricted keys (and the root key).
    pub async fn key_buckets(&self, access_key: &str) -> Result<Vec<String>> {
        let conn = self.conn.lock().await;
        rows(&conn, "SELECT bucket FROM key_buckets WHERE access_key = ?1", params![access_key], |r| r.get(0)).await
    }

    pub async fn key_allows(&self, access_key: &str, bucket: &str) -> Result<bool> {
        let conn = self.conn.lock().await;
        let sql = "SELECT NOT EXISTS(SELECT 1 FROM key_buckets WHERE access_key = ?1) \
                   OR EXISTS(SELECT 1 FROM key_buckets WHERE access_key = ?1 AND bucket = ?2)";
        exists(&conn, sql, params![access_key, bucket]).await
    }

    pub async fn key_exists(&self, access_key: &str) -> Result<bool> {
        let conn = self.conn.lock().await;
        exists(&conn, "SELECT EXISTS(SELECT 1 FROM access_keys WHERE access_key = ?1)", params![access_key]).await
    }

    /// `Ok(false)` when no such key exists.
    pub async fn delete_key(&self, access_key: &str) -> Result<bool> {
        let conn = self.conn.lock().await;
        Ok(conn.execute("DELETE FROM access_keys WHERE access_key = ?1", params![access_key]).await? == 1)
    }

    /// Writes a consistent copy of the whole DB to `path` (which must not exist).
    pub async fn snapshot(&self, path: &str) -> Result<()> {
        let conn = self.conn.lock().await;
        conn.execute("VACUUM INTO ?1", params![path]).await?;
        Ok(())
    }

    pub async fn setting(&self, name: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().await;
        Ok(rows(&conn, "SELECT value FROM settings WHERE name = ?1", params![name], |r| r.get(0)).await?.pop())
    }

    pub async fn set_setting(&self, name: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().await;
        conn.execute("INSERT OR REPLACE INTO settings VALUES (?1, ?2)", params![name, value]).await?;
        Ok(())
    }

    pub async fn stats(&self) -> Result<Stats> {
        let conn = self.conn.lock().await;
        let access_keys = conn.query("SELECT COUNT(*) FROM access_keys", ()).await?.next().await?.expect("aggregate returns one row").get(0)?;
        // Buckets, objects and uploads count where their bucket stores data; bytes count where the
        // blob lives (its `@<id>:` ref prefix), since a copy can share a blob across connections.
        let sql = "SELECT conn, SUM(b), SUM(o), SUM(n), SUM(u) FROM ( \
                   SELECT connection AS conn, 1 AS b, 0 AS o, 0 AS n, 0 AS u FROM buckets \
                   UNION ALL SELECT k.connection, 0, 1, 0, 0 FROM objects x JOIN buckets k ON k.name = x.bucket \
                   UNION ALL SELECT k.connection, 0, 0, 0, 1 FROM uploads x JOIN buckets k ON k.name = x.bucket \
                   UNION ALL SELECT CASE WHEN blob LIKE '@%' THEN CAST(substr(blob, 2, instr(blob, ':') - 2) AS INTEGER) END, 0, 0, size, 0 \
                   FROM (SELECT blob, size FROM pieces UNION SELECT blob, size FROM parts) \
                   ) GROUP BY conn ORDER BY conn";
        let usage = rows(&conn, sql, (), |r| Ok(Usage { connection: r.get(0)?, buckets: r.get(1)?, objects: r.get(2)?, bytes: r.get(3)?, uploads: r.get(4)? })).await?;
        Ok(Stats { access_keys, usage })
    }

    /// Drops a multipart upload. Freed blobs go to the deletion queue.
    pub async fn abort_upload(&self, upload_id: &str) -> Result<()> {
        let conn = self.conn.lock().await;
        let tx = conn.transaction().await?;
        let blobs = remove_upload(&tx, upload_id).await?;
        discard(&tx, blobs).await?;
        tx.commit().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn piece(blob: &str) -> Vec<Piece> {
        vec![Piece { blob: blob.into(), size: 1 }]
    }

    async fn db_with(keys: &[&str]) -> Meta {
        let meta = Meta::open(":memory:").await.unwrap();
        assert!(meta.create_bucket("b", None).await.unwrap());
        for (i, k) in keys.iter().enumerate() {
            meta.put_object("b", k, "e", None, None, &piece(&format!("blob{i}")), None).await.unwrap();
        }
        meta
    }

    /// Everything queued for deletion (and still unreferenced), sorted.
    async fn garbage(meta: &Meta) -> Vec<String> {
        let mut due = meta.due_garbage(i64::MAX, 1000).await.unwrap();
        due.sort();
        due
    }

    fn keys(l: &Listing) -> Vec<&str> {
        l.objects.iter().map(|o| o.key.as_str()).collect()
    }

    #[tokio::test]
    async fn access_keys_and_stats() {
        let meta = db_with(&["a", "b"]).await;
        meta.create_key("AK1", "laravel", &[]).await.unwrap();
        assert!(meta.create_key("AK1", "dup", &["x".into()]).await.is_err(), "failed insert leaves no bucket rows");
        assert!(meta.key_allows("AK1", "anything").await.unwrap());
        meta.create_key("AK2", "hono", &["pics".into(), "docs".into()]).await.unwrap();
        assert!(meta.key_allows("AK2", "pics").await.unwrap());
        assert!(!meta.key_allows("AK2", "other").await.unwrap());
        assert_eq!(meta.keys().await.unwrap()[1].buckets, ["docs", "pics"]);
        assert!(meta.keys().await.unwrap()[0].buckets.is_empty());
        meta.delete_key("AK2").await.unwrap();
        assert!(meta.key_buckets("AK2").await.unwrap().is_empty(), "rows go with the key");
        assert!(meta.key_exists("AK1").await.unwrap());
        assert_eq!(meta.keys().await.unwrap()[0].name, "laravel");
        // A copy shares its blob, so it adds an object but no stored bytes.
        meta.put_object("b", "copy", "e", None, None, &piece("blob0"), None).await.unwrap();
        let id = meta.create_connection("disk", "local", "{}").await.unwrap().unwrap();
        assert!(meta.create_bucket("on-disk", Some(id)).await.unwrap());
        meta.put_object("on-disk", "k", "e", None, None, &[Piece { blob: format!("@{id}:z"), size: 5 }], None).await.unwrap();
        let stats = meta.stats().await.unwrap();
        let usage: Vec<_> = stats.usage.iter().map(|u| (u.connection, u.buckets, u.objects, u.bytes, u.uploads)).collect();
        assert_eq!(usage, [(None, 1, 3, 2, 0), (Some(id), 1, 1, 5, 0)]);
        assert_eq!(stats.access_keys, 1);
        assert!(meta.delete_key("AK1").await.unwrap());
        assert!(!meta.delete_key("AK1").await.unwrap());
        assert!(!meta.key_exists("AK1").await.unwrap());
    }

    #[test]
    fn next_after_bounds_prefixes() {
        assert_eq!(next_after("dir/").as_deref(), Some("dir0"));
        assert_eq!(next_after("a\u{D7FF}").as_deref(), Some("a\u{E000}"));
        assert_eq!(next_after("a\u{10FFFF}").as_deref(), Some("b"));
        assert_eq!(next_after("\u{10FFFF}"), None);
        assert_eq!(next_after(""), None);
    }

    #[tokio::test]
    async fn list_with_delimiter_and_pagination() {
        let meta = db_with(&["a.txt", "dir/x", "dir/y", "dir/z/1", "dir0", "e"]).await;

        let all = meta.list("b", "", Some("/"), None, 100).await.unwrap();
        assert_eq!(keys(&all), ["a.txt", "dir0", "e"]);
        assert_eq!(all.prefixes, ["dir/"]);
        assert!(all.next.is_none());

        let inner = meta.list("b", "dir/", Some("/"), None, 100).await.unwrap();
        assert_eq!(keys(&inner), ["dir/x", "dir/y"]);
        assert_eq!(inner.prefixes, ["dir/z/"]);

        // Page size 1 must walk the same sequence without repeats.
        let mut seen = Vec::new();
        let mut token = None;
        loop {
            let page = meta.list("b", "", Some("/"), token.as_deref(), 1).await.unwrap();
            seen.extend(page.objects.iter().map(|o| o.key.clone()));
            seen.extend(page.prefixes.clone());
            match page.next {
                Some(t) => token = Some(t),
                None => break,
            }
        }
        assert_eq!(seen, ["a.txt", "dir/", "dir0", "e"]);

        // A marker inside a rolled-up prefix resumes past that prefix (AWS V1 behaviour).
        let after = meta.list("b", "", Some("/"), Some("dir/y"), 100).await.unwrap();
        assert_eq!(keys(&after), ["dir0", "e"]);
        // Prefix-only listing without delimiter stays inside the prefix.
        let flat = meta.list("b", "dir/", None, None, 100).await.unwrap();
        assert_eq!(keys(&flat), ["dir/x", "dir/y", "dir/z/1"]);
    }

    #[tokio::test]
    async fn blobs_freed_only_when_unreferenced() {
        let meta = db_with(&[]).await;
        meta.put_object("b", "k1", "e", None, None, &piece("shared"), None).await.unwrap();
        meta.put_object("b", "k2", "e", None, None, &piece("shared"), None).await.unwrap(); // copy shares blob
        meta.delete_objects("b", &["k1"]).await.unwrap();
        assert!(garbage(&meta).await.is_empty());
        meta.put_object("b", "k2", "e", None, None, &piece("new"), None).await.unwrap();
        assert_eq!(garbage(&meta).await, ["shared"]);
        assert!(!meta.delete_bucket("b").await.unwrap());
        meta.delete_objects("b", &["k2", "missing"]).await.unwrap();
        assert_eq!(garbage(&meta).await, ["new", "shared"]);
        assert!(meta.delete_bucket("b").await.unwrap());
    }

    #[tokio::test]
    async fn garbage_waits_for_its_delay_and_leaves_once_deleted() {
        let meta = db_with(&["k"]).await;
        meta.delete_objects("b", &["k"]).await.unwrap();
        assert!(meta.due_garbage(now() - 60, 100).await.unwrap().is_empty(), "too fresh");
        let due = meta.due_garbage(now(), 100).await.unwrap();
        assert_eq!(due, ["blob0"]);
        meta.forget_garbage(&due).await.unwrap();
        assert!(garbage(&meta).await.is_empty());
    }

    #[tokio::test]
    async fn freed_blob_reused_by_copy_is_kept() {
        let meta = db_with(&[]).await;
        meta.put_object("b", "src", "e", None, None, &piece("x"), None).await.unwrap();
        meta.delete_objects("b", &["src"]).await.unwrap();
        // A copy that read the source just before the delete now points at "x".
        meta.put_object("b", "dst", "e", None, None, &piece("x"), None).await.unwrap();
        assert!(garbage(&meta).await.is_empty(), "referenced again, so it leaves the queue");
        meta.delete_objects("b", &["dst"]).await.unwrap();
        assert_eq!(garbage(&meta).await, ["x"], "and is queued again when freed again");
    }

    #[tokio::test]
    async fn freeing_again_restarts_the_delay() {
        let meta = db_with(&[]).await;
        meta.put_object("b", "src", "e", None, None, &piece("x"), None).await.unwrap();
        meta.delete_objects("b", &["src"]).await.unwrap();
        // Freed long ago, then reused by a copy before any sweep looked at it.
        meta.conn.lock().await.execute("UPDATE garbage SET freed = 0", ()).await.unwrap();
        meta.put_object("b", "dst", "e", None, None, &piece("x"), None).await.unwrap();
        meta.delete_objects("b", &["dst"]).await.unwrap();
        assert!(meta.due_garbage(now() - 60, 100).await.unwrap().is_empty(), "the copy's readers get the full delay");
    }

    #[tokio::test]
    async fn stale_uploads_by_age() {
        let meta = db_with(&[]).await;
        let id = meta.create_upload("b", "k", None, None).await.unwrap();
        assert_eq!(meta.stale_uploads(now() + 10).await.unwrap(), [id]);
        assert!(meta.stale_uploads(now() - 10).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn multipart_complete_frees_unused_parts() {
        let meta = db_with(&[]).await;
        let id = meta.create_upload("b", "big", None, None).await.unwrap();
        assert_eq!(meta.upload(&id, "b", "big").await.unwrap(), Some((None, None)));
        assert!(meta.upload(&id, "b", "other").await.unwrap().is_none(), "upload is bound to its key");
        for (n, blob) in [(1, "p1"), (2, "p2"), (3, "p3")] {
            meta.put_part(&id, n, &piece(blob)[0], "e").await.unwrap();
        }
        meta.put_part(&id, 2, &piece("p2b")[0], "e").await.unwrap();
        assert_eq!(garbage(&meta).await, ["p2"]);
        let used: Vec<Piece> = meta.parts(&id).await.unwrap().into_iter().filter(|p| p.number != 3).map(|p| p.piece).collect();
        meta.put_object("b", "big", "e-2", None, None, &used, Some(&id)).await.unwrap();
        assert_eq!(garbage(&meta).await, ["p2", "p3"]);
        assert!(meta.upload(&id, "b", "big").await.unwrap().is_none());
        let obj = meta.object("b", "big").await.unwrap().unwrap();
        assert_eq!((obj.size, obj.pieces.len()), (2, 2));
    }
}
