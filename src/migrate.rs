//! Moving a server: `export` packs everything that is not in a backend into one file sealed
//! with a password; `mys3tele import` unpacks it on the new machine before its first `serve`.
//!
//! Packed: a snapshot of the metadata DB, the master key, the environment backend's Telegram
//! session, every file in the connections directory, and the MYS3_*/TG_* environment variables
//! (paths excepted: they belong to the new machine). The file is
//! `MAGIC | salt | nonce | ChaCha20-Poly1305(entries)`, keyed by PBKDF2-HMAC-SHA256(password, salt);
//! entries are `u16 name length | name | u64 data length | data`, big-endian.

use std::env;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use sha2::Sha256;

use crate::meta::Meta;

const MAGIC: &[u8] = b"MYS3EXP1";
const SALT: usize = 16;
const NONCE: usize = 12;
/// OWASP's 2023 figure for PBKDF2-HMAC-SHA256; a test build uses few so tests stay fast.
const ROUNDS: u32 = if cfg!(test) { 1_000 } else { 600_000 };
/// The password is the only thing guarding every secret in the file against offline guessing.
const MIN_PASSWORD: usize = 16;
const SQLITE_HEADER: &[u8] = b"SQLite format 3\0";
/// Machine-specific, so not carried over.
const PATH_VARS: &[&str] = &["MYS3_DB", "MYS3_KEY_FILE", "MYS3_TG_SESSION", "MYS3_CONN_DIR", "MYS3_ENCRYPTION_KEY"];

type Entries = Vec<(String, Vec<u8>)>;
type Files = Vec<(PathBuf, Vec<u8>)>;

/// Where this machine keeps what an export carries; the same variables and defaults as `serve`.
#[derive(Clone)]
pub struct Paths {
    pub db: String,
    pub session: PathBuf,
    pub conn_dir: PathBuf,
    pub key_file: PathBuf,
    /// Where `import` writes the environment variables, as `export` lines for a shell.
    pub env_file: PathBuf,
}

impl Paths {
    pub fn from_env() -> Self {
        let var = |name: &str, default: &str| env::var(name).unwrap_or_else(|_| default.to_owned());
        Self {
            db: var("MYS3_DB", "mys3tele.db"),
            session: var("MYS3_TG_SESSION", "telegram.session").into(),
            conn_dir: var("MYS3_CONN_DIR", "connections").into(),
            key_file: var("MYS3_KEY_FILE", "mys3tele.key").into(),
            env_file: "mys3tele.env".into(),
        }
    }
}

fn cipher(password: &str, salt: &[u8]) -> ChaCha20Poly1305 {
    let key = pbkdf2::pbkdf2_hmac_array::<Sha256, 32>(password.as_bytes(), salt, ROUNDS);
    ChaCha20Poly1305::new(&key.into())
}

fn nonce_of(bytes: &[u8]) -> Nonce {
    Nonce::from(<[u8; NONCE]>::try_from(bytes).expect("split at NONCE bytes"))
}

pub fn check_password(password: &str) -> Result<(), String> {
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!("the export password needs at least {MIN_PASSWORD} characters"));
    }
    Ok(())
}

fn seal(entries: &Entries, password: &str) -> Result<Vec<u8>, String> {
    check_password(password)?;
    let mut plain = Vec::new();
    for (name, data) in entries {
        plain.extend_from_slice(&u16::try_from(name.len()).map_err(|_| "entry name too long")?.to_be_bytes());
        plain.extend_from_slice(name.as_bytes());
        plain.extend_from_slice(&(data.len() as u64).to_be_bytes());
        plain.extend_from_slice(data);
    }
    let mut head = [0u8; SALT + NONCE];
    getrandom::fill(&mut head).map_err(|e| e.to_string())?;
    let (salt, nonce) = head.split_at(SALT);
    let sealed = cipher(password, salt)
        .encrypt(&nonce_of(nonce), Payload { msg: &plain, aad: MAGIC })
        .map_err(|_| "could not encrypt the export")?;
    Ok([MAGIC, &head, &sealed].concat())
}

const MALFORMED: &str = "the export file is malformed";

/// The next `n` bytes of `rest`.
fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8], String> {
    let (head, tail) = rest.split_at_checked(n).ok_or(MALFORMED)?;
    *rest = tail;
    Ok(head)
}

fn open(file: &[u8], password: &str) -> Result<Entries, String> {
    let rest = file.strip_prefix(MAGIC).ok_or("this is not a mys3tele export file")?;
    if rest.len() < SALT + NONCE {
        return Err("the export file is cut short".into());
    }
    let (salt, rest) = rest.split_at(SALT);
    let (nonce, sealed) = rest.split_at(NONCE);
    let plain = cipher(password, salt)
        .decrypt(&nonce_of(nonce), Payload { msg: sealed, aad: MAGIC })
        .map_err(|_| "wrong password, or the export file is damaged")?;
    let mut rest = plain.as_slice();
    let mut entries = Vec::new();
    while !rest.is_empty() {
        let len = u16::from_be_bytes(take(&mut rest, 2)?.try_into().expect("2 bytes"));
        let name = String::from_utf8(take(&mut rest, len.into())?.to_vec()).map_err(|_| MALFORMED)?;
        let size = u64::from_be_bytes(take(&mut rest, 8)?.try_into().expect("8 bytes"));
        entries.push((name, take(&mut rest, usize::try_from(size).map_err(|_| MALFORMED)?)?.to_vec()));
    }
    Ok(entries)
}

/// Reads `path` when it exists.
fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// The export file for this server. `key` is the master key (base64), if one is set.
pub async fn export(meta: &Meta, paths: &Paths, key: Option<String>, password: &str) -> Result<Vec<u8>, String> {
    check_password(password)?;
    let scratch = format!("{}.export-{}", paths.db, uuid::Uuid::new_v4().simple());
    meta.snapshot(&scratch).await.map_err(|e| e.to_string())?;
    // File reads and the deliberately slow key derivation stay off the async workers.
    let (paths, password) = (paths.clone(), password.to_owned());
    tokio::task::spawn_blocking(move || {
        let db = std::fs::read(&scratch);
        let _ = std::fs::remove_file(&scratch);
        seal(&gather(db.map_err(|e| e.to_string())?, &paths, key)?, &password)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Everything an export carries besides the DB snapshot `db`.
// shortcut: the whole export is built in memory; fine for metadata DBs up to a few hundred MB.
// shortcut: session files are copied while the gateway may write them; a write in that instant could tear one.
fn gather(db: Vec<u8>, paths: &Paths, key: Option<String>) -> Result<Entries, String> {
    let mut entries = vec![("db".to_owned(), db)];
    entries.extend(key.map(|k| ("key".to_owned(), k.into_bytes())));
    for suffix in ["", "-wal"] {
        if let Some(data) = read_optional(Path::new(&format!("{}{suffix}", paths.session.display())))? {
            entries.push((format!("session{suffix}"), data));
        }
    }
    if let Ok(dir) = std::fs::read_dir(&paths.conn_dir) {
        for item in dir {
            let item = item.map_err(|e| e.to_string())?;
            if item.file_type().map_err(|e| e.to_string())?.is_file() {
                let name = item.file_name().into_string().map_err(|_| "a connection file name is not UTF-8")?;
                entries.push((format!("connections/{name}"), std::fs::read(item.path()).map_err(|e| e.to_string())?));
            }
        }
    }
    for (name, value) in env::vars() {
        if (name.starts_with("MYS3_") || name.starts_with("TG_")) && !PATH_VARS.contains(&name.as_str()) {
            entries.push((format!("env/{name}"), value.into_bytes()));
        }
    }
    Ok(entries)
}

/// A plain file name: no directories, no `..`, nothing a shell or terminal treats specially.
fn plain_file_name(name: &str) -> bool {
    (1..=255).contains(&name.len()) && name != "." && name != ".." && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn env_name(name: &str) -> bool {
    (name.starts_with("MYS3_") || name.starts_with("TG_")) && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// `'value'` for a POSIX shell.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// Where each entry goes on this machine, and the env file's text. Refuses anything unexpected.
fn plan(entries: Entries, paths: &Paths) -> Result<(Files, String), String> {
    let (mut files, mut env_text) = (Vec::new(), String::new());
    for (name, data) in entries {
        let target = match name.as_str() {
            "db" if data.starts_with(SQLITE_HEADER) => PathBuf::from(&paths.db),
            "db" => return Err("the export's DB is not an SQLite database".into()),
            // Written even when MYS3_ENCRYPTION_KEY is set here: the env file does not carry it.
            "key" => paths.key_file.clone(),
            "session" | "session-wal" => format!("{}{}", paths.session.display(), &name["session".len()..]).into(),
            _ => {
                if let Some(file) = name.strip_prefix("connections/").filter(|f| plain_file_name(f)) {
                    paths.conn_dir.join(file)
                } else if let Some(var) = name.strip_prefix("env/").filter(|v| env_name(v)) {
                    let value = String::from_utf8(data).map_err(|_| format!("{var} is not text"))?;
                    env_text.push_str(&format!("export {var}={}\n", shell_quote(&value)));
                    continue;
                } else {
                    return Err(format!("unexpected entry {name:?}; is this export from a newer mys3tele?"));
                }
            }
        };
        files.push((target, data));
    }
    if !files.iter().any(|(path, _)| path == Path::new(&paths.db)) {
        return Err("the export has no metadata DB".into());
    }
    Ok((files, env_text))
}

/// Unpacks `file` into `paths`, environment variables included.
/// Writes nothing if any target already exists. Returns the files written.
pub fn import(file: &Path, password: &str, paths: &Paths) -> Result<Vec<PathBuf>, String> {
    let data = std::fs::read(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let entries = open(&data, password)?;
    let (mut files, env_text) = plan(entries, paths)?;
    files.push((paths.env_file.clone(), env_text.into_bytes()));
    // A leftover WAL would be replayed onto the imported DB.
    let wal = [format!("{}-wal", paths.db), format!("{}-shm", paths.db)].map(PathBuf::from);
    if let Some(taken) = files.iter().map(|(path, _)| path).chain(&wal).find(|path| path.exists()) {
        return Err(format!("{} already exists; import only into a fresh setup (move it away first)", taken.display()));
    }
    let mut written = Vec::new();
    for (path, data) in files {
        if let Err(e) = write_file(&path, &data) {
            // All created by this run (create_new), so removing them only undoes it; a retry then works.
            for done in &written {
                let _ = std::fs::remove_file(done);
            }
            return Err(e);
        }
        written.push(path);
    }
    Ok(written)
}

/// Writes a new owner-only file, creating its directory (owner-only too) if needed.
fn write_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    crate::connections::write_new_secret(path, data).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(dir: &Path) -> Paths {
        Paths {
            db: dir.join("m.db").display().to_string(),
            session: dir.join("tg.session"),
            conn_dir: dir.join("conn"),
            key_file: dir.join("key"),
            env_file: dir.join("env"),
        }
    }

    const PASSWORD: &str = "correct horse battery";

    #[test]
    fn seal_needs_the_password_and_a_long_one() {
        let entries = vec![("db".to_owned(), b"x".to_vec()), ("key".to_owned(), Vec::new())];
        assert!(seal(&entries, "short").is_err());
        let file = seal(&entries, PASSWORD).unwrap();
        assert_eq!(open(&file, PASSWORD).unwrap(), entries);
        assert!(open(&file, "correct horse battery!").is_err(), "wrong password");
        let mut tampered = file.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open(&tampered, PASSWORD).is_err(), "tampered file");
    }

    #[test]
    fn plan_refuses_paths_that_escape_and_quotes_env_values() {
        let p = paths(Path::new("/srv"));
        let db = ("db".to_owned(), SQLITE_HEADER.to_vec());
        for bad in ["connections/../x", "connections/a/b", "connections/..", "env/PATH", "env/MYS3_x", "other"] {
            assert!(plan(vec![db.clone(), (bad.to_owned(), Vec::new())], &p).is_err(), "{bad}");
        }
        let entries = vec![db.clone(), ("connections/telegram-1.session".to_owned(), Vec::new()), ("env/TG_API_ID".to_owned(), b"1'; rm -rf ~ #".to_vec())];
        let (files, env_text) = plan(entries, &p).unwrap();
        assert_eq!(files[1].0, Path::new("/srv/conn/telegram-1.session"));
        assert_eq!(env_text, "export TG_API_ID='1'\\''; rm -rf ~ #'\n");
    }

    #[tokio::test]
    async fn export_then_import_restores_everything_and_never_overwrites() {
        let root = std::env::temp_dir().join(format!("mys3tele-migrate-{}", uuid::Uuid::new_v4()));
        let (old, new) = (paths(&root.join("old")), paths(&root.join("new")));
        std::fs::create_dir_all(&old.conn_dir).unwrap();
        std::fs::write(old.conn_dir.join("rclone.conf"), "rc").unwrap();
        std::fs::write(&old.session, "tg").unwrap();
        let meta = Meta::open(&old.db).await.unwrap();
        assert!(meta.create_bucket("moved", None).await.unwrap());
        let file = root.join("export.mys3");
        std::fs::write(&file, export(&meta, &old, Some("KEY".into()), PASSWORD).await.unwrap()).unwrap();

        // A write that fails halfway (the connections "dir" is a file) leaves nothing behind.
        std::fs::create_dir_all(root.join("new")).unwrap();
        std::fs::write(&new.conn_dir, "in the way").unwrap();
        assert!(import(&file, PASSWORD, &new).unwrap_err().contains("cannot create"));
        assert!(!Path::new(&new.db).exists() && !new.key_file.exists(), "partial import undone");
        std::fs::remove_file(&new.conn_dir).unwrap();
        let written = import(&file, PASSWORD, &new);
        assert!(written.is_ok(), "{written:?}");
        assert!(import(&file, PASSWORD, &new).unwrap_err().contains("already exists"));
        assert_eq!(std::fs::read_to_string(new.conn_dir.join("rclone.conf")).unwrap(), "rc");
        assert_eq!(std::fs::read_to_string(&new.session).unwrap(), "tg");
        assert_eq!(std::fs::read_to_string(&new.key_file).unwrap(), "KEY");
        let moved = Meta::open(&new.db).await.unwrap();
        assert_eq!(moved.bucket_connection("moved").await.unwrap(), None);
        assert!(moved.create_bucket("moved", None).await.map(|created| !created).unwrap(), "bucket came along");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&new.key_file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
