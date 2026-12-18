//! Storage connections added from the console. Profiles (kind, name, non-secret settings) live
//! in the metadata DB; secrets never do. They stay in owner-only files in one directory: a
//! Telegram session per Telegram connection, and one rclone config file encrypted with a
//! password derived from the master key. The master key itself comes from the environment or
//! from its own key file, and is never stored in the DB or in a backend.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::Mutex;
use tracing::warn;
use uuid::Uuid;

use crate::meta::{Meta, Profile};
use crate::store::BlobStore;
use crate::store::crypt::{EncryptedStore, MasterKey};
use crate::store::local::LocalStore;
use crate::store::rclone::{RcloneStore, rclone, run};
use crate::store::stores::{Opened, Stores};
use crate::store::telegram::{Login, MAX_SEGMENT, TelegramStore, is_bot_token};

const RCLONE_PASSWORD_DOMAIN: &[u8] = b"mys3tele/rclone-config/v1";
const NEED_KEY: &str = "set an encryption key first: this connection stores data with a third party";
/// A Telegram sign-in waiting for its code or password is dropped after this long.
const LOGIN_TTL: Duration = Duration::from_secs(600);
/// Generous: a first rclone call may refresh an OAuth token, and Telegram may ask us to wait.
const CHECK_TIMEOUT: Duration = Duration::from_secs(60);

fn err(e: impl Display) -> String {
    e.to_string()
}

fn text<'a>(cfg: &'a Value, key: &str) -> Result<&'a str, String> {
    cfg[key].as_str().ok_or_else(|| format!("connection setting {key:?} is missing"))
}

fn number(cfg: &Value, key: &str) -> Result<i64, String> {
    cfg[key].as_i64().ok_or_else(|| format!("connection setting {key:?} is missing"))
}

/// Shown in the console and logs: short, printable, no control characters.
pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.chars().count()) && !name.chars().any(char::is_control)
}

fn printable(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

/// A folder inside a local disk or a remote: relative pieces only, no `..` escapes.
fn valid_folder(folder: &str) -> bool {
    folder.is_empty() || (printable(folder, 512) && !folder.split('/').any(|part| part == ".."))
}

/// rclone backend types and option names are lowercase identifiers (`drive`, `secret_access_key`).
fn identifier(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn remove_session(path: &Path) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

/// Creates `path` with `contents`, readable by the owner only; fails if it exists.
pub fn write_new_secret(path: &Path, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(contents.as_ref())
}

struct Draft {
    name: String,
    api_id: i32,
    channel: i64,
    session: String,
    login: Login,
    expires: Instant,
}

/// The outcome of adding a connection: done, or a Telegram sign-in that needs another answer.
pub enum Added {
    Done(i64),
    Needs { draft: String, wants: &'static str, hint: Option<String> },
}

pub struct Connections {
    meta: Arc<Meta>,
    stores: Arc<Stores>,
    dir: PathBuf,
    key_file: PathBuf,
    /// The master key and where it came from ("environment" or "key file").
    key: RwLock<Option<(MasterKey, &'static str)>>,
    logins: Mutex<HashMap<String, Draft>>,
    /// Open Telegram stores by connection (`None`: the environment backend), for helper bots.
    pools: RwLock<HashMap<Option<i64>, Arc<TelegramStore>>>,
    /// Serialises changes to a pool's saved helper list.
    helpers_lock: Mutex<()>,
}

/// Settings row listing a Telegram store's helper bots, as a JSON array of `[name, session file]`.
fn helpers_key(conn: Option<i64>) -> String {
    conn.map_or_else(|| "telegram_helpers:env".to_owned(), |id| format!("telegram_helpers:{id}"))
}

impl Connections {
    pub fn new(meta: Arc<Meta>, stores: Arc<Stores>, dir: PathBuf, key_file: PathBuf, key: Option<(MasterKey, &'static str)>) -> Self {
        Self { meta, stores, dir, key_file, key: RwLock::new(key), logins: Mutex::default(), pools: RwLock::default(), helpers_lock: Mutex::default() }
    }

    pub fn stores(&self) -> &Arc<Stores> {
        &self.stores
    }

    pub fn key_source(&self) -> Option<&'static str> {
        self.key.read().expect("key lock").as_ref().map(|(_, source)| *source)
    }

    pub fn master(&self) -> Option<MasterKey> {
        self.key.read().expect("key lock").as_ref().map(|(key, _)| key.clone())
    }

    fn rclone_config(&self) -> PathBuf {
        self.dir.join("rclone.conf")
    }

    fn rclone_password(&self) -> Result<String, String> {
        self.master().map(|k| k.derive(RCLONE_PASSWORD_DOMAIN)).ok_or_else(|| NEED_KEY.into())
    }

    fn remote(id: i64) -> String {
        format!("mys3-{id}")
    }

    /// The directory for secrets, created owner-only.
    fn secrets_dir(&self) -> Result<&Path, String> {
        std::fs::create_dir_all(&self.dir).map_err(err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700)).map_err(err)?;
        }
        Ok(&self.dir)
    }

    /// Opens every saved connection. One that fails stays listed with its error.
    pub async fn open_all(&self) -> Result<(), String> {
        for profile in self.meta.connections().await.map_err(err)? {
            let opened = self.open(&profile).await;
            if let Err(e) = &opened {
                warn!(connection = %profile.name, "could not open connection: {e}");
            }
            self.stores.set(profile.id, opened);
        }
        Ok(())
    }

    async fn open(&self, p: &Profile) -> Opened {
        let cfg: Value = serde_json::from_str(&p.config).map_err(err)?;
        let master = self.master();
        let store: Arc<dyn BlobStore> = match p.kind.as_str() {
            "local" => Arc::new(LocalStore::new(text(&cfg, "dir")?).await.map_err(err)?),
            "rclone" => Arc::new(self.rclone_store(p.id, &cfg)?),
            "telegram" => {
                master.as_ref().ok_or(NEED_KEY)?;
                let api_id = i32::try_from(number(&cfg, "api_id")?).map_err(err)?;
                let session = self.dir.join(text(&cfg, "session")?);
                let store = Arc::new(TelegramStore::new(&session, api_id, number(&cfg, "channel")?, MAX_SEGMENT, 2).await.map_err(err)?);
                self.attach_pool(Some(p.id), Arc::clone(&store)).await?;
                store
            }
            other => return Err(format!("unknown connection kind {other:?}")),
        };
        Ok(match master {
            Some(key) => Arc::new(EncryptedStore::new(store, key)),
            None => store,
        })
    }

    /// The saved helper bots of `conn`, as `(name, session file)`.
    async fn helpers(&self, conn: Option<i64>) -> Result<Vec<(String, String)>, String> {
        let saved = self.meta.setting(&helpers_key(conn)).await.map_err(err)?;
        Ok(saved.and_then(|list| serde_json::from_str(&list).ok()).unwrap_or_default())
    }

    async fn save_helpers(&self, conn: Option<i64>, helpers: &[(String, String)]) -> Result<(), String> {
        self.meta.set_setting(&helpers_key(conn), &json!(helpers).to_string()).await.map_err(err)
    }

    /// Every saved helper bot, for the console.
    pub async fn bots(&self) -> Result<Vec<Value>, String> {
        let conns: Vec<Option<i64>> = self.pools.read().expect("pools lock").keys().copied().collect();
        let mut bots = Vec::new();
        for conn in conns {
            bots.extend(self.helpers(conn).await?.into_iter().map(|(name, _)| json!({ "connection": conn, "name": name })));
        }
        Ok(bots)
    }

    /// Makes `store` the pool for `conn` and adds its saved helper bots. A helper that fails to
    /// open or lost its channel rights is skipped (and stays listed, to be removed): the others
    /// still carry the load.
    pub async fn attach_pool(&self, conn: Option<i64>, store: Arc<TelegramStore>) -> Result<(), String> {
        for (name, session) in self.helpers(conn).await? {
            if let Err(e) = store.add_helper(&self.dir.join(&session)).await {
                warn!("helper bot {name} is left out: {e}");
            }
        }
        self.pools.write().expect("pools lock").insert(conn, store);
        Ok(())
    }

    /// Signs a bot in as a helper of Telegram connection `conn` (`None`: the environment
    /// backend) and keeps it for later starts. Returns the bot's `@username`.
    pub async fn add_bot(&self, conn: Option<i64>, api_hash: &str, token: &str) -> Result<String, String> {
        if !is_bot_token(token) || !printable(api_hash, 64) {
            return Err("give the API hash and a bot token (from @BotFather)".into());
        }
        let store = self.pools.read().expect("pools lock").get(&conn).cloned().ok_or("this is not an open Telegram connection")?;
        let session = format!("telegram-helper-{}.session", Uuid::new_v4());
        let path = self.secrets_dir()?.join(&session);
        let _guard = self.helpers_lock.lock().await;
        let result: Result<String, String> = async {
            Login::start(&path, store.api_id(), api_hash, token).await.map_err(err)?;
            let name = store.add_helper(&path).await.map_err(err)?;
            let mut helpers = self.helpers(conn).await?;
            helpers.push((name.clone(), session.clone()));
            self.save_helpers(conn, &helpers).await?;
            Ok(name)
        }
        .await;
        if result.is_err() {
            // shortcut: a bot already in the live pool when the save failed stays until restart.
            remove_session(&path);
        }
        result
    }

    /// Takes helper bot `name` off `conn`'s pool and deletes its session.
    pub async fn remove_bot(&self, conn: Option<i64>, name: &str) -> Result<(), String> {
        let _guard = self.helpers_lock.lock().await;
        let mut helpers = self.helpers(conn).await?;
        let at = helpers.iter().position(|(n, _)| n == name).ok_or("no such helper bot")?;
        let (_, session) = helpers.remove(at);
        self.save_helpers(conn, &helpers).await?;
        if let Some(store) = self.pools.read().expect("pools lock").get(&conn) {
            store.remove_helper(name);
        }
        remove_session(&self.dir.join(session));
        Ok(())
    }

    fn rclone_store(&self, id: i64, cfg: &Value) -> Result<RcloneStore, String> {
        let (kind, folder) = (text(cfg, "type")?, text(cfg, "folder")?);
        let label = if folder.is_empty() { format!("rclone {kind}") } else { format!("rclone {kind}, folder {folder}") };
        Ok(RcloneStore::new(self.rclone_config(), self.rclone_password()?, &Self::remote(id), folder, label))
    }

    /// Sets the master key once (generated when `provided` is `None`) and saves it to the key
    /// file. Returns a generated key so the user can keep a copy: without it, data is lost.
    pub async fn set_key(&self, provided: Option<&str>) -> Result<Option<String>, String> {
        if self.key_source().is_some() {
            return Err("an encryption key is already set".into());
        }
        let b64 = match provided {
            Some(key) => key.trim().to_owned(),
            None => {
                let mut bytes = [0u8; 32];
                getrandom::fill(&mut bytes).map_err(err)?;
                base64_simd::STANDARD.encode_to_string(bytes)
            }
        };
        let master = MasterKey::parse(&b64)?;
        // File first: a DB bound to a key that was never saved would refuse every key after.
        write_new_secret(&self.key_file, format!("{b64}\n")).map_err(|e| format!("cannot write {}: {e}", self.key_file.display()))?;
        if let Err(e) = master.bind(&self.meta).await {
            let _ = std::fs::remove_file(&self.key_file);
            return Err(e);
        }
        *self.key.write().expect("key lock") = Some((master, "key file"));
        // Connections that waited for a key can open now; the rest gain encryption for new data.
        self.open_all().await?;
        Ok(provided.is_none().then_some(b64))
    }

    /// Every connection with what the console shows about it.
    pub async fn list(&self) -> Result<Vec<Value>, String> {
        let profiles = self.meta.connections().await.map_err(err)?;
        Ok(profiles
            .into_iter()
            .map(|p| {
                let cfg: Value = serde_json::from_str(&p.config).unwrap_or_default();
                let detail = match p.kind.as_str() {
                    "local" => cfg["dir"].as_str().unwrap_or("?").to_owned(),
                    "rclone" => format!("{} {}", cfg["type"].as_str().unwrap_or("?"), cfg["folder"].as_str().unwrap_or("")),
                    "telegram" => format!("channel {}", cfg["channel"]),
                    _ => String::new(),
                };
                let error = match self.stores.opened(p.id) {
                    Some(Err(e)) => Some(e),
                    _ => None,
                };
                json!({ "id": p.id, "name": p.name, "kind": p.kind, "detail": detail.trim(), "buckets": p.buckets, "error": error })
            })
            .collect())
    }

    /// A live check: `Ok` describes what the connection reached.
    pub async fn check(&self, id: Option<i64>) -> Result<String, String> {
        let store = match id {
            None => self.stores.default_store().ok_or("no backend is configured by environment variables")?,
            Some(id) => self.stores.opened(id).ok_or("no such connection")??,
        };
        match tokio::time::timeout(CHECK_TIMEOUT, store.connection()).await {
            Err(_) => Err(format!("no answer within {}s", CHECK_TIMEOUT.as_secs())),
            Ok(None) => Ok("local directory".into()),
            Ok(Some(result)) => result.map_err(err),
        }
    }

    pub async fn add_local(&self, name: &str, dir: &str) -> Result<i64, String> {
        if !valid_name(name) || !printable(dir, 4096) {
            return Err("give a name (1-64 characters) and a directory".into());
        }
        let config = json!({ "dir": dir }).to_string();
        let id = self.meta.create_connection(name, "local", &config).await.map_err(err)?.ok_or("that name is taken")?;
        let profile = Profile { id, name: name.into(), kind: "local".into(), config, buckets: 0 };
        self.activate(profile, |_| {}).await
    }

    /// Opens and checks a new connection's backend; on failure the profile is removed again and
    /// `undo` cleans up whatever else was created for it.
    async fn activate(&self, profile: Profile, undo: impl FnOnce(&Self)) -> Result<i64, String> {
        let opened = self.open(&profile).await;
        self.stores.set(profile.id, opened);
        if let Err(e) = self.check(Some(profile.id)).await {
            self.stores.remove(profile.id);
            self.pools.write().expect("pools lock").remove(&Some(profile.id));
            let _ = self.meta.delete_connection(profile.id).await;
            undo(self);
            return Err(e);
        }
        Ok(profile.id)
    }

    /// Adds an rclone remote: `kind` is an rclone backend type (`drive`, `s3`, `dropbox`, ...)
    /// and `params` its options, as `rclone config create` takes them.
    pub async fn add_rclone(&self, name: &str, kind: &str, params: &BTreeMap<String, String>, folder: &str) -> Result<i64, String> {
        if !valid_name(name) {
            return Err("the name must be 1-64 printable characters".into());
        }
        if !identifier(kind, 32) || !valid_folder(folder) || params.len() > 32 {
            return Err("invalid remote type, folder or options".into());
        }
        if params.iter().any(|(k, v)| !identifier(k, 64) || v.len() > 16 * 1024 || v.chars().any(char::is_control)) {
            return Err("option names are lowercase identifiers and values are single-line text".into());
        }
        // These make rclone run a program on this server (e.g. sftp `ssh`, webdav `bearer_token_command`).
        if params.keys().any(|k| k == "ssh" || k.ends_with("_command")) {
            return Err("options that run programs on this server are not allowed".into());
        }
        let password = self.rclone_password()?;
        let config = self.rclone_config();
        self.secrets_dir()?;
        if !config.exists() {
            // Encrypt the config before it ever holds a credential.
            let mut cmd = rclone(&config, &password);
            run(cmd.args(["config", "encryption", "set", "--password-command", "printenv RCLONE_CONFIG_PASS"])).await.map_err(err)?;
        }
        let cfg = json!({ "type": kind, "folder": folder });
        let settings = cfg.to_string();
        let id = self.meta.create_connection(name, "rclone", &settings).await.map_err(err)?.ok_or("that name is taken")?;
        let remote = Self::remote(id);
        let mut cmd = rclone(&config, &password);
        cmd.args(["config", "create", &remote, kind]).args(params.iter().map(|(k, v)| format!("{k}={v}")));
        let created = run(cmd.args(["--non-interactive", "--obscure"])).await;
        let delete_remote = |me: &Self| {
            let mut cmd = rclone(&me.rclone_config(), &password);
            cmd.args(["config", "delete", &remote]);
            tokio::spawn(async move { run(&mut cmd).await });
        };
        if let Err(e) = created {
            let _ = self.meta.delete_connection(id).await;
            delete_remote(self);
            return Err(e.to_string());
        }
        if let Ok(store) = self.rclone_store(id, &cfg) {
            let _ = store.prepare().await; // the check below reports a folder that cannot be made
        }
        let profile = Profile { id, name: name.into(), kind: "rclone".into(), config: settings, buckets: 0 };
        self.activate(profile, delete_remote).await
    }

    /// Starts adding a Telegram channel, signed in with a bot token (done at once) or a phone
    /// number (then the code Telegram sends, and maybe the 2FA password, via `answer`).
    pub async fn add_telegram(&self, name: &str, api_id: i32, api_hash: &str, channel: i64, login: &str) -> Result<Added, String> {
        self.key_source().ok_or(NEED_KEY)?;
        if !valid_name(name) {
            return Err("the name must be 1-64 printable characters".into());
        }
        if api_hash.len() != 32 || !api_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            let got = api_hash.chars().count();
            return Err(format!("the API hash is \"App api_hash\" from my.telegram.org: 32 characters, 0-9 and a-f (got {got} characters)"));
        }
        if !printable(login, 128) {
            return Err("give a bot token (from @BotFather) or a phone number".into());
        }
        if self.meta.connections().await.map_err(err)?.iter().any(|p| p.name == name) {
            return Err("that name is taken".into());
        }
        let session = format!("telegram-{}.session", Uuid::new_v4());
        let path = self.secrets_dir()?.join(&session);
        match Login::start(&path, api_id, api_hash, login).await {
            Ok(None) => self.finish_telegram(name, api_id, channel, &session).await.map(Added::Done),
            Ok(Some(login)) => Ok(self.park(Uuid::new_v4().to_string(), Draft { name: name.into(), api_id, channel, session, login, expires: Instant::now() + LOGIN_TTL }).await),
            Err(e) => {
                remove_session(&path);
                Err(e.to_string())
            }
        }
    }

    /// Keeps a sign-in waiting for its next answer under `id`, and drops expired ones.
    async fn park(&self, id: String, draft: Draft) -> Added {
        let (wants, hint) = draft.login.wants();
        let mut logins = self.logins.lock().await;
        for (_, stale) in logins.extract_if(|_, d| d.expires < Instant::now()) {
            remove_session(&self.dir.join(&stale.session));
        }
        logins.insert(id.clone(), draft);
        Added::Needs { draft: id, wants, hint }
    }

    /// Answers a Telegram sign-in step started by `add_telegram`.
    pub async fn answer(&self, draft: &str, answer: &str) -> Result<Added, String> {
        let taken = self.logins.lock().await.remove(draft).filter(|d| d.expires >= Instant::now());
        let Draft { name, api_id, channel, session, login, .. } = taken.ok_or("this sign-in expired; start again")?;
        let expires = Instant::now() + LOGIN_TTL;
        match login.answer(answer).await {
            Ok(None) => self.finish_telegram(&name, api_id, channel, &session).await.map(Added::Done),
            Ok(Some(login)) => Ok(self.park(draft.to_owned(), Draft { name, api_id, channel, session, login, expires }).await),
            Err((Some(login), e)) => {
                // Same id: the console retries with the draft it already holds.
                self.park(draft.to_owned(), Draft { name, api_id, channel, session, login, expires }).await;
                Err(format!("{e}; try again"))
            }
            Err((None, e)) => {
                remove_session(&self.dir.join(&session));
                Err(e)
            }
        }
    }

    async fn finish_telegram(&self, name: &str, api_id: i32, channel: i64, session: &str) -> Result<i64, String> {
        let config = json!({ "api_id": api_id, "channel": channel, "session": session }).to_string();
        let path = self.dir.join(session);
        let Some(id) = self.meta.create_connection(name, "telegram", &config).await.map_err(err)? else {
            remove_session(&path);
            return Err("that name is taken".into());
        };
        let profile = Profile { id, name: name.into(), kind: "telegram".into(), config, buckets: 0 };
        self.activate(profile, |_| remove_session(&path)).await
    }

    /// Removes a connection no bucket or blob uses any more, with its secrets.
    pub async fn delete(&self, id: i64) -> Result<(), String> {
        let profile = self.meta.connections().await.map_err(err)?.into_iter().find(|p| p.id == id).ok_or("no such connection")?;
        if !self.meta.delete_connection(id).await.map_err(err)? {
            return Err("this connection still holds data: delete its buckets first (queued deletes finish within minutes)".into());
        }
        self.stores.remove(id);
        self.pools.write().expect("pools lock").remove(&Some(id));
        let cfg: Value = serde_json::from_str(&profile.config).unwrap_or_default();
        match profile.kind.as_str() {
            "telegram" => {
                remove_session(&self.dir.join(cfg["session"].as_str().unwrap_or_default()));
                for (_, session) in self.helpers(Some(id)).await.unwrap_or_default() {
                    remove_session(&self.dir.join(session));
                }
                // IDs can be reused by the next connection: it must not inherit these bots.
                let _ = self.meta.set_setting(&helpers_key(Some(id)), "[]").await;
            }
            "rclone" => {
                if let Ok(password) = self.rclone_password() {
                    let _ = run(rclone(&self.rclone_config(), &password).args(["config", "delete", &Self::remote(id)])).await;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    async fn connections(key: Option<&str>) -> (Connections, PathBuf) {
        let dir = std::env::temp_dir().join(format!("mys3tele-conns-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let meta = Arc::new(Meta::open(":memory:").await.unwrap());
        let key = key.map(|k| (MasterKey::parse(k).unwrap(), "environment"));
        let c = Connections::new(meta, Arc::new(Stores::new(None)), dir.join("secrets"), dir.join("mys3tele.key"), key);
        (c, dir)
    }

    #[tokio::test]
    async fn local_connections_open_check_and_refuse_bad_input() {
        let (c, dir) = connections(None).await;
        let id = c.add_local("disk", dir.join("blobs").to_str().unwrap()).await.unwrap();
        assert_eq!(c.check(Some(id)).await.unwrap(), "local directory");
        assert_eq!(c.stores().fallback(), Some(Some(id)));
        assert!(c.add_local("disk", "/elsewhere").await.unwrap_err().contains("taken"));
        assert!(c.add_local("", "/x").await.is_err());
        assert!(c.add_local("ok", "a\nb").await.is_err());

        c.meta.create_bucket("photos", Some(id)).await.unwrap();
        assert!(c.delete(id).await.unwrap_err().contains("still holds data"));
        assert!(c.meta.delete_bucket("photos").await.unwrap());
        c.delete(id).await.unwrap();
        assert!(c.check(Some(id)).await.is_err(), "gone from the router too");
    }

    #[tokio::test]
    async fn third_party_connections_need_the_key_and_valid_options() {
        let (c, _) = connections(None).await;
        let opts = BTreeMap::new();
        assert_eq!(c.add_rclone("drive", "drive", &opts, "").await.unwrap_err(), NEED_KEY);
        let hash = "0123456789abcdef0123456789abcdef";
        assert!(matches!(c.add_telegram("tg", 1, hash, -100, "123:abc").await, Err(e) if e == NEED_KEY));

        let (c, _) = connections(Some(KEY)).await;
        for (kind, key, folder) in [("Drive", "token", ""), ("drive", "a-b", ""), ("drive", "token", "../up"), ("s3;rm", "x", "")] {
            let opts = BTreeMap::from([(key.to_owned(), "v".to_owned())]);
            assert!(c.add_rclone("x", kind, &opts, folder).await.is_err(), "{kind} {key} {folder}");
        }
        for key in ["ssh", "bearer_token_command"] {
            let runs_program = BTreeMap::from([(key.to_owned(), "sh -c id".to_owned())]);
            assert!(c.add_rclone("x", "sftp", &runs_program, "").await.unwrap_err().contains("run programs"), "{key}");
        }
        let newline = BTreeMap::from([("token".to_owned(), "a\nb".to_owned())]);
        assert!(c.add_rclone("x", "drive", &newline, "").await.is_err());
        assert!(c.add_telegram("tg", 1, "not-hex", -100, "123:abc").await.is_err());
        assert!(c.meta.connections().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_key_is_set_once_saved_owner_only_and_bound_to_the_db() {
        let (mut c, dir) = connections(None).await;
        assert!(c.set_key(Some("not a key")).await.is_err());
        c.key_file = dir.join("missing-dir").join("mys3tele.key");
        assert!(c.set_key(None).await.unwrap_err().contains("cannot write"));
        assert_eq!(c.meta.setting("encryption_key_check").await.unwrap(), None, "an unsaved key must not bind the DB");
        c.key_file = dir.join("mys3tele.key");
        let generated = c.set_key(None).await.unwrap().expect("a generated key is returned once");
        let saved = std::fs::read_to_string(dir.join("mys3tele.key")).unwrap();
        assert_eq!(saved.trim(), generated);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join("mys3tele.key")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(c.key_source(), Some("key file"));
        assert!(c.set_key(Some(KEY)).await.unwrap_err().contains("already set"));
        assert!(MasterKey::parse(KEY).unwrap().bind(&c.meta).await.is_err(), "the DB now refuses another key");
    }

    #[tokio::test]
    async fn rclone_connections_round_trip_with_an_encrypted_config() {
        if std::process::Command::new("rclone").arg("version").output().is_err() {
            return eprintln!("rclone not installed; skipping");
        }
        let (c, dir) = connections(Some(KEY)).await;
        let folder = dir.join("remote-data");
        let id = c.add_rclone("disk via rclone", "local", &BTreeMap::new(), folder.to_str().unwrap()).await.unwrap();
        let config = std::fs::read_to_string(c.rclone_config()).unwrap();
        assert!(config.starts_with("# Encrypted rclone configuration File"), "{config}");
        assert!(c.check(Some(id)).await.unwrap().starts_with("rclone local"));

        let body = futures::StreamExt::boxed(futures::stream::once(async { Ok(bytes::Bytes::from_static(b"secret")) }));
        c.stores().put(Some(id), body, 6).await.unwrap();
        let stored: Vec<_> = std::fs::read_dir(&folder).unwrap().map(|e| std::fs::read(e.unwrap().path()).unwrap()).collect();
        assert!(stored.iter().all(|b| !b.windows(6).any(|w| w == b"secret")), "data is encrypted before rclone sees it");

        let bad = c.add_rclone("broken", "local", &BTreeMap::new(), "/proc/mys3tele-cannot-exist").await;
        assert!(bad.is_err());
        assert_eq!(c.meta.connections().await.unwrap().len(), 1, "a failed connection leaves no profile");
    }
}
