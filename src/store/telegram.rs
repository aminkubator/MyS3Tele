//! Blobs as documents in one private Telegram channel, via MTProto (bot or user account).
//!
//! A blob is one or more channel messages ("segments"), because Telegram caps a
//! single file at 4000 parts x 512 KiB (~2000 MiB) for normal accounts and 8000
//! parts (~4000 MiB) for Premium. Blob ref format: `msg_id:len,msg_id:len,...`.
//!
//! A store may have helper bots, admins of the same channel: transfers rotate over all
//! accounts, and one waiting out a flood limit is skipped until it may call again. Message IDs
//! belong to the channel, so any account reads any segment.

use std::error::Error;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::{StreamExt, TryStreamExt, stream};
use grammers_client::media::Media;
use grammers_client::message::InputMessage;
use grammers_client::client::{LoginToken, PasswordToken};
use grammers_client::sender::RpcError;
use grammers_client::{Client, InvocationError, SenderPool, SignInError};
use grammers_session::Session;
use grammers_session::storages::SqliteSession;
use grammers_session::types::{PeerId, PeerRef};
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;
use tokio_util::io::StreamReader;
use uuid::Uuid;

use super::{BlobStore, ByteStream, POINTER_TAG, plan_reads};

type BoxError = Box<dyn Error + Send + Sync>;

/// Telegram's largest file part, also grammers' default download chunk (not exported by grammers).
const CHUNK: u64 = 512 * 1024;
/// Largest segment a non-Premium account can upload (4000 parts x 512 KiB).
pub const MAX_SEGMENT: u64 = 4000 * CHUNK;
const ALL_RESTING: &str = "every Telegram account of this connection is waiting out a flood limit or lost its channel rights";
/// How long an account that lost its channel rights is skipped before it is tried again.
const NO_RIGHTS_REST: Duration = Duration::from_secs(600);

/// One signed-in account (the store's own, or a helper bot) and its view of the channel.
struct Member {
    client: Client,
    channel: PeerRef,
    /// `@username`, for the connection check.
    name: String,
    /// Cap concurrent transfers per account to keep clear of FloodWait. Separate, so a slow
    /// client-paced upload never holds up downloads.
    upload_permits: Semaphore,
    download_permits: Semaphore,
    /// Set by a flood wait longer than grammers sleeps through; the account is skipped until then.
    resting_until: Mutex<Option<Instant>>,
}

pub struct TelegramStore {
    /// The store's own account first: it owns the pinned backup pointer. Helper bots follow.
    members: RwLock<Vec<Arc<Member>>>,
    next: AtomicUsize,
    api_id: i32,
    channel_id: i64,
    segment: u64,
    concurrency: usize,
}

/// The session file holds the account's auth key: whoever reads it controls the account.
fn restrict_to_owner(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

async fn connect(session_path: &Path, api_id: i32) -> Result<(Client, Arc<SqliteSession>), BoxError> {
    let session = Arc::new(SqliteSession::open(session_path).await?);
    restrict_to_owner(session_path)?;
    let SenderPool { runner, handle, .. } = SenderPool::new(Arc::clone(&session), api_id);
    tokio::spawn(runner.run());
    Ok((Client::new(handle), session))
}

impl Member {
    async fn open(session_path: &Path, api_id: i32, channel_id: i64, concurrency: usize) -> Result<Self, BoxError> {
        let (client, session) = connect(session_path, api_id).await?;
        if !client.is_authorized().await? {
            return Err("Telegram session is not logged in; run `mys3tele login` first".into());
        }
        let peer_id = PeerId::from_bot_api_dialog_id(channel_id).ok_or("MYS3_TG_CHANNEL is not a valid channel id")?;
        let channel = match session.peer_ref(peer_id).await? {
            Some(peer) => peer,
            None => match client.resolve_peer(peer_id.to_ambient_ref()).await {
                // Bots may reference a channel they belong to without an access hash.
                Ok(peer) => peer.to_ref().await?.ok_or("channel found but not usable")?,
                // User accounts need the hash, which the dialog list provides.
                Err(e) => find_in_dialogs(&client, peer_id)
                    .await
                    .map_err(|d| format!("cannot open channel {channel_id}: {e} (dialog lookup: {d})"))?,
            },
        };
        let me = client.get_me().await?;
        let name = me.username().map_or_else(|| me.full_name(), |u| format!("@{u}"));
        Ok(Self {
            client,
            channel,
            name,
            upload_permits: Semaphore::new(concurrency),
            download_permits: Semaphore::new(concurrency),
            resting_until: Mutex::new(None),
        })
    }

    /// A helper must be a bot that can post and delete in the channel; one message checks both.
    async fn verify(&self) -> Result<(), BoxError> {
        if !self.client.get_me().await?.is_bot() {
            return Err("only bots can help a connection; give a bot token".into());
        }
        let probe = self.client.send_message(self.channel, InputMessage::new().text("mys3tele: checking this bot can post and delete")).await;
        let probe = probe.map_err(|e| format!("{} cannot post in the channel (make it an admin who can post and delete messages): {e}", self.name))?;
        self.delete_messages(&[probe.id()]).await.map_err(|e| format!("{} cannot delete in the channel (make it an admin who can delete messages): {e}", self.name))?;
        Ok(())
    }

    fn resting(&self) -> bool {
        self.resting_until.lock().expect("rest lock").is_some_and(|until| until > Instant::now())
    }

    fn rest(&self, e: io::Error, how_long: Duration) -> io::Error {
        *self.resting_until.lock().expect("rest lock") = Some(Instant::now() + how_long);
        io::Error::new(io::ErrorKind::ResourceBusy, e)
    }

    /// Passes `e` on. A flood wait also rests this account and becomes `ResourceBusy`, which the
    /// S3 layer answers with `503 SlowDown`: S3 SDKs retry that, and the retry gets another account.
    fn throttled(&self, e: io::Error) -> io::Error {
        match flood_wait(&e) {
            Some(secs) => self.rest(e, Duration::from_secs(secs.into())),
            None => e,
        }
    }

    /// Like `throttled`, for transfers: an account that can no longer post to or read the channel
    /// (e.g. a bot removed from its admins) is also skipped for a while, so it does not fail
    /// every request that lands on it. Not for deletes: a plain member may delete only its own.
    fn transfer_failed(&self, e: io::Error) -> io::Error {
        if lost_rights(&e) { self.rest(e, NO_RIGHTS_REST) } else { self.throttled(e) }
    }

    async fn delete_messages(&self, ids: &[i32]) -> io::Result<()> {
        for batch in ids.chunks(100) {
            // Telegram deletes at most 100 channel messages per call.
            self.client.delete_messages(self.channel, batch).await.map_err(|e| self.throttled(io::Error::other(e)))?;
        }
        Ok(())
    }

    /// The pinned message when it is our backup pointer.
    async fn our_pinned(&self) -> io::Result<Option<grammers_client::message::Message>> {
        match self.client.get_pinned_message(self.channel).await {
            Ok(pinned) => Ok(pinned.filter(|m| m.text().starts_with(POINTER_TAG))),
            // A channel that never had a pinned message answers this instead of an empty list.
            Err(e) if e.is("MESSAGE_IDS_EMPTY") => Ok(None),
            Err(e) => Err(io::Error::other(e)),
        }
    }

    async fn upload_segment(&self, reader: &mut (impl tokio::io::AsyncRead + Unpin), len: u64) -> io::Result<i32> {
        let mut segment = reader.take(len);
        let name = format!("{}.bin", Uuid::new_v4());
        let uploaded = self.client.upload_stream(&mut segment, len as usize, name).await?;
        let msg = self
            .client
            .send_message(self.channel, InputMessage::new().document(uploaded))
            .await
            .map_err(io::Error::other)?;
        Ok(msg.id())
    }
}

impl TelegramStore {
    pub async fn new(
        session_path: &Path,
        api_id: i32,
        channel_id: i64,
        segment: u64,
        concurrency: usize,
    ) -> Result<Self, BoxError> {
        if !(1..=MAX_SEGMENT).contains(&segment) {
            return Err(format!("segment size must be 1..={MAX_SEGMENT} bytes").into());
        }
        let concurrency = concurrency.max(1);
        let own = Member::open(session_path, api_id, channel_id, concurrency).await?;
        Ok(Self { members: RwLock::new(vec![Arc::new(own)]), next: AtomicUsize::new(0), api_id, channel_id, segment, concurrency })
    }

    pub fn api_id(&self) -> i32 {
        self.api_id
    }

    /// Adds a signed-in helper bot, after checking with one message that it is a bot that can
    /// post to and delete from the channel (also at every start: its rights may have changed).
    /// Returns its `@username`.
    pub async fn add_helper(&self, session_path: &Path) -> Result<String, BoxError> {
        let helper = Member::open(session_path, self.api_id, self.channel_id, self.concurrency).await?;
        helper.verify().await?;
        let name = helper.name.clone();
        let mut members = self.members.write().expect("members lock");
        if members.iter().any(|m| m.name == name) {
            return Err(format!("{name} already works for this connection").into());
        }
        members.push(Arc::new(helper));
        Ok(name)
    }

    /// Drops helper `name` from the pool (transfers it is running finish).
    pub fn remove_helper(&self, name: &str) {
        let mut members = self.members.write().expect("members lock");
        if let Some(at) = members.iter().skip(1).position(|m| m.name == name) {
            members.remove(at + 1);
        }
    }

    fn own(&self) -> Arc<Member> {
        Arc::clone(&self.members.read().expect("members lock")[0])
    }

    /// The next account in turn that is not resting.
    fn pick(&self) -> io::Result<Arc<Member>> {
        let members = self.members.read().expect("members lock");
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        (0..members.len())
            .map(|i| &members[(start + i) % members.len()])
            .find(|m| !m.resting())
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::ResourceBusy, ALL_RESTING))
    }
}

fn rpc_error(e: &io::Error) -> Option<&RpcError> {
    match e.get_ref()?.downcast_ref::<InvocationError>()? {
        InvocationError::Rpc(rpc) => Some(rpc),
        _ => None,
    }
}

/// Whether `e` says this account may no longer post to or read the channel.
fn lost_rights(e: &io::Error) -> bool {
    rpc_error(e).is_some_and(|rpc| ["CHAT_WRITE_FORBIDDEN", "CHAT_ADMIN_REQUIRED", "CHANNEL_PRIVATE", "USER_BANNED_IN_CHANNEL"].contains(&rpc.name.as_str()))
}

/// How long Telegram asks to wait, when `e` is a flood wait.
fn flood_wait(e: &io::Error) -> Option<u32> {
    rpc_error(e).filter(|rpc| rpc.name.starts_with("FLOOD")).map(|rpc| rpc.value.unwrap_or(1))
}

/// The session only knows peers it has seen; walk the dialogs once to learn the channel.
async fn find_in_dialogs(client: &Client, id: PeerId) -> Result<PeerRef, BoxError> {
    let mut dialogs = client.iter_dialogs();
    while let Some(dialog) = dialogs.next().await? {
        if dialog.peer().id() == id {
            return dialog.peer().to_ref().await?.ok_or_else(|| "channel found but not usable".into());
        }
    }
    Err("channel not found in this account's dialogs; join it first".into())
}

fn parse_ref(blob: &str) -> io::Result<Vec<(i32, u64)>> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "bad telegram blob ref");
    if blob.is_empty() {
        return Ok(Vec::new());
    }
    blob.split(',')
        .map(|seg| {
            let (id, len) = seg.split_once(':').ok_or_else(bad)?;
            Ok((id.parse().map_err(|_| bad())?, len.parse().map_err(|_| bad())?))
        })
        .collect()
}

fn format_ref(segments: &[(i32, u64)]) -> String {
    segments.iter().map(|(id, len)| format!("{id}:{len}")).collect::<Vec<_>>().join(",")
}

#[async_trait::async_trait]
impl BlobStore for TelegramStore {
    async fn put(&self, data: ByteStream, size: u64) -> io::Result<String> {
        let member = self.pick()?;
        let _permit = member.upload_permits.acquire().await.map_err(io::Error::other)?;
        let mut reader = StreamReader::new(data);
        let mut segments = Vec::new();
        let result = async {
            let mut left = size;
            while left > 0 {
                let len = left.min(self.segment);
                segments.push((member.upload_segment(&mut reader, len).await?, len));
                left -= len;
            }
            if reader.read(&mut [0]).await? != 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "body longer than declared size"));
            }
            Ok(())
        }
        .await;
        if let Err(e) = result {
            let _ = member.delete_messages(&segments.iter().map(|s| s.0).collect::<Vec<_>>()).await;
            return Err(member.transfer_failed(e));
        }
        Ok(format_ref(&segments))
    }

    async fn get(&self, blob: &str, offset: u64, len: u64) -> io::Result<ByteStream> {
        let segments = parse_ref(blob)?;
        let sizes: Vec<u64> = segments.iter().map(|s| s.1).collect();
        let reads: Vec<_> = plan_reads(&sizes, offset..offset + len).into_iter().map(|(i, off, n)| (segments[i].0, off, n)).collect();
        let member = self.pick()?;
        // Segments are opened lazily, so each one gets a fresh file_reference.
        Ok(stream::iter(reads)
            .then(move |(msg_id, off, n)| read_segment(Arc::clone(&member), msg_id, off, n))
            .try_flatten()
            .boxed())
    }

    /// Helper bots first: they are admins, while the store's own account may be a plain member
    /// that can delete only its own messages.
    async fn delete(&self, blobs: &[String]) -> io::Result<()> {
        let mut ids = Vec::new();
        for blob in blobs {
            ids.extend(parse_ref(blob)?.into_iter().map(|s| s.0));
        }
        let members = self.members.read().expect("members lock").clone();
        let mut last = None;
        for member in members.iter().skip(1).chain(members.first()).filter(|m| !m.resting()) {
            match member.delete_messages(&ids).await {
                Ok(()) => return Ok(()),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::ResourceBusy, ALL_RESTING)))
    }

    async fn connection(&self) -> Option<io::Result<String>> {
        let own = self.own();
        let check = async {
            let me = own.client.get_me().await.map_err(io::Error::other)?;
            let channel = own.client.resolve_peer(own.channel).await.map_err(io::Error::other)?;
            let kind = if me.is_bot() { "bot" } else { "user" };
            let mut detail = format!("{kind} {}, channel \"{}\"", own.name, channel.name().unwrap_or("?"));
            let helpers: Vec<String> = self.members.read().expect("members lock")[1..]
                .iter()
                .map(|m| if m.resting() { format!("{} (waiting out a flood limit)", m.name) } else { m.name.clone() })
                .collect();
            if !helpers.is_empty() {
                detail.push_str(&format!(", helper bots: {}", helpers.join(", ")));
            }
            Ok(detail)
        };
        Some(check.await)
    }

    /// The channel's pinned message, if it is ours (the user may pin other things).
    async fn pointer(&self) -> io::Result<Option<String>> {
        Ok(self.own().our_pinned().await?.map(|m| m.text().to_owned()))
    }

    /// Edits our pinned message in place, so routine backups add no "pinned" service messages.
    /// Always the store's own account: only a message's author may edit it.
    async fn set_pointer(&self, text: &str) -> io::Result<()> {
        debug_assert!(text.starts_with(POINTER_TAG));
        let own = self.own();
        match own.our_pinned().await? {
            Some(msg) => own.client.edit_message(own.channel, msg.id(), InputMessage::new().text(text)).await,
            None => {
                let msg = own.client.send_message(own.channel, InputMessage::new().text(text)).await.map_err(io::Error::other)?;
                own.client.pin_message(own.channel, msg.id()).await
            }
        }
        .map_err(io::Error::other)
    }
}

/// Streams `len` bytes from `offset` of the document in message `msg_id`.
async fn read_segment(member: Arc<Member>, msg_id: i32, offset: u64, len: u64) -> io::Result<ByteStream> {
    let msgs = member.client.get_messages_by_id(member.channel, &[msg_id]).await.map_err(|e| member.transfer_failed(io::Error::other(e)))?;
    let media: Media = msgs
        .into_iter()
        .flatten()
        .next()
        .and_then(|m| m.media())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("telegram message {msg_id} has no media")))?;
    // upload.getFile needs 4 KiB-aligned offsets: start at the chunk holding `offset`.
    let iter = member.client.iter_download(&media).skip_chunks((offset / CHUNK) as i32);
    let skip = (offset % CHUNK) as usize;
    Ok(stream::try_unfold((iter, skip, len, member), |(mut iter, skip, left, member)| async move {
        if left == 0 {
            return Ok(None);
        }
        // Hold a permit per API call, not per response, so slow clients do not starve others.
        let chunk = {
            let _permit = member.download_permits.acquire().await.map_err(io::Error::other)?;
            iter.next().await.map_err(|e| member.transfer_failed(io::Error::other(e)))?
        };
        let mut chunk = chunk.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "telegram file ended early"))?;
        chunk.drain(..skip.min(chunk.len()));
        chunk.truncate(left.min(chunk.len() as u64) as usize);
        let left = left - chunk.len() as u64;
        Ok(Some((Bytes::from(chunk), (iter, 0, left, member))))
    })
    .boxed())
}

/// A sign-in that still needs the login code Telegram sent, or the account's 2FA password.
pub struct Login {
    client: Client,
    /// Always `Some` between calls; taken while `answer` runs.
    step: Option<Step>,
}

enum Step {
    Code(LoginToken),
    Password(PasswordToken),
}

impl Drop for Login {
    fn drop(&mut self) {
        self.client.disconnect();
    }
}

impl Login {
    /// Signs `session_path` in with a bot token, or starts a phone sign-in. `Ok(None)` means
    /// signed in (a bot, or a session that already was).
    pub async fn start(session_path: &Path, api_id: i32, api_hash: &str, phone_or_bot_token: &str) -> Result<Option<Self>, BoxError> {
        let (client, _) = connect(session_path, api_id).await?;
        let signed_in = async {
            if client.is_authorized().await? {
                return Ok(None);
            }
            if is_bot_token(phone_or_bot_token) {
                client.bot_sign_in(phone_or_bot_token, api_hash).await?;
                return Ok(None);
            }
            Ok::<_, BoxError>(Some(client.request_login_code(phone_or_bot_token, api_hash).await?))
        };
        match signed_in.await {
            Ok(Some(token)) => Ok(Some(Self { client, step: Some(Step::Code(token)) })),
            other => {
                client.disconnect();
                other.map(|_| None)
            }
        }
    }

    /// What `answer` expects next: `"code"` or `"password"` (with the account's hint, if any).
    pub fn wants(&self) -> (&'static str, Option<String>) {
        match self.step.as_ref().expect("login step") {
            Step::Code(_) => ("code", None),
            Step::Password(token) => ("password", token.hint().map(str::to_owned)),
        }
    }

    /// Answers what `wants` asked. `Ok(None)`: signed in. `Err((Some(login), _))`: a wrong code
    /// or password, so the same step can be tried again.
    pub async fn answer(mut self, answer: &str) -> Result<Option<Self>, (Option<Self>, String)> {
        let result = match self.step.take().expect("login step") {
            Step::Code(token) => match self.client.sign_in(&token, answer.trim()).await {
                Err(SignInError::PasswordRequired(password)) => {
                    self.step = Some(Step::Password(password));
                    return Ok(Some(self));
                }
                Err(SignInError::InvalidCode) => {
                    self.step = Some(Step::Code(token));
                    return Err((Some(self), "wrong login code".into()));
                }
                other => other,
            },
            Step::Password(token) => match self.client.check_password(token, answer).await {
                Err(SignInError::InvalidPassword(token)) => {
                    self.step = Some(Step::Password(token));
                    return Err((Some(self), "wrong 2FA password".into()));
                }
                other => other,
            },
        };
        result.map(|_| None).map_err(|e| (None, e.to_string()))
    }
}

/// Interactive one-time login that stores the MTProto session on disk.
pub async fn login(session_path: &Path, api_id: i32, api_hash: &str) -> Result<(), BoxError> {
    // Read from a prompt, not argv or env, so the bot token stays out of shell history.
    // shortcut: the bot token and 2FA password are echoed on the terminal; use a no-echo prompt if this runs on shared screens.
    let first = prompt("Phone number (international format) or bot token: ")?;
    let mut pending = Login::start(session_path, api_id, api_hash, &first).await?;
    while let Some(login) = pending {
        let (wants, hint) = login.wants();
        let answer = prompt(&format!("{}{}: ", if wants == "code" { "Login code" } else { "2FA password" },
            hint.map(|h| format!(" (hint: {h})")).unwrap_or_default()))?;
        pending = match login.answer(&answer).await {
            Ok(next) => next,
            Err((Some(retry), e)) => {
                eprintln!("{e}, try again");
                Some(retry)
            }
            Err((None, e)) => return Err(e.into()),
        };
    }
    let (client, _) = connect(session_path, api_id).await?;
    let me = client.get_me().await?;
    client.disconnect();
    println!("Logged in as {} (@{}). Session saved to {}", me.full_name(), me.username().unwrap_or("?"), session_path.display());
    Ok(())
}

/// Bot tokens look like `123456:ABC-def_...`; phone numbers never contain `:`.
pub fn is_bot_token(input: &str) -> bool {
    input.split_once(':').is_some_and(|(id, secret)| {
        !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) && !secret.is_empty()
            && secret.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

fn prompt(message: &str) -> io::Result<String> {
    print!("{message}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rpc(message: &str) -> io::Error {
        let tl = grammers_client::tl::types::RpcError { error_code: 420, error_message: message.into() };
        io::Error::other(InvocationError::Rpc(tl.into()))
    }

    /// An account that never connects: enough to test the choice between accounts.
    fn offline(name: &str) -> Arc<Member> {
        let pool = SenderPool::new(Arc::new(grammers_session::storages::MemorySession::default()), 1);
        Arc::new(Member {
            client: Client::new(pool.handle),
            channel: PeerId::from_bot_api_dialog_id(-1001234567890).unwrap().to_ambient_ref(),
            name: name.into(),
            upload_permits: Semaphore::new(1),
            download_permits: Semaphore::new(1),
            resting_until: Mutex::new(None),
        })
    }

    #[test]
    fn flood_waits_are_recognised() {
        assert_eq!(flood_wait(&rpc("FLOOD_WAIT_3600")), Some(3600));
        assert_eq!(flood_wait(&rpc("FLOOD_PREMIUM_WAIT_5")), Some(5));
        assert_eq!(flood_wait(&rpc("CHAT_WRITE_FORBIDDEN")), None);
        assert_eq!(flood_wait(&io::Error::other("network down")), None);
        assert!(lost_rights(&rpc("CHAT_WRITE_FORBIDDEN")));
        assert!(!lost_rights(&rpc("FLOOD_WAIT_5")));
    }

    #[tokio::test]
    async fn transfers_rotate_and_skip_accounts_waiting_out_a_flood() {
        let store = TelegramStore {
            members: RwLock::new(vec![offline("own"), offline("@a"), offline("@b")]),
            next: AtomicUsize::new(0),
            api_id: 1,
            channel_id: -1001234567890,
            segment: MAX_SEGMENT,
            concurrency: 1,
        };
        let names = |n: usize| (0..n).map(|_| store.pick().unwrap().name.clone()).collect::<Vec<_>>();
        assert_eq!(names(4), ["own", "@a", "@b", "own"]);
        let a = Arc::clone(&store.members.read().unwrap()[1]);
        assert_eq!(a.throttled(rpc("FLOOD_WAIT_60")).kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(a.throttled(io::Error::other("network down")).kind(), io::ErrorKind::Other, "only floods rest an account");
        assert!(!names(6).contains(&"@a".to_owned()), "a resting account is skipped");
        let b = Arc::clone(&store.members.read().unwrap()[2]);
        assert_eq!(b.transfer_failed(rpc("CHAT_WRITE_FORBIDDEN")).kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(names(4), ["own"; 4], "an account that lost its rights is skipped too");
        store.remove_helper("@a");
        store.remove_helper("own");
        assert_eq!(store.members.read().unwrap().len(), 2, "only helpers can be removed");
        for m in store.members.read().unwrap().iter() {
            m.throttled(rpc("FLOOD_WAIT_60"));
        }
        assert_eq!(store.pick().err().map(|e| e.kind()), Some(io::ErrorKind::ResourceBusy), "all resting: tell the client to slow down");
    }

    #[cfg(unix)]
    #[test]
    fn session_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("mys3tele-session-{}", Uuid::new_v4()));
        std::fs::write(&path, b"").unwrap();
        restrict_to_owner(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn bot_token_detection() {
        assert!(is_bot_token("123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"));
        for not_bot in ["+6281234567890", "081234567890", ":abc", "12:", "ab:cd", "12:a b"] {
            assert!(!is_bot_token(not_bot), "{not_bot}");
        }
    }

    #[test]
    fn blob_ref_round_trip_and_validation() {
        let segs = vec![(10, 2_000), (11, 5)];
        assert_eq!(parse_ref(&format_ref(&segs)).unwrap(), segs);
        assert_eq!(parse_ref("").unwrap(), vec![]);
        for bad in ["x", "1:", ":2", "1:2,", "1:-2", "a:1"] {
            assert!(parse_ref(bad).is_err(), "{bad}");
        }
    }
}
