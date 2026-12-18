//! Web console on its own port: a static page, a small admin JSON API, and the
//! S3 API itself under `/s3/` for the object browser. Everything except the page
//! and login needs a session cookie, which only the root key can obtain.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use s3s::Body;
use s3s::service::{S3Service, S3ServiceBuilder};
use serde_json::{Value, json};
use tracing::warn;

use crate::auth::KeyAuth;
use crate::connections::{Added, Connections, valid_name};
use crate::meta::Meta;
use crate::migrate::{self, Paths};
use crate::s3::Gateway;

const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const COOKIE: &str = "mys3_session";
/// Sent by the console's own scripts on every request. Cross-site forms cannot set
/// custom headers, so requiring it on writes blocks CSRF even without SameSite.
const CSRF_HEADER: &str = "x-mys3-console";

const INDEX_HTML: &str = include_str!("../console/index.html");
const APP_JS: &str = include_str!("../console/app.js");
const STYLE_CSS: &str = include_str!("../console/style.css");

pub struct Console {
    auth: Arc<KeyAuth>,
    meta: Arc<Meta>,
    /// Unsigned S3 service: reachable only through the session check in `handle`.
    s3: S3Service,
    // shortcut: sessions live in memory, so a restart logs everyone out; fine for a single admin.
    sessions: Mutex<HashMap<String, Instant>>,
    started: Instant,
    /// The backend configured by environment variables, if any.
    backend: Option<String>,
    /// Where the DB, secrets and key live: the DB size and exports read them.
    paths: Paths,
    connections: Arc<Connections>,
    /// The S3 gateway's port, for the client settings shown with a new key.
    s3_port: u16,
}

type Resp = Response<Body>;

fn respond(status: StatusCode, content_type: &'static str, body: impl Into<Body>) -> Resp {
    let mut resp = Response::new(body.into());
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

fn json_resp(status: StatusCode, value: Value) -> Resp {
    respond(status, "application/json", value.to_string())
}

fn error(status: StatusCode, message: &str) -> Resp {
    json_resp(status, json!({ "error": message }))
}

/// Same-origin only, no framing, no sniffing: applied to every console response.
fn harden(resp: &mut Resp) {
    let h = resp.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'",
        ));
}

fn session_cookie(req: &Request<Body>) -> Option<&str> {
    req.headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

/// An empty JSON OK that sets (or, with `max_age` 0, clears) the session cookie.
fn with_cookie(token: &str, max_age: u64) -> Resp {
    let mut resp = json_resp(StatusCode::OK, json!({}));
    let cookie = format!("{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}");
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("ascii cookie"),
    );
    resp
}

impl Console {
    pub fn new(
        gateway: Gateway,
        auth: Arc<KeyAuth>,
        backend: Option<String>,
        paths: Paths,
        connections: Arc<Connections>,
        s3_port: u16,
    ) -> Self {
        let meta = Arc::clone(&gateway.meta);
        Self {
            auth,
            meta,
            s3: S3ServiceBuilder::new(gateway).build(),
            sessions: Mutex::default(),
            started: Instant::now(),
            backend,
            paths,
            connections,
            s3_port,
        }
    }

    pub async fn handle(&self, req: Request<Body>) -> Resp {
        let mut resp = self.route(req).await;
        harden(&mut resp);
        resp
    }

    async fn route(&self, req: Request<Body>) -> Resp {
        let (method, path) = (req.method().clone(), req.uri().path().to_owned());
        if method == Method::GET {
            match path.as_str() {
                "/" => {
                    return respond(
                        StatusCode::OK,
                        "text/html; charset=utf-8",
                        bytes::Bytes::from_static(INDEX_HTML.as_bytes()),
                    );
                }
                "/app.js" => {
                    return respond(
                        StatusCode::OK,
                        "text/javascript; charset=utf-8",
                        bytes::Bytes::from_static(APP_JS.as_bytes()),
                    );
                }
                "/style.css" => {
                    return respond(
                        StatusCode::OK,
                        "text/css; charset=utf-8",
                        bytes::Bytes::from_static(STYLE_CSS.as_bytes()),
                    );
                }
                _ => {}
            }
        }
        if !matches!(method, Method::GET | Method::HEAD) && !req.headers().contains_key(CSRF_HEADER)
        {
            return error(StatusCode::FORBIDDEN, "missing console header");
        }
        if (&method, path.as_str()) == (&Method::POST, "/api/login") {
            return self.login(req).await;
        }
        let Some(token) = session_cookie(&req)
            .filter(|t| self.valid_session(t))
            .map(str::to_owned)
        else {
            return error(StatusCode::UNAUTHORIZED, "login required");
        };
        if path == "/s3" || path.starts_with("/s3/") {
            return self.proxy_s3(req).await;
        }
        let result = match (&method, path.as_str()) {
            (&Method::POST, "/api/logout") => {
                self.sessions.lock().expect("sessions lock").remove(&token);
                return with_cookie("", 0);
            }
            (&Method::GET, "/api/status") => self.status().await,
            (&Method::GET, "/api/connection") => Ok(self.connection().await),
            (&Method::GET, "/api/connections") => self.list_connections().await,
            (&Method::POST, "/api/connections") => Ok(self.add_connection(req).await),
            (&Method::POST, "/api/connections/login") => Ok(self.answer_login(req).await),
            (&Method::POST, "/api/connections/bots") => Ok(self.add_bot(req).await),
            (&Method::POST, "/api/connections/bots/remove") => Ok(self.remove_bot(req).await),
            (&Method::GET, p) if p.starts_with("/api/connections/") => {
                Ok(self.check_connection(&p["/api/connections/".len()..]).await)
            }
            (&Method::DELETE, p) if p.starts_with("/api/connections/") => {
                Ok(self.delete_connection(&p["/api/connections/".len()..]).await)
            }
            (&Method::POST, "/api/key") => Ok(self.set_key(req).await),
            (&Method::POST, "/api/export") => Ok(self.export(req).await),
            (&Method::GET, "/api/buckets") => self.list_buckets().await,
            (&Method::POST, "/api/buckets") => self.create_bucket(req).await,
            (&Method::GET, "/api/keys") => self.list_keys().await,
            (&Method::POST, "/api/keys") => self.create_key(req).await,
            (&Method::DELETE, p) if p.starts_with("/api/keys/") => {
                self.delete_key(&p["/api/keys/".len()..]).await
            }
            _ => return error(StatusCode::NOT_FOUND, "not found"),
        };
        result.unwrap_or_else(|e| {
            warn!("console request failed: {e}");
            error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        })
    }

    fn valid_session(&self, token: &str) -> bool {
        let mut sessions = self.sessions.lock().expect("sessions lock");
        sessions.retain(|_, expires| *expires > Instant::now());
        sessions.contains_key(token)
    }

    async fn login(&self, req: Request<Body>) -> Resp {
        let Some(body) = read_json(req).await else {
            return error(StatusCode::BAD_REQUEST, "invalid JSON");
        };
        let field = |name| body.get(name).and_then(Value::as_str).unwrap_or_default();
        if !self.auth.is_root(field("access_key"), field("secret_key")) {
            // Slows guessing; the root secret is already required to be long.
            tokio::time::sleep(Duration::from_secs(1)).await;
            return error(StatusCode::UNAUTHORIZED, "wrong access key or secret key");
        }
        let token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        self.sessions
            .lock()
            .expect("sessions lock")
            .insert(token.clone(), Instant::now() + SESSION_TTL);
        with_cookie(&token, SESSION_TTL.as_secs())
    }

    /// Forwards `/s3/<path>` to the S3 service as `/<path>`.
    async fn proxy_s3(&self, mut req: Request<Body>) -> Resp {
        let rest = req
            .uri()
            .path_and_query()
            .map_or("", |pq| pq.as_str())
            .strip_prefix("/s3")
            .unwrap_or_default();
        let uri = if rest.starts_with('/') {
            rest.to_owned()
        } else {
            format!("/{rest}")
        };
        match uri.parse() {
            Ok(uri) => *req.uri_mut() = uri,
            Err(_) => return error(StatusCode::BAD_REQUEST, "bad path"),
        }
        let mut resp = match self.s3.call(req).await {
            Ok(resp) => resp,
            Err(e) => {
                warn!("console S3 call failed: {e:?}");
                return error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
            }
        };
        // Stored objects are untrusted: never let one run as a console page.
        let h = resp.headers_mut();
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("sandbox; default-src 'none'"),
        );
        h.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment"),
        );
        resp
    }

    async fn status(&self) -> crate::meta::Result<Resp> {
        let stats = self.meta.stats().await?;
        let db_bytes = tokio::fs::metadata(&self.paths.db)
            .await
            .map_or(0, |m| m.len());
        Ok(json_resp(
            StatusCode::OK,
            json!({
                "version": env!("CARGO_PKG_VERSION"),
                "backend": self.backend,
                "uptime_secs": self.started.elapsed().as_secs(),
                "usage": stats.usage.iter().map(|u| json!({
                    "connection": u.connection,
                    "buckets": u.buckets,
                    "objects": u.objects,
                    "bytes": u.bytes,
                    "multipart_uploads": u.uploads,
                })).collect::<Vec<_>>(),
                "access_keys": stats.access_keys,
                "db_bytes": db_bytes,
            }),
        ))
    }

    /// The environment-configured backend's live state. Separate from `/api/status`, which the
    /// page also uses as a cheap login probe.
    async fn connection(&self) -> Resp {
        let (ok, detail) = match self.connections.check(None).await {
            Ok(detail) => (true, detail),
            Err(e) => (false, e),
        };
        json_resp(StatusCode::OK, json!({ "ok": ok, "detail": detail }))
    }

    async fn list_connections(&self) -> crate::meta::Result<Resp> {
        let listed = match self.connections.list().await {
            Ok(list) => self.connections.bots().await.map(|bots| (list, bots)),
            Err(e) => Err(e),
        };
        Ok(match listed {
            Ok((list, bots)) => json_resp(
                StatusCode::OK,
                json!({
                    "key": self.connections.key_source(),
                    "default": self.backend,
                    "connections": list,
                    "bots": bots,
                }),
            ),
            Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e),
        })
    }

    async fn check_connection(&self, id: &str) -> Resp {
        let Ok(id) = id.parse() else {
            return error(StatusCode::NOT_FOUND, "no such connection");
        };
        let (ok, detail) = match self.connections.check(Some(id)).await {
            Ok(detail) => (true, detail),
            Err(e) => (false, e),
        };
        json_resp(StatusCode::OK, json!({ "ok": ok, "detail": detail }))
    }

    async fn delete_connection(&self, id: &str) -> Resp {
        let Ok(id) = id.parse() else {
            return error(StatusCode::NOT_FOUND, "no such connection");
        };
        match self.connections.delete(id).await {
            Ok(()) => json_resp(StatusCode::OK, json!({})),
            Err(e) => error(StatusCode::CONFLICT, &e),
        }
    }

    /// Adds a connection of `kind`; a Telegram phone sign-in answers 202 with the next step.
    async fn add_connection(&self, req: Request<Body>) -> Resp {
        let Some(body) = read_json(req).await else {
            return error(StatusCode::BAD_REQUEST, "invalid JSON");
        };
        let field = |name: &str| body[name].as_str().unwrap_or_default();
        let result = match field("kind") {
            "local" => {
                let added = self.connections.add_local(field("name"), field("dir")).await;
                added.map(Added::Done)
            }
            "rclone" => {
                let Some(params) = string_map(&body["params"]) else {
                    return error(StatusCode::BAD_REQUEST, "params must be an object of strings");
                };
                let (name, kind, folder) = (field("name"), field("type"), field("folder"));
                self.connections.add_rclone(name, kind, &params, folder).await.map(Added::Done)
            }
            "telegram" => {
                let api_id = body["api_id"].as_str().and_then(|v| v.trim().parse().ok());
                let channel = body["channel"].as_str().and_then(|v| v.trim().parse().ok());
                let (Some(api_id), Some(channel)) = (api_id, channel) else {
                    return error(StatusCode::BAD_REQUEST, "API ID and channel ID are numbers");
                };
                let (name, hash, login) = (field("name"), field("api_hash"), field("login"));
                let added = self
                    .connections
                    .add_telegram(name, api_id, hash.trim(), channel, login.trim())
                    .await;
                log_telegram_failure(&added);
                added
            }
            _ => return error(StatusCode::BAD_REQUEST, "unknown connection kind"),
        };
        added(result)
    }

    async fn answer_login(&self, req: Request<Body>) -> Resp {
        let Some(body) = read_json(req).await else {
            return error(StatusCode::BAD_REQUEST, "invalid JSON");
        };
        let field = |name: &str| body[name].as_str().unwrap_or_default();
        let result = self.connections.answer(field("draft"), field("answer")).await;
        log_telegram_failure(&result);
        added(result)
    }

    /// Adds a helper bot to a Telegram connection (`connection: null`: the environment backend).
    async fn add_bot(&self, req: Request<Body>) -> Resp {
        let (conn, body) = match bot_request(req).await {
            Ok(parsed) => parsed,
            Err(resp) => return resp,
        };
        let field = |name: &str| body[name].as_str().unwrap_or_default().trim();
        match self.connections.add_bot(conn, field("api_hash"), field("token")).await {
            Ok(name) => json_resp(StatusCode::CREATED, json!({ "name": name })),
            Err(e) => {
                // Telegram errors name the failing step, never the token.
                warn!("adding a helper bot failed: {e}");
                error(StatusCode::BAD_REQUEST, &e)
            }
        }
    }

    async fn remove_bot(&self, req: Request<Body>) -> Resp {
        let (conn, body) = match bot_request(req).await {
            Ok(parsed) => parsed,
            Err(resp) => return resp,
        };
        let name = body["name"].as_str().unwrap_or_default();
        match self.connections.remove_bot(conn, name).await {
            Ok(()) => json_resp(StatusCode::OK, json!({})),
            Err(e) => error(StatusCode::BAD_REQUEST, &e),
        }
    }

    /// The whole server's DB, secrets and key in one file sealed with the given password.
    async fn export(&self, req: Request<Body>) -> Resp {
        let Some(body) = read_json(req).await else {
            return error(StatusCode::BAD_REQUEST, "invalid JSON");
        };
        let field = |name: &str| body[name].as_str().unwrap_or_default();
        // A session alone must not hand out every secret: ask for the root key again.
        if !self.auth.is_root(field("access_key"), field("secret_key")) {
            tokio::time::sleep(Duration::from_secs(1)).await;
            return error(StatusCode::FORBIDDEN, "wrong root access key or secret key");
        }
        let password = field("password");
        if let Err(e) = migrate::check_password(password) {
            return error(StatusCode::BAD_REQUEST, &e);
        }
        let key = self.connections.master().map(|k| k.encode());
        match migrate::export(&self.meta, &self.paths, key, password).await {
            Ok(file) => {
                let mut resp = respond(StatusCode::OK, "application/octet-stream", file);
                resp.headers_mut().insert(
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_static("attachment; filename=\"mys3tele-export.mys3\""),
                );
                resp
            }
            Err(e) => {
                warn!("export failed: {e}");
                error(StatusCode::INTERNAL_SERVER_ERROR, "export failed; see the server log")
            }
        }
    }

    /// Sets the encryption key: the given one, or a generated one that is returned once.
    async fn set_key(&self, req: Request<Body>) -> Resp {
        let Some(body) = read_json(req).await else {
            return error(StatusCode::BAD_REQUEST, "invalid JSON");
        };
        match self.connections.set_key(body["key"].as_str()).await {
            Ok(generated) => json_resp(StatusCode::OK, json!({ "generated": generated })),
            Err(e) => error(StatusCode::BAD_REQUEST, &e),
        }
    }

    async fn list_buckets(&self) -> crate::meta::Result<Resp> {
        let names: HashMap<i64, String> = self
            .meta
            .connections()
            .await?
            .into_iter()
            .map(|p| (p.id, p.name))
            .collect();
        let buckets: Vec<Value> = self
            .meta
            .list_buckets()
            .await?
            .into_iter()
            .map(|(name, created, conn)| {
                let connection = match conn {
                    Some(id) => names.get(&id).cloned(),
                    None => self.backend.clone(),
                };
                json!({ "name": name, "created": created, "connection": connection })
            })
            .collect();
        Ok(json_resp(StatusCode::OK, Value::Array(buckets)))
    }

    /// Creates a bucket in a chosen connection (`null`: the environment-configured backend).
    async fn create_bucket(&self, req: Request<Body>) -> crate::meta::Result<Resp> {
        let body = read_json(req).await.unwrap_or_default();
        let name = body["name"].as_str().unwrap_or_default();
        if !s3s::path::check_bucket_name(name) {
            return Ok(error(StatusCode::BAD_REQUEST, "invalid bucket name"));
        }
        let connection = match &body["connection"] {
            Value::Null => None,
            v => match v.as_i64() {
                Some(id) if matches!(self.connections.stores().opened(id), Some(Ok(_))) => Some(id),
                _ => {
                    let why = "no such connection, or it is not working";
                    return Ok(error(StatusCode::BAD_REQUEST, why));
                }
            },
        };
        if connection.is_none() && self.backend.is_none() {
            return Ok(error(StatusCode::BAD_REQUEST, "choose a connection"));
        }
        Ok(if self.meta.create_bucket(name, connection).await? {
            json_resp(StatusCode::CREATED, json!({}))
        } else {
            error(StatusCode::CONFLICT, "a bucket with that name exists")
        })
    }

    async fn list_keys(&self) -> crate::meta::Result<Resp> {
        let keys: Vec<Value> = self
            .meta
            .keys()
            .await?
            .into_iter()
            .map(|k| {
                json!({
                    "access_key": k.access_key,
                    "name": k.name,
                    "created": k.created,
                    "buckets": k.buckets,
                })
            })
            .collect();
        Ok(json_resp(StatusCode::OK, Value::Array(keys)))
    }

    async fn create_key(&self, req: Request<Body>) -> crate::meta::Result<Resp> {
        let body = read_json(req).await.unwrap_or_default();
        let Some(name) = body
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|n| valid_name(n))
        else {
            return Ok(error(
                StatusCode::BAD_REQUEST,
                "name must be 1-64 printable characters",
            ));
        };
        let Some(buckets) = bucket_list(body.get("buckets")) else {
            return Ok(error(
                StatusCode::BAD_REQUEST,
                "buckets must be a list of up to 100 valid bucket names",
            ));
        };
        let access_key = KeyAuth::new_access_key();
        self.meta.create_key(&access_key, name, &buckets).await?;
        let secret_key = self.auth.secret_for(&access_key);
        Ok(json_resp(
            StatusCode::CREATED,
            json!({
                "access_key": access_key,
                "secret_key": secret_key,
                "name": name,
                "buckets": buckets,
                "s3_port": self.s3_port,
            }),
        ))
    }

    async fn delete_key(&self, access_key: &str) -> crate::meta::Result<Resp> {
        Ok(if self.meta.delete_key(access_key).await? {
            json_resp(StatusCode::OK, json!({}))
        } else {
            error(StatusCode::NOT_FOUND, "no such key")
        })
    }
}

/// Optional list of bucket names (missing or empty: every bucket), deduplicated and sorted.
fn bucket_list(value: Option<&Value>) -> Option<Vec<String>> {
    let Some(value) = value else {
        return Some(Vec::new());
    };
    let items = value.as_array().filter(|a| a.len() <= 100)?;
    let mut names = items
        .iter()
        .map(|v| v.as_str().filter(|n| s3s::path::check_bucket_name(n)).map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    names.sort();
    names.dedup();
    Some(names)
}

/// Telegram errors name the failing step (e.g. `PHONE_CODE_EXPIRED`), never a token or code.
/// rclone ones are not logged: they quote rclone's output, which may echo an option value.
fn log_telegram_failure(result: &Result<Added, String>) {
    if let Err(e) = result {
        warn!("adding a Telegram connection failed: {e}");
    }
}

fn added(result: Result<Added, String>) -> Resp {
    match result {
        Ok(Added::Done(id)) => json_resp(StatusCode::CREATED, json!({ "id": id })),
        Ok(Added::Needs { draft, wants, hint }) => json_resp(
            StatusCode::ACCEPTED,
            json!({ "draft": draft, "wants": wants, "hint": hint }),
        ),
        Err(e) => error(StatusCode::BAD_REQUEST, &e),
    }
}

/// A JSON object whose values are all strings.
fn string_map(value: &Value) -> Option<std::collections::BTreeMap<String, String>> {
    let object = value.as_object()?;
    object
        .iter()
        .map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
        .collect()
}

/// A helper bot request's body and its `connection` (an id, or null for the environment backend).
async fn bot_request(req: Request<Body>) -> Result<(Option<i64>, Value), Resp> {
    let Some(body) = read_json(req).await else {
        return Err(error(StatusCode::BAD_REQUEST, "invalid JSON"));
    };
    let conn = body["connection"].as_i64();
    if conn.is_none() && !body["connection"].is_null() {
        return Err(error(StatusCode::BAD_REQUEST, "connection is an id or null"));
    }
    Ok((conn, body))
}

/// Bodies stay small; 16 KiB fits a cloud service-account JSON in connection options.
async fn read_json(req: Request<Body>) -> Option<Value> {
    let bytes = req.into_body().store_all_limited(16 * 1024).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::local::LocalStore;
    use crate::store::stores::Stores;

    const ROOT: (&str, &str) = ("root", "root-secret-123456");

    async fn console() -> Console {
        let meta = Arc::new(Meta::open(":memory:").await.unwrap());
        let dir = std::env::temp_dir().join(format!("mys3tele-console-{}", uuid::Uuid::new_v4()));
        let store = Arc::new(LocalStore::new(dir.join("env")).await.unwrap());
        let stores = Arc::new(Stores::new(Some(store)));
        let connections = Arc::new(Connections::new(
            Arc::clone(&meta),
            Arc::clone(&stores),
            dir.join("secrets"),
            dir.join("key"),
            None,
        ));
        let gateway = Gateway {
            meta: Arc::clone(&meta),
            stores,
            free_delay: Duration::ZERO,
        };
        let auth = Arc::new(KeyAuth::new(ROOT.0.into(), ROOT.1.into(), meta).unwrap());
        let backend = Some("local".to_owned());
        let paths = Paths {
            db: dir.join("m.db").display().to_string(),
            session: dir.join("tg.session"),
            conn_dir: dir.join("secrets"),
            key_file: dir.join("key"),
            env_file: dir.join("env"),
        };
        Console::new(gateway, auth, backend, paths, connections, 9000)
    }

    #[tokio::test]
    async fn helper_bots_need_a_bot_token_and_a_telegram_connection() {
        let c = console().await;
        let hash = "0123456789abcdef0123456789abcdef";
        let add = |connection: Value, token: &str| {
            json!({ "connection": connection, "api_hash": hash, "token": token })
        };
        let post = |body: Value| call(&c, Method::POST, "/api/connections/bots", body);
        let (status, body) = post(add(Value::Null, "+15551234567")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().unwrap().contains("bot token"), "{body}");
        // The test console's environment backend is a local folder, not Telegram.
        let (status, body) = post(add(Value::Null, "123:ABC_def")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error = body["error"].as_str().unwrap();
        assert!(error.contains("not an open Telegram connection"), "{error}");
        let (status, _) = post(add(json!("1"), "123:ABC_def")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "connection must be a number");
        let remove = json!({ "connection": null, "name": "@nobody_bot" });
        let (status, body) = call(&c, Method::POST, "/api/connections/bots/remove", remove).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().unwrap().contains("no such helper bot"), "{body}");
    }

    #[tokio::test]
    async fn export_needs_the_root_key_a_long_password_and_a_session() {
        let c = console().await;
        let request = |secret: &str, password: &str| {
            json!({ "access_key": ROOT.0, "secret_key": secret, "password": password })
        };
        let long = "a long enough password";
        let (status, _) = call(&c, Method::POST, "/api/export", request(ROOT.1, "short")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = call(&c, Method::POST, "/api/export", request("wrong", long)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let body = request(ROOT.1, long).to_string();
        let resp = c.handle(req(Method::POST, "/api/export", None, &body)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let cookie = session(&c).await;
        let resp = c.handle(req(Method::POST, "/api/export", Some(&cookie), &body)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let disposition = resp.headers()[header::CONTENT_DISPOSITION].to_str().unwrap();
        assert!(disposition.starts_with("attachment"), "{disposition}");
    }

    async fn session(c: &Console) -> String {
        let set = login(c, ROOT.1).await.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .to_owned();
        set.split(';').next().unwrap().to_owned()
    }

    async fn call(c: &Console, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        let cookie = session(c).await;
        let resp = c
            .handle(req(method, path, Some(&cookie), &body.to_string()))
            .await;
        let status = resp.status();
        let bytes = resp.into_body().store_all_limited(16 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    fn req(method: Method, path: &str, cookie: Option<&str>, body: &str) -> Request<Body> {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header(CSRF_HEADER, "1");
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, format!("other=x; {c}"));
        }
        b.body(Body::from(body.to_owned())).unwrap()
    }

    async fn login(c: &Console, secret: &str) -> Resp {
        let body = json!({ "access_key": ROOT.0, "secret_key": secret }).to_string();
        c.handle(req(Method::POST, "/api/login", None, &body)).await
    }

    #[tokio::test]
    async fn admin_and_s3_need_a_root_session() {
        let c = console().await;
        for path in [
            "/api/status",
            "/api/connection",
            "/api/connections",
            "/api/buckets",
            "/api/keys",
            "/s3/",
        ] {
            assert_eq!(
                c.handle(req(Method::GET, path, None, "")).await.status(),
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
            let forged = c
                .handle(req(Method::GET, path, Some("mys3_session=guess"), ""))
                .await;
            assert_eq!(forged.status(), StatusCode::UNAUTHORIZED, "{path}");
        }
        assert_eq!(login(&c, "wrong").await.status(), StatusCode::UNAUTHORIZED);

        let ok = login(&c, ROOT.1).await;
        assert_eq!(ok.status(), StatusCode::OK);
        let set = ok.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict"));
        let cookie = set.split(';').next().unwrap().to_owned();
        assert_eq!(
            c.handle(req(Method::GET, "/api/status", Some(&cookie), ""))
                .await
                .status(),
            StatusCode::OK
        );

        c.handle(req(Method::POST, "/api/logout", Some(&cookie), ""))
            .await;
        assert_eq!(
            c.handle(req(Method::GET, "/api/status", Some(&cookie), ""))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn environment_backend_connection_is_reported() {
        let c = console().await;
        let (status, body) = call(&c, Method::GET, "/api/connection", Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!({ "ok": true, "detail": "local directory" })
        );
    }

    #[tokio::test]
    async fn buckets_go_to_the_chosen_connection() {
        let c = console().await;
        let dir = std::env::temp_dir().join(format!("mys3tele-conn-{}", uuid::Uuid::new_v4()));
        let new = json!({ "kind": "local", "name": "disk 2", "dir": dir.to_str().unwrap() });
        let (status, created) = call(&c, Method::POST, "/api/connections", new).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let id = created["id"].as_i64().unwrap();

        for (bucket, connection) in [("on-disk-2", json!(id)), ("on-env", Value::Null)] {
            let body = json!({ "name": bucket, "connection": connection });
            let (status, _) = call(&c, Method::POST, "/api/buckets", body).await;
            assert_eq!(status, StatusCode::CREATED, "{bucket}");
        }
        c.connections.stores().set(50, Err("login expired".into()));
        for bad in [
            json!({ "name": "Bad_Name", "connection": null }),
            json!({ "name": "fine-name", "connection": 999 }),
            json!({ "name": "fine-name", "connection": 50 }),
            json!({ "name": "on-env", "connection": null }),
        ] {
            let (status, _) = call(&c, Method::POST, "/api/buckets", bad.clone()).await;
            assert!(status.is_client_error(), "{bad}");
        }
        let (_, buckets) = call(&c, Method::GET, "/api/buckets", Value::Null).await;
        assert_eq!(
            buckets,
            json!([
                { "name": "on-disk-2", "created": buckets[0]["created"], "connection": "disk 2" },
                { "name": "on-env", "created": buckets[1]["created"], "connection": "local" },
            ])
        );

        let path = format!("/api/connections/{id}");
        let (status, checked) = call(&c, Method::GET, &path, Value::Null).await;
        assert_eq!((status, checked["ok"].clone()), (StatusCode::OK, json!(true)));
        let (status, _) = call(&c, Method::DELETE, &path, Value::Null).await;
        assert_eq!(status, StatusCode::CONFLICT, "still used by a bucket");
        let unknown = json!({ "kind": "ftp", "name": "x" });
        let (status, _) = call(&c, Method::POST, "/api/connections", unknown).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn writes_need_the_console_header() {
        let c = console().await;
        let mut r = req(Method::POST, "/api/login", None, "{}");
        r.headers_mut().remove(CSRF_HEADER);
        assert_eq!(c.handle(r).await.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn keys_round_trip_and_objects_are_sandboxed() {
        let c = console().await;
        let set = login(&c, ROOT.1).await.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .to_owned();
        let cookie = set.split(';').next().unwrap();

        for bad in [
            r#"{"name":""}"#,
            r#"{"name":"a\u0007"}"#,
            "nope",
            r#"{"name":"x","buckets":["Bad_Name"]}"#,
            r#"{"name":"x","buckets":"pics"}"#,
        ] {
            assert_eq!(
                c.handle(req(Method::POST, "/api/keys", Some(cookie), bad))
                    .await
                    .status(),
                StatusCode::BAD_REQUEST
            );
        }
        let created = c
            .handle(req(
                Method::POST,
                "/api/keys",
                Some(cookie),
                r#"{"name":"laravel"}"#,
            ))
            .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let body: Value =
            serde_json::from_slice(&created.into_body().store_all_limited(4096).await.unwrap())
                .unwrap();
        let ak = body["access_key"].as_str().unwrap();
        assert_eq!(body["secret_key"].as_str().unwrap(), c.auth.secret_for(ak));
        let del = format!("/api/keys/{ak}");
        assert_eq!(
            c.handle(req(Method::DELETE, &del, Some(cookie), ""))
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            c.handle(req(Method::DELETE, &del, Some(cookie), ""))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );

        // A bucket whose name starts with "s3" must survive the `/s3` prefix strip.
        assert_eq!(
            c.handle(req(Method::PUT, "/s3/s3-data", Some(cookie), ""))
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            c.handle(req(Method::PUT, "/s3/s3-data/k", Some(cookie), "x"))
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            c.handle(req(Method::GET, "/s3/s3-data/k", Some(cookie), ""))
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            c.handle(req(Method::PUT, "/s3/site", Some(cookie), ""))
                .await
                .status(),
            StatusCode::OK
        );
        let put = c
            .handle(req(
                Method::PUT,
                "/s3/site/x.html",
                Some(cookie),
                "<script>alert(1)</script>",
            ))
            .await;
        assert_eq!(put.status(), StatusCode::OK);
        let get = c
            .handle(req(Method::GET, "/s3/site/x.html", Some(cookie), ""))
            .await;
        assert_eq!(get.status(), StatusCode::OK);
        assert!(
            get.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .starts_with("sandbox")
        );
        assert_eq!(get.headers()[header::CONTENT_DISPOSITION], "attachment");
    }
}
