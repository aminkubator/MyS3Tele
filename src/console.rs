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
use crate::meta::Meta;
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
    backend: String,
    db_path: String,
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

/// Key names are shown in the console and logs: short, printable, no control chars.
fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.chars().count()) && !name.chars().any(char::is_control)
}

impl Console {
    pub fn new(
        gateway: Gateway,
        auth: Arc<KeyAuth>,
        backend: String,
        db_path: String,
    ) -> Self {
        let meta = Arc::clone(&gateway.meta);
        Self {
            auth,
            meta,
            s3: S3ServiceBuilder::new(gateway).build(),
            sessions: Mutex::default(),
            started: Instant::now(),
            backend,
            db_path,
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
        let db_bytes = tokio::fs::metadata(&self.db_path)
            .await
            .map_or(0, |m| m.len());
        Ok(json_resp(
            StatusCode::OK,
            json!({
                "version": env!("CARGO_PKG_VERSION"),
                "backend": self.backend,
                "uptime_secs": self.started.elapsed().as_secs(),
                "buckets": stats.buckets,
                "objects": stats.objects,
                "bytes": stats.bytes,
                "multipart_uploads": stats.uploads,
                "access_keys": stats.access_keys,
                "db_bytes": db_bytes,
            }),
        ))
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

async fn read_json(req: Request<Body>) -> Option<Value> {
    let bytes = req.into_body().store_all_limited(4096).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::local::LocalStore;

    const ROOT: (&str, &str) = ("root", "root-secret-123456");

    async fn console() -> Console {
        let meta = Arc::new(Meta::open(":memory:").await.unwrap());
        let dir = std::env::temp_dir().join(format!("mys3tele-console-{}", uuid::Uuid::new_v4()));
        let store = Arc::new(LocalStore::new(dir).await.unwrap());
        let gateway = Gateway {
            meta: Arc::clone(&meta),
            store,
            free_delay: Duration::ZERO,
        };
        let auth = Arc::new(KeyAuth::new(ROOT.0.into(), ROOT.1.into(), meta).unwrap());
        Console::new(gateway, auth, "local".into(), ":memory:".into())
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
        for path in ["/api/status", "/api/keys", "/s3/"] {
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
