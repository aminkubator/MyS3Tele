"use strict";
// MyS3Tele console. DOM is built with textContent only (no innerHTML): keys and
// names come from stored data and are untrusted.

const $ = (id) => document.getElementById(id);
const CSRF = { "x-mys3-console": "1" };

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((c) => c != null));
  return node;
}

function showError(message) { $("error").textContent = message || ""; }
const report = (err) => showError(err.message);

function formatBytes(n) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  for (; n >= 1024 && i < units.length - 1; i++) n /= 1024;
  return `${i ? n.toFixed(1) : n} ${units[i]}`;
}

const formatDate = (d) => (d ? new Date(d).toLocaleString() : "");

/** Calls the console; on 401 drops back to the login screen. */
async function call(method, path, body, headers = {}) {
  const res = await fetch(path, { method, body, headers: { ...CSRF, ...headers }, credentials: "same-origin" });
  if (res.status === 401 && !path.startsWith("/api/login")) {
    showLogin();
    throw new Error("Session expired, log in again.");
  }
  return res;
}

async function api(method, path, data) {
  const res = await call(method, path, data && JSON.stringify(data), { "content-type": "application/json" });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
  return json;
}

/** S3 call through the console; returns the parsed XML document (or null for empty bodies). */
async function s3(method, path, body, headers) {
  const res = await call(method, `/s3${path}`, body, headers);
  const text = await res.text();
  const xml = text ? new DOMParser().parseFromString(text, "application/xml") : null;
  if (!res.ok) {
    const code = xml?.querySelector("Code")?.textContent || `HTTP ${res.status}`;
    const message = xml?.querySelector("Message")?.textContent;
    throw new Error(message ? `${code}: ${message}` : code);
  }
  return xml;
}

const encodeKey = (key) => key.split("/").map(encodeURIComponent).join("/");
const objectPath = (key) => `/${encodeURIComponent(state.bucket)}/${encodeKey(key)}`;
/** The rows, or one full-width row with `message` when there are none. */
const orEmpty = (rows, colSpan, message) => (rows.length ? rows : [el("tr", {}, el("td", { colSpan, textContent: message }))]);
const texts = (node, tag) => [...node.getElementsByTagName(tag)].map((n) => n.textContent);
const text = (node, tag) => node.getElementsByTagName(tag)[0]?.textContent ?? "";

/* ---------- login ---------- */

function showLogin() {
  $("app").hidden = true;
  $("login").hidden = false;
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = new FormData(e.target);
  $("login-error").textContent = "";
  try {
    await api("POST", "/api/login", { access_key: form.get("access_key"), secret_key: form.get("secret_key") });
    e.target.reset();
    start();
  } catch (err) {
    $("login-error").textContent = err.message;
  }
});

$("logout").addEventListener("click", async () => {
  await api("POST", "/api/logout").catch(() => {});
  showLogin();
});

/* ---------- navigation ---------- */

const views = { browser: renderBrowser, keys: renderKeys, connections: renderConnections, status: renderStatus };

function show(view) {
  showError();
  for (const name of Object.keys(views)) $(`view-${name}`).hidden = name !== view;
  for (const b of document.querySelectorAll("nav [data-view]")) {
    if (b.dataset.view === view) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
  views[view]().catch(report);
}

for (const b of document.querySelectorAll("nav [data-view]")) b.addEventListener("click", () => show(b.dataset.view));

/* ---------- browser ---------- */

const state = { bucket: null, prefix: "", token: null };

function open(bucket, prefix = "") {
  Object.assign(state, { bucket, prefix, token: null });
  showError();
  renderBrowser().catch(report);
}

function link(label, onClick) {
  const a = el("a", { textContent: label, href: "#" });
  a.addEventListener("click", (e) => { e.preventDefault(); onClick(); });
  return a;
}

const CODE_CHARS = "abcdefghjkmnpqrstuvwxyz23456789"; // no look-alikes such as 0/o or 1/l

function shortCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(10));
  const length = 5 + (bytes[0] % 5); // 5..9
  return [...bytes.slice(1, 1 + length)].map((b) => CODE_CHARS[b % CODE_CHARS.length]).join("");
}

/** Resolves true only if the user typed the name (or its short code) and pressed the action button. */
function confirmByTyping(message, name, action = "Delete") {
  // Long, empty or hard-to-type names (spaces, emoji, invisible characters) get a short code instead.
  const phrase = /^[\x21-\x7E]{1,24}$/.test(name) ? name : shortCode();
  const dialog = $("confirm"), input = $("confirm-input"), ok = $("confirm-ok");
  $("confirm-text").textContent = message;
  $("confirm-phrase").textContent = phrase;
  ok.textContent = action;
  input.value = "";
  ok.disabled = true;
  input.oninput = () => { ok.disabled = input.value !== phrase; };
  dialog.returnValue = "";
  dialog.showModal();
  input.focus();
  return new Promise((resolve) => dialog.addEventListener("close",
    () => resolve(dialog.returnValue === "ok" && input.value === phrase), { once: true }));
}

function dangerButton(label, onClick) {
  const b = el("button", { textContent: label, className: "danger" });
  b.addEventListener("click", () => onClick().catch(report));
  return b;
}

function renderCrumbs() {
  const crumbs = $("crumbs");
  crumbs.replaceChildren(link("Buckets", () => open(null)));
  if (!state.bucket) return;
  crumbs.append(" / ", link(state.bucket, () => open(state.bucket)));
  let acc = "";
  for (const part of state.prefix.split("/").filter(Boolean)) {
    acc += `${part}/`;
    const target = acc;
    crumbs.append(" / ", link(part, () => open(state.bucket, target)));
  }
}

async function renderBrowser() {
  renderCrumbs();
  $("bucket-tools").hidden = !!state.bucket;
  $("object-tools").hidden = !state.bucket;
  $("more").hidden = true;
  return state.bucket ? listObjects(false) : listBuckets();
}

async function listBuckets() {
  const [buckets] = await Promise.all([api("GET", "/api/buckets"), fillConnectionPicker()]);
  $("list-head").replaceChildren(el("tr", {},
    el("th", { textContent: "Bucket" }), el("th", { textContent: "Connection" }), el("th", { textContent: "Created" }), el("th")));
  const rows = buckets.map(({ name, created, connection }) => {
    return el("tr", {},
      el("td", {}, link(name, () => open(name))),
      el("td", { textContent: connection ?? "(missing)" }),
      el("td", { textContent: formatDate(created * 1000) }),
      el("td", { className: "num" }, dangerButton("Delete", async () => {
        if (!(await confirmByTyping(`Delete bucket "${name}"? It must be empty.`, name))) return;
        await s3("DELETE", `/${encodeURIComponent(name)}`);
        await listBuckets();
      })));
  });
  $("list").replaceChildren(...orEmpty(rows, 4, "No buckets yet."));
}

async function listObjects(append) {
  const q = new URLSearchParams({ "list-type": "2", delimiter: "/", prefix: state.prefix, "max-keys": "200" });
  if (append && state.token) q.set("continuation-token", state.token);
  const xml = await s3("GET", `/${encodeURIComponent(state.bucket)}?${q}`);
  state.token = text(xml, "IsTruncated") === "true" ? text(xml, "NextContinuationToken") : null;
  $("more").hidden = !state.token;

  $("list-head").replaceChildren(el("tr", {},
    el("th", { textContent: "Name" }), el("th", { textContent: "Size", className: "num" }),
    el("th", { textContent: "Modified" }), el("th")));
  const folders = texts(xml, "Prefix").filter((p) => p !== state.prefix).map((p) =>
    el("tr", {}, el("td", {}, link(`📁 ${p.slice(state.prefix.length)}`, () => open(state.bucket, p))), el("td"), el("td"), el("td")));
  const files = [...xml.getElementsByTagName("Contents")].map((o) => {
    const key = text(o, "Key");
    const name = key.slice(state.prefix.length);
    const download = el("a", { textContent: name, href: `/s3${objectPath(key)}`, download: name.split("/").pop() });
    return el("tr", {},
      el("td", {}, download),
      el("td", { className: "num", textContent: formatBytes(Number(text(o, "Size"))) }),
      el("td", { textContent: formatDate(text(o, "LastModified")) }),
      el("td", { className: "num" }, dangerButton("Delete", async () => {
        if (!(await confirmByTyping(`Delete "${key}"? This cannot be undone.`, name))) return;
        await s3("DELETE", objectPath(key));
        state.token = null;
        await listObjects(false);
      })));
  });
  const rows = [...folders, ...files];
  if (append) $("list").append(...rows);
  else $("list").replaceChildren(...orEmpty(rows, 4, "Empty. Upload files here."));
}

$("more").addEventListener("click", () => listObjects(true).catch(report));

$("bucket-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = new FormData(e.target);
  const connection = form.get("connection");
  try {
    await api("POST", "/api/buckets", { name: form.get("name"), connection: connection ? Number(connection) : null });
    e.target.reset();
    await listBuckets();
  } catch (err) { report(err); }
});

$("folder-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const name = String(new FormData(e.target).get("name")).replace(/^\/+|\/+$/g, "");
  e.target.reset();
  // S3 has no real folders: this one appears once a file is uploaded into it.
  if (name) open(state.bucket, `${state.prefix}${name}/`);
});

$("upload").addEventListener("change", async (e) => {
  const files = [...e.target.files];
  e.target.value = "";
  try {
    for (const [i, file] of files.entries()) {
      $("progress").textContent = `Uploading ${file.name} (${i + 1}/${files.length})…`;
      await s3("PUT", objectPath(`${state.prefix}${file.name}`), file,
        { "content-type": file.type || "application/octet-stream" });
    }
  } catch (err) {
    report(err);
  }
  $("progress").textContent = "";
  state.token = null;
  await listObjects(false).catch(report);
});

/* ---------- access keys ---------- */

async function renderKeys() {
  $("new-key").hidden = true;
  const keys = await api("GET", "/api/keys");
  const rows = keys.map((k) => el("tr", {},
    el("td", { textContent: k.name }),
    el("td", { textContent: k.access_key }),
    el("td", { textContent: k.buckets.length ? k.buckets.join(", ") : "All buckets" }),
    el("td", { textContent: formatDate(k.created * 1000) }),
    el("td", { className: "num" }, dangerButton("Revoke", async () => {
      const message = `Revoke "${k.name}"? Apps using ${k.access_key} stop working immediately.`;
      if (!(await confirmByTyping(message, k.name, "Revoke"))) return;
      await api("DELETE", `/api/keys/${encodeURIComponent(k.access_key)}`);
      await renderKeys();
    }))));
  $("keys").replaceChildren(...orEmpty(rows, 5, "No app keys yet."));
}

$("key-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = new FormData(e.target);
  const buckets = String(form.get("buckets")).split(",").map((b) => b.trim()).filter(Boolean);
  try {
    const key = await api("POST", "/api/keys", { name: form.get("name"), buckets });
    e.target.reset();
    await renderKeys();
    $("new-access").textContent = key.access_key;
    $("new-secret").textContent = key.secret_key;
    $("new-key").hidden = false;
  } catch (err) { report(err); }
});

/* ---------- connections ---------- */

/** Fills the bucket form's connection picker with the backends a new bucket can use. */
async function fillConnectionPicker() {
  const c = await api("GET", "/api/connections");
  const options = c.connections.filter((x) => !x.error).map((x) => el("option", { value: String(x.id), textContent: x.name }));
  if (c.default) options.unshift(el("option", { value: "", textContent: `${c.default} (environment)` }));
  $("bucket-connection").replaceChildren(...options);
  $("bucket-connection").disabled = !options.length;
  if (!options.length) showError("Add a connection first (Connections page): buckets need somewhere to store data.");
}

// Field: [name, label, placeholder, flags] with flags "s" secret, "o" optional, "t" textarea.
const CONNECTION_KINDS = {
  telegram: {
    fields: [["api_id", "API ID", "12345678"], ["api_hash", "API hash", "32 hex characters", "s"],
      ["channel", "Channel ID", "-1001234567890"], ["login", "Bot token or phone number", "123456:ABC... or +62812...", "s"]],
    hint: "API ID and hash: my.telegram.org > API development tools. Create a private channel and make the bot (or your account) an admin with Post, Edit and Delete messages rights. Channel ID: open the channel on web.telegram.org/a/ and copy the number after # in the address. A phone number gets a login code in the Telegram app next.",
  },
  drive: {
    rclone: "drive", fixed: { scope: "drive" },
    fields: [["token", "OAuth token (JSON)", "{\"access_token\":...}", "s"], ["folder", "Folder", "mys3tele", "o"]],
    hint: 'On a computer with a browser and rclone installed, run: rclone authorize "drive" and paste the JSON it prints.',
  },
  s3: {
    rclone: "s3",
    fields: [["provider", "Provider", "AWS, Cloudflare, Minio, Wasabi or Other"], ["access_key_id", "Access key ID", ""],
      ["secret_access_key", "Secret access key", "", "s"], ["region", "Region", "us-east-1", "o"],
      ["endpoint", "Endpoint", "https://... (not needed for AWS)", "o"], ["folder", "Bucket and folder", "my-bucket/mys3tele"]],
    hint: "Use a key limited to this one bucket. The bucket must already exist unless the key may create buckets.",
  },
  dropbox: {
    rclone: "dropbox",
    fields: [["token", "OAuth token (JSON)", "{\"access_token\":...}", "s"], ["folder", "Folder", "mys3tele", "o"]],
    hint: 'On a computer with a browser and rclone installed, run: rclone authorize "dropbox" and paste the JSON it prints.',
  },
  other: {
    fields: [["type", "rclone type", "onedrive, b2, sftp, webdav, ..."], ["params", "Options, one key=value per line", "", "to"],
      ["folder", "Folder", "mys3tele", "o"]],
    hint: "Any rclone backend (rclone.org/overview). Options are the ones `rclone config create` takes, e.g. user=..., host=...",
  },
  local: { fields: [["dir", "Directory on this server", "/srv/mys3tele"]], hint: "Stored unencrypted unless an encryption key is set." },
};

function renderConnectionFields() {
  const kind = CONNECTION_KINDS[$("conn-kind").value];
  $("conn-fields").replaceChildren(...kind.fields.map(([name, label, placeholder, flags = ""]) => {
    const input = flags.includes("t")
      ? el("textarea", { name, rows: 3, placeholder })
      : el("input", { name, placeholder, type: flags.includes("s") ? "password" : "text", autocomplete: "off" });
    input.required = !flags.includes("o");
    return el("label", {}, `${label} `, input);
  }));
  $("conn-hint").textContent = kind.hint;
}

/** The POST body for the add-connection form. */
function connectionRequest(form) {
  const value = (name) => String(form.get(name) ?? "").trim();
  const kindName = form.get("kind");
  const kind = CONNECTION_KINDS[kindName];
  if (kindName === "telegram") {
    return { kind: "telegram", name: value("name"), api_id: value("api_id"), api_hash: value("api_hash"), channel: value("channel"), login: value("login") };
  }
  if (kindName === "local") return { kind: "local", name: value("name"), dir: value("dir") };
  const params = { ...kind.fixed };
  for (const [name] of kind.fields) {
    if (!["folder", "type", "params"].includes(name) && value(name)) params[name] = value(name);
  }
  for (const line of value("params").split("\n").map((l) => l.trim()).filter(Boolean)) {
    const at = line.indexOf("=");
    if (at < 1) throw new Error(`Option line "${line}" is not key=value.`);
    params[line.slice(0, at).trim()] = line.slice(at + 1).trim();
  }
  return { kind: "rclone", name: value("name"), type: kind.rclone ?? value("type"), folder: value("folder"), params };
}

let loginDraft = null;

/** Shows the next Telegram sign-in question, or finishes when the connection was added. */
async function connectionAdded(result) {
  if (!result.draft) {
    loginDraft = null;
    $("login-step").hidden = true;
    $("conn-form").reset();
    renderConnectionFields();
    return renderConnections();
  }
  loginDraft = result.draft;
  $("login-question").textContent = result.wants === "code"
    ? "Login code (sent to your Telegram app):"
    : `2FA password${result.hint ? ` (hint: ${result.hint})` : ""}:`;
  $("login-answer").type = result.wants === "code" ? "text" : "password";
  $("login-answer").value = "";
  $("login-step").hidden = false;
  $("login-answer").focus();
}

function renderKeyCard(source) {
  const card = $("key-card");
  if (source) {
    card.replaceChildren(el("strong", { textContent: `Encryption key: set (${source}).` }),
      el("p", { textContent: "Keep a copy somewhere safe, e.g. a password manager. Without it, data in your connections cannot be read." }));
    return;
  }
  const keyInput = el("input", { name: "key", placeholder: "paste an existing key (base64)", type: "password", autocomplete: "off" });
  const generate = el("button", { type: "button", textContent: "Generate a new key" });
  generate.addEventListener("click", () => setKey(null).catch(report));
  const form = el("form", { className: "tools" }, keyInput, el("button", { textContent: "Use this key" }));
  form.addEventListener("submit", (e) => { e.preventDefault(); setKey(keyInput.value).catch(report); });
  card.replaceChildren(el("strong", { textContent: "No encryption key yet." }),
    el("p", { textContent: "Telegram and cloud connections need one: data is encrypted with it before it leaves this server." }),
    el("div", { className: "tools" }, generate), form);
}

async function setKey(key) {
  showError();
  const { generated } = await api("POST", "/api/key", key ? { key } : {});
  await renderConnections();
  if (generated) {
    $("key-card").append(el("div", { className: "card" },
      el("strong", { textContent: "Copy this key now and keep it safe: it is shown only once." }),
      el("dl", {}, el("dt", { textContent: "Key" }), el("dd", { textContent: generated }))));
  }
}

async function renderConnections() {
  const c = await api("GET", "/api/connections");
  renderKeyCard(c.key);
  const status = (pending, error) => {
    const cell = el("td", { textContent: error ? `✗ ${error}` : "Checking…", className: error ? "bad" : "" });
    if (!error) {
      pending.then((r) => {
        cell.textContent = r.ok ? `✓ ${r.detail}` : `✗ ${r.detail}`;
        cell.className = r.ok ? "ok" : "bad";
      }).catch((err) => { cell.textContent = `✗ ${err.message}`; cell.className = "bad"; });
    }
    return cell;
  };
  const rows = c.connections.map((x) => el("tr", {},
    el("td", { textContent: x.name }), el("td", { className: "nowrap", textContent: x.kind }), el("td", { textContent: x.detail }),
    el("td", { className: "num", textContent: String(x.buckets) }),
    status(x.error ? null : api("GET", `/api/connections/${x.id}`), x.error),
    el("td", { className: "num" }, dangerButton("Delete", async () => {
      const message = `Delete connection "${x.name}"? Its credentials are removed from this server.`;
      if (!(await confirmByTyping(message, x.name))) return;
      await api("DELETE", `/api/connections/${x.id}`);
      await renderConnections();
    }))));
  if (c.default) {
    rows.unshift(el("tr", {}, el("td", { textContent: "(environment)" }), el("td", { textContent: c.default }),
      el("td", { textContent: "set by environment variables" }), el("td"), status(api("GET", "/api/connection"), null), el("td")));
  }
  $("connections").replaceChildren(...orEmpty(rows, 6, "No connections yet. Add one below."));
}

$("conn-kind").addEventListener("change", renderConnectionFields);
renderConnectionFields();

$("conn-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError();
  const button = e.submitter;
  button.disabled = true; // adding checks the connection, which can take a while
  try {
    await connectionAdded(await api("POST", "/api/connections", connectionRequest(new FormData(e.target))));
  } catch (err) { report(err); } finally { button.disabled = false; }
});

$("login-step").addEventListener("submit", async (e) => {
  e.preventDefault();
  showError();
  try {
    await connectionAdded(await api("POST", "/api/connections/login", { draft: loginDraft, answer: $("login-answer").value }));
  } catch (err) { report(err); }
});

/* ---------- status ---------- */

async function renderStatus() {
  const s = await api("GET", "/api/status");
  const h = Math.floor(s.uptime_secs / 3600), m = Math.floor((s.uptime_secs % 3600) / 60);
  const rows = [
    ["Version", s.version], ["Backend", s.backend ?? "none (buckets use Connections)"], ["Uptime", `${h}h ${m}m`],
    ["Buckets", s.buckets], ["Objects", s.objects], ["Stored in backend", formatBytes(s.bytes)],
    ["Unfinished multipart uploads", s.multipart_uploads], ["App access keys", s.access_keys],
    ["Metadata DB size", formatBytes(s.db_bytes)],
  ];
  const connection = el("dd", { textContent: "Checking…" });
  $("status").replaceChildren(el("dt", { textContent: "Environment backend" }), connection,
    ...rows.flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", { textContent: String(v) })]));
  const c = await api("GET", "/api/connection");
  if (!c.checked) connection.textContent = c.detail;
  else {
    connection.textContent = `${c.ok ? "✓ Connected" : "✗ Not connected"}: ${c.detail}`;
    connection.className = c.ok ? "ok" : "bad";
  }
}

/* ---------- boot ---------- */

async function start() {
  try {
    await api("GET", "/api/status");
  } catch {
    return showLogin();
  }
  $("login").hidden = true;
  $("app").hidden = false;
  show("browser");
}

start();
