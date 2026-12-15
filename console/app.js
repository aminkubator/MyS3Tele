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

const views = { browser: renderBrowser, keys: renderKeys, status: renderStatus };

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
  const xml = await s3("GET", "/");
  $("list-head").replaceChildren(el("tr", {}, el("th", { textContent: "Bucket" }), el("th", { textContent: "Created" }), el("th")));
  const rows = [...xml.getElementsByTagName("Bucket")].map((b) => {
    const name = text(b, "Name");
    return el("tr", {},
      el("td", {}, link(name, () => open(name))),
      el("td", { textContent: formatDate(text(b, "CreationDate")) }),
      el("td", { className: "num" }, dangerButton("Delete", async () => {
        if (!(await confirmByTyping(`Delete bucket "${name}"? It must be empty.`, name))) return;
        await s3("DELETE", `/${encodeURIComponent(name)}`);
        await listBuckets();
      })));
  });
  $("list").replaceChildren(...orEmpty(rows, 3, "No buckets yet."));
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
  const name = new FormData(e.target).get("name");
  try {
    await s3("PUT", `/${encodeURIComponent(name)}`);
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

/* ---------- status ---------- */

async function renderStatus() {
  const s = await api("GET", "/api/status");
  const h = Math.floor(s.uptime_secs / 3600), m = Math.floor((s.uptime_secs % 3600) / 60);
  const rows = [
    ["Version", s.version], ["Backend", s.backend], ["Uptime", `${h}h ${m}m`],
    ["Buckets", s.buckets], ["Objects", s.objects], ["Stored in backend", formatBytes(s.bytes)],
    ["Unfinished multipart uploads", s.multipart_uploads], ["App access keys", s.access_keys],
    ["Metadata DB size", formatBytes(s.db_bytes)],
  ];
  $("status").replaceChildren(...rows.flatMap(([k, v]) => [el("dt", { textContent: k }), el("dd", { textContent: String(v) })]));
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
