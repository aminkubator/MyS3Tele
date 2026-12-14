// Console flow: root login, app key creation, SigV4 with the derived secret, revocation.
import assert from "node:assert/strict";
import { S3Client, CreateBucketCommand, PutObjectCommand, GetObjectCommand, DeleteObjectCommand, DeleteBucketCommand, ListBucketsCommand, ListObjectsV2Command, CopyObjectCommand } from "@aws-sdk/client-s3";

const console_ = process.env.CONSOLE_ENDPOINT;
const H = { "x-mys3-console": "1", "content-type": "application/json" };
const post = (path, body, cookie) =>
  fetch(console_ + path, { method: "POST", headers: { ...H, ...(cookie && { cookie }) }, body: JSON.stringify(body) });

assert.equal((await post("/api/login", { access_key: "testkey", secret_key: "nope" })).status, 401);
const login = await post("/api/login", { access_key: "testkey", secret_key: "testsecret123456" });
assert.equal(login.status, 200);
const cookie = login.headers.get("set-cookie").split(";")[0];

const created = await post("/api/keys", { name: "e2e-app" }, cookie);
assert.equal(created.status, 201);
const key = await created.json();

const app = new S3Client({ endpoint: process.env.S3_ENDPOINT, region: "us-east-1", forcePathStyle: true,
  credentials: { accessKeyId: key.access_key, secretAccessKey: key.secret_key } });
await app.send(new CreateBucketCommand({ Bucket: "console-test" }));
await app.send(new PutObjectCommand({ Bucket: "console-test", Key: "page.html", Body: "<script>1</script>", ContentType: "text/html" }));
const got = await app.send(new GetObjectCommand({ Bucket: "console-test", Key: "page.html" }));
assert.equal(await got.Body.transformToString(), "<script>1</script>");

// The browser path serves the same object, but sandboxed and as a download.
const viaConsole = await fetch(`${console_}/s3/console-test/page.html`, { headers: { cookie } });
assert.equal(viaConsole.status, 200);
assert.match(viaConsole.headers.get("content-security-policy"), /^sandbox/);
assert.equal(viaConsole.headers.get("content-disposition"), "attachment");
assert.equal((await fetch(`${console_}/s3/console-test/page.html`)).status, 401);

await app.send(new DeleteObjectCommand({ Bucket: "console-test", Key: "page.html" }));
await app.send(new DeleteBucketCommand({ Bucket: "console-test" }));

const revoke = await fetch(`${console_}/api/keys/${key.access_key}`, { method: "DELETE", headers: { ...H, cookie } });
assert.equal(revoke.status, 200);
await assert.rejects(app.send(new ListBucketsCommand({})), (e) => e.name === "InvalidAccessKeyId");

// A key limited to one bucket: cannot see, read, list, copy from or create other buckets.
const client = (k) => new S3Client({ endpoint: process.env.S3_ENDPOINT, region: "us-east-1", forcePathStyle: true,
  credentials: { accessKeyId: k.access_key, secretAccessKey: k.secret_key } });
const root = client({ access_key: "testkey", secret_key: "testsecret123456" });
for (const Bucket of ["mine-bucket", "other-bucket"]) {
  await root.send(new CreateBucketCommand({ Bucket }));
  await root.send(new PutObjectCommand({ Bucket, Key: "f", Body: Bucket }));
}
const badScope = await post("/api/keys", { name: "bad", buckets: ["Not_A_Bucket"] }, cookie);
assert.equal(badScope.status, 400);
const limitedKey = await (await post("/api/keys", { name: "limited", buckets: ["mine-bucket"] }, cookie)).json();
assert.deepEqual(limitedKey.buckets, ["mine-bucket"]);
const limited = client(limitedKey);
const denied = (e) => e.name === "AccessDenied";
assert.deepEqual((await limited.send(new ListBucketsCommand({}))).Buckets.map((b) => b.Name), ["mine-bucket"]);
assert.equal(await (await limited.send(new GetObjectCommand({ Bucket: "mine-bucket", Key: "f" }))).Body.transformToString(), "mine-bucket");
await assert.rejects(limited.send(new GetObjectCommand({ Bucket: "other-bucket", Key: "f" })), denied);
await assert.rejects(limited.send(new ListObjectsV2Command({ Bucket: "other-bucket" })), denied);
await assert.rejects(limited.send(new PutObjectCommand({ Bucket: "other-bucket", Key: "x", Body: "x" })), denied);
await assert.rejects(limited.send(new CreateBucketCommand({ Bucket: "new-bucket" })), denied);
await assert.rejects(limited.send(new CopyObjectCommand({ Bucket: "mine-bucket", Key: "stolen", CopySource: "other-bucket/f" })), denied);
for (const Bucket of ["mine-bucket", "other-bucket"]) {
  await root.send(new DeleteObjectCommand({ Bucket, Key: "f" }));
  await root.send(new DeleteBucketCommand({ Bucket }));
}
console.log("CONSOLE OK");
