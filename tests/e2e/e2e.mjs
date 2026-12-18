// End-to-end check of the gateway with the official AWS JS SDK v3 (default checksum settings).
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  S3Client, CreateBucketCommand, PutObjectCommand, GetObjectCommand, HeadObjectCommand,
  ListObjectsV2Command, DeleteObjectCommand, DeleteObjectsCommand, CopyObjectCommand,
  ListBucketsCommand, DeleteBucketCommand, CreateMultipartUploadCommand, UploadPartCommand,
  CompleteMultipartUploadCommand,
} from "@aws-sdk/client-s3";
import { Upload } from "@aws-sdk/lib-storage";
// Already installed with client-s3: what @aws-sdk/s3-request-presigner uses underneath.
import { SignatureV4 } from "@smithy/signature-v4";

const s3 = new S3Client({
  endpoint: process.env.S3_ENDPOINT, region: "us-east-1", forcePathStyle: true,
  credentials: { accessKeyId: "testkey", secretAccessKey: "testsecret123456" },
});
const B = "app-bucket";
const text = async (r) => Buffer.from(await r.Body.transformToByteArray());

await s3.send(new CreateBucketCommand({ Bucket: B }));
assert.ok((await s3.send(new ListBucketsCommand({}))).Buckets.some((b) => b.Name === B));

// Single PUT (SDK sends CRC32 via aws-chunked trailer by default)
const small = Buffer.from("hello telegram s3");
const put = await s3.send(new PutObjectCommand({ Bucket: B, Key: "docs/a.txt", Body: small, ContentType: "text/plain" }));
assert.equal(put.ETag, `"${crypto.createHash("md5").update(small).digest("hex")}"`);
assert.deepEqual(await text(await s3.send(new GetObjectCommand({ Bucket: B, Key: "docs/a.txt" }))), small);
const head = await s3.send(new HeadObjectCommand({ Bucket: B, Key: "docs/a.txt" }));
assert.equal(head.ContentLength, small.length);
assert.equal(head.ContentType, "text/plain");

// Range
const part = await s3.send(new GetObjectCommand({ Bucket: B, Key: "docs/a.txt", Range: "bytes=6-13" }));
assert.equal((await text(part)).toString(), "telegram");
assert.equal(part.ContentRange, `bytes 6-13/${small.length}`);

// Presigned URLs (e.g. Laravel's temporaryUrl, signed for an unsigned payload like every S3 presigner):
// GET and PUT work; a tampered signature, another key or an expired URL is refused
class NodeSha256 {
  constructor(secret) { this.h = secret ? crypto.createHmac("sha256", secret) : crypto.createHash("sha256"); }
  update(data) { this.h.update(data); }
  async digest() { return new Uint8Array(this.h.digest()); }
}
const signer = new SignatureV4({ service: "s3", region: "us-east-1", sha256: NodeSha256,
  credentials: { accessKeyId: "testkey", secretAccessKey: "testsecret123456" } });
const endpoint = new URL(process.env.S3_ENDPOINT);
const presign = async (method, key, expiresIn, signingDate = new Date()) => {
  const r = await signer.presign({ method, protocol: endpoint.protocol, hostname: endpoint.hostname, port: Number(endpoint.port),
    path: `/${B}/${key}`, query: {}, headers: { host: endpoint.host, "x-amz-content-sha256": "UNSIGNED-PAYLOAD" } }, { expiresIn, signingDate });
  return `${endpoint.origin}${r.path}?${new URLSearchParams(r.query)}`;
};
const getUrl = await presign("GET", "docs/a.txt", 60);
const viaUrl = await fetch(getUrl);
assert.equal(viaUrl.status, 200);
assert.deepEqual(Buffer.from(await viaUrl.arrayBuffer()), small);
assert.equal((await fetch(getUrl.replace(/X-Amz-Signature=[0-9a-f]/, (m) => m.slice(0, -1) + (m.endsWith("0") ? "1" : "0")))).status, 403);
assert.equal((await fetch(getUrl.replace("docs/a.txt", "docs/other.txt"))).status, 403, "signature binds the key");
const expired = await presign("GET", "docs/a.txt", 60, new Date(Date.now() - 3600 * 1000));
assert.equal((await fetch(expired)).status, 403, "expired");
const putUrl = await presign("PUT", "docs/presigned.txt", 60);
assert.equal((await fetch(putUrl, { method: "PUT", body: "uploaded via presigned url" })).status, 200);
assert.equal((await text(await s3.send(new GetObjectCommand({ Bucket: B, Key: "docs/presigned.txt" })))).toString(), "uploaded via presigned url");
await s3.send(new DeleteObjectCommand({ Bucket: B, Key: "docs/presigned.txt" }));

// Multipart (3 parts of 5 MiB + tail), then ranged read across a part boundary
const big = crypto.randomBytes(16 * 1024 * 1024 + 123);
await new Upload({ client: s3, params: { Bucket: B, Key: "big.bin", Body: big }, partSize: 5 * 1024 * 1024 }).done();
const bigHead = await s3.send(new HeadObjectCommand({ Bucket: B, Key: "big.bin" }));
assert.equal(bigHead.ContentLength, big.length);
assert.match(bigHead.ETag, /-4"$/);
assert.deepEqual(await text(await s3.send(new GetObjectCommand({ Bucket: B, Key: "big.bin" }))), big);
const s = 5 * 1024 * 1024 - 10;
const cross = await text(await s3.send(new GetObjectCommand({ Bucket: B, Key: "big.bin", Range: `bytes=${s}-${s + 19}` })));
assert.deepEqual(cross, big.subarray(s, s + 20));

// Tampered checksum must be rejected
await assert.rejects(
  s3.send(new PutObjectCommand({ Bucket: B, Key: "bad.txt", Body: small, ChecksumCRC32: "AAAAAA==" })),
  (e) => e.name === "BadDigest",
);

// Copy (metadata only), listing with delimiter, batch delete
await s3.send(new CopyObjectCommand({ Bucket: B, Key: "docs/b.txt", CopySource: `${B}/docs/a.txt` }));
for (const k of ["docs/sub/c.txt", "z.txt"]) await s3.send(new PutObjectCommand({ Bucket: B, Key: k, Body: "x" }));
const top = await s3.send(new ListObjectsV2Command({ Bucket: B, Delimiter: "/" }));
assert.deepEqual(top.Contents.map((o) => o.Key), ["big.bin", "z.txt"]);
assert.deepEqual(top.CommonPrefixes.map((p) => p.Prefix), ["docs/"]);
const keys = [];
let token;
do {
  const page = await s3.send(new ListObjectsV2Command({ Bucket: B, MaxKeys: 2, ContinuationToken: token }));
  keys.push(...page.Contents.map((o) => o.Key));
  token = page.NextContinuationToken;
} while (token);
assert.deepEqual(keys, ["big.bin", "docs/a.txt", "docs/b.txt", "docs/sub/c.txt", "z.txt"]);

// CopyObject keeps the source content type unless MetadataDirective=REPLACE (AWS semantics)
await s3.send(new CopyObjectCommand({ Bucket: B, Key: "c1", CopySource: `${B}/docs/a.txt`, ContentType: "image/png" }));
assert.equal((await s3.send(new HeadObjectCommand({ Bucket: B, Key: "c1" }))).ContentType, "text/plain");
await s3.send(new CopyObjectCommand({ Bucket: B, Key: "c1", CopySource: `${B}/docs/a.txt`, ContentType: "image/png", MetadataDirective: "REPLACE" }));
assert.equal((await s3.send(new HeadObjectCommand({ Bucket: B, Key: "c1" }))).ContentType, "image/png");
await s3.send(new DeleteObjectCommand({ Bucket: B, Key: "c1" }));

// User metadata (rclone keeps file times in x-amz-meta-mtime) on put, multipart, copy and get
const Metadata = { mtime: "1577934245.5" };
await s3.send(new PutObjectCommand({ Bucket: B, Key: "m1", Body: "x", Metadata }));
assert.deepEqual((await s3.send(new HeadObjectCommand({ Bucket: B, Key: "m1" }))).Metadata, Metadata);
const got = await s3.send(new GetObjectCommand({ Bucket: B, Key: "m1" }));
await got.Body.transformToString(); // an unread body keeps its socket (and node) alive
assert.deepEqual(got.Metadata, Metadata);
await s3.send(new CopyObjectCommand({ Bucket: B, Key: "m2", CopySource: `${B}/m1` }));
assert.deepEqual((await s3.send(new HeadObjectCommand({ Bucket: B, Key: "m2" }))).Metadata, Metadata, "copy keeps metadata");
await s3.send(new CopyObjectCommand({ Bucket: B, Key: "m2", CopySource: `${B}/m1`, Metadata: { mtime: "1" }, MetadataDirective: "REPLACE" }));
assert.deepEqual((await s3.send(new HeadObjectCommand({ Bucket: B, Key: "m2" }))).Metadata, { mtime: "1" });
const mp = await s3.send(new CreateMultipartUploadCommand({ Bucket: B, Key: "m3", Metadata }));
const mpPart = await s3.send(new UploadPartCommand({ Bucket: B, Key: "m3", UploadId: mp.UploadId, PartNumber: 1, Body: "x" }));
await s3.send(new CompleteMultipartUploadCommand({ Bucket: B, Key: "m3", UploadId: mp.UploadId, MultipartUpload: { Parts: [{ PartNumber: 1, ETag: mpPart.ETag }] } }));
assert.deepEqual((await s3.send(new HeadObjectCommand({ Bucket: B, Key: "m3" }))).Metadata, Metadata, "multipart keeps metadata");
await assert.rejects(s3.send(new PutObjectCommand({ Bucket: B, Key: "m4", Body: "x", Metadata: { big: "v".repeat(3000) } })), (e) => e.name === "MetadataTooLarge");
await s3.send(new DeleteObjectsCommand({ Bucket: B, Delete: { Objects: ["m1", "m2", "m3"].map((Key) => ({ Key })) } }));

// A retried CompleteMultipartUpload (response lost) succeeds with the same ETag
const { UploadId } = await s3.send(new CreateMultipartUploadCommand({ Bucket: B, Key: "mp" }));
const { ETag: partTag } = await s3.send(new UploadPartCommand({ Bucket: B, Key: "mp", UploadId, PartNumber: 1, Body: "part" }));
const complete = new CompleteMultipartUploadCommand({ Bucket: B, Key: "mp", UploadId, MultipartUpload: { Parts: [{ PartNumber: 1, ETag: partTag }] } });
const first = await s3.send(complete);
assert.equal((await s3.send(complete)).ETag, first.ETag);
await assert.rejects(
  s3.send(new CompleteMultipartUploadCommand({ Bucket: B, Key: "mp", UploadId, MultipartUpload: { Parts: [{ PartNumber: 1, ETag: '"00000000000000000000000000000000"' }] } })),
  (e) => e.name === "NoSuchUpload",
);
await s3.send(new DeleteObjectCommand({ Bucket: B, Key: "mp" }));

await s3.send(new DeleteObjectCommand({ Bucket: B, Key: "docs/a.txt" }));
assert.deepEqual(await text(await s3.send(new GetObjectCommand({ Bucket: B, Key: "docs/b.txt" }))), small, "copy survives source delete");
await s3.send(new DeleteObjectsCommand({ Bucket: B, Delete: { Objects: keys.map((Key) => ({ Key })) } }));
await assert.rejects(s3.send(new HeadObjectCommand({ Bucket: B, Key: "z.txt" })), (e) => e.name === "NotFound");
await s3.send(new DeleteBucketCommand({ Bucket: B }));

// Wrong secret must be refused
const evil = new S3Client({ endpoint: process.env.S3_ENDPOINT, region: "us-east-1", forcePathStyle: true,
  credentials: { accessKeyId: "testkey", secretAccessKey: "wrong" } });
await assert.rejects(evil.send(new ListBucketsCommand({})), (e) => e.name === "SignatureDoesNotMatch");

console.log("E2E OK");
