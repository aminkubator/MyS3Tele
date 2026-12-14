import assert from "node:assert/strict";
import { S3Client, CreateBucketCommand, PutObjectCommand, ListObjectsCommand, DeleteObjectsCommand, DeleteBucketCommand } from "@aws-sdk/client-s3";
const s3 = new S3Client({ endpoint: process.env.S3_ENDPOINT, region: "us-east-1", forcePathStyle: true,
  credentials: { accessKeyId: "testkey", secretAccessKey: "testsecret123456" } });
const keys = ["a", "d/1", "d/2", "d/3", "e", "f/x/y"];
await s3.send(new CreateBucketCommand({ Bucket: "v1-test" }));
for (const Key of keys) await s3.send(new PutObjectCommand({ Bucket: "v1-test", Key, Body: "x" }));
const seen = []; let Marker;
do {
  const p = await s3.send(new ListObjectsCommand({ Bucket: "v1-test", Delimiter: "/", MaxKeys: 1, Marker }));
  seen.push(...(p.Contents ?? []).map((o) => o.Key), ...(p.CommonPrefixes ?? []).map((c) => c.Prefix));
  Marker = p.IsTruncated ? p.NextMarker : undefined;
} while (Marker);
assert.deepEqual(seen, ["a", "d/", "e", "f/"]);
await s3.send(new DeleteObjectsCommand({ Bucket: "v1-test", Delete: { Objects: keys.map((Key) => ({ Key })) } }));
await s3.send(new DeleteBucketCommand({ Bucket: "v1-test" }));
console.log("V1 OK");
