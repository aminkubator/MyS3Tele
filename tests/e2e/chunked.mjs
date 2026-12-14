import assert from "node:assert/strict";
import { Readable } from "node:stream";
import { S3Client, CreateBucketCommand, PutObjectCommand, GetObjectCommand, DeleteObjectCommand, DeleteBucketCommand } from "@aws-sdk/client-s3";
const s3 = new S3Client({ endpoint: process.env.S3_ENDPOINT, region: "us-east-1", forcePathStyle: true,
  credentials: { accessKeyId: "testkey", secretAccessKey: "testsecret123456" } });
const data = Buffer.alloc(3 * 1024 * 1024 + 7, 7);
await s3.send(new CreateBucketCommand({ Bucket: "chunked" }));
// A stream body makes the SDK use aws-chunked encoding with an x-amz-checksum-crc32 trailer.
await s3.send(new PutObjectCommand({ Bucket: "chunked", Key: "s.bin", Body: Readable.from([data.subarray(0, 1000), data.subarray(1000)]), ContentLength: data.length }));
const got = Buffer.from(await (await s3.send(new GetObjectCommand({ Bucket: "chunked", Key: "s.bin" }))).Body.transformToByteArray());
assert.deepEqual(got, data);
await s3.send(new DeleteObjectCommand({ Bucket: "chunked", Key: "s.bin" }));
await s3.send(new DeleteBucketCommand({ Bucket: "chunked" }));
console.log("CHUNKED OK");
