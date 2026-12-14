# MyS3Tele

Gateway **S3-compatible** dengan backend penyimpanan modular. Backend default adalah **Telegram** (MTProto, private channel). Aplikasi apa pun (Laravel, Hono, Spring Boot, rclone, dll.) cukup memakai SDK S3 standar.

```
App ──S3 (SigV4)──▶ s3s ──▶ Gateway ──▶ meta (SQLite: bucket, key, ETag, daftar blob)
                                   └──▶ BlobStore: telegram | local | (tambahkan sendiri)
```

Backend hanya menyimpan **blob tanpa nama yang tidak berubah**. Semua urusan S3 ada di metadata DB. Karena itu CopyObject dan CompleteMultipartUpload hanya mengubah metadata (tanpa upload ulang ke Telegram), dan blob baru dihapus saat tidak ada objek yang merujuknya lagi.

## Operasi S3 yang didukung

ListBuckets, CreateBucket, HeadBucket, DeleteBucket, PutObject, GetObject (+Range), HeadObject, DeleteObject, DeleteObjects, CopyObject, ListObjects (V1), ListObjectsV2, CreateMultipartUpload, UploadPart, CompleteMultipartUpload, AbortMultipartUpload.

Integritas data: Content-MD5 dan semua `x-amz-checksum-*` (termasuk trailer aws-chunked yang dikirim SDK AWS baru) diverifikasi. Kalau tidak cocok, respons `BadDigest` dan blob dibuang. Operasi lain mengembalikan `NotImplemented`.

## Menjalankan

```bash
cargo build --release

# 1) Login Telegram sekali (API ID/hash dari https://my.telegram.org).
#    Saat diminta, masukkan bot token dari @BotFather (disarankan) atau nomor HP.
TG_API_ID=12345 TG_API_HASH=xxxx ./target/release/mys3tele login

# 2) Jalankan gateway
TG_API_ID=12345 \
MYS3_TG_CHANNEL=-1001234567890 \
MYS3_ACCESS_KEY=myaccesskey MYS3_SECRET_KEY='rahasia-panjang-acak' \
./target/release/mys3tele serve
```

Untuk development tanpa Telegram: `MYS3_BACKEND=local MYS3_LOCAL_DIR=./data ... mys3tele serve`.

| Variabel | Default | Keterangan |
| --- | --- | --- |
| `MYS3_ACCESS_KEY`, `MYS3_SECRET_KEY` | (wajib) | Root key: login console dan akses S3 penuh. Secret minimal 16 karakter. Tidak ada mode anonim. |
| `MYS3_ADDR` | `127.0.0.1:9000` | Alamat listen S3. Untuk akses remote, pasang di belakang reverse proxy TLS. |
| `MYS3_CONSOLE_ADDR` | `127.0.0.1:9001` | Alamat web console. Jangan diekspos ke internet; akses lewat SSH tunnel atau reverse proxy TLS. |
| `MYS3_DB` | `mys3tele.db` | Metadata DB. **Backup rutin**: tanpa file ini data di Telegram tidak bisa dibaca. |
| `MYS3_BACKEND` | `telegram` | `telegram` atau `local` |
| `MYS3_LOCAL_DIR` | `data` | Direktori blob untuk backend `local` |
| `TG_API_ID` / `TG_API_HASH` | | `TG_API_HASH` hanya dibutuhkan saat `login` |
| `MYS3_TG_SESSION` | `telegram.session` | **Rahasia**: akses penuh ke akun Telegram (file dibuat 0600) |
| `MYS3_TG_CHANNEL` | | ID channel format Bot API (`-100…`). Bot harus admin channel dengan izin *Post* dan *Delete messages*; akun user cukup anggota. |
| `MYS3_TG_SEGMENT_BYTES` | 2 097 152 000 | Ukuran maksimum per pesan (batas akun non-Premium) |
| `MYS3_TG_CONCURRENCY` | `2` | Jumlah transfer Telegram paralel, masing-masing untuk upload dan download (untuk menghindari FloodWait) |
| `MYS3_FREE_DELAY_SECS` | `300` | Jeda sebelum blob yang tidak dipakai dihapus, supaya download yang sedang berjalan dan copy yang bersamaan tetap aman |

Multipart upload yang tidak selesai lebih dari 7 hari dibatalkan otomatis (dicek setiap jam).

## Web console

Buka `http://127.0.0.1:9001` dan login dengan root key. Menu:

- **Browser**: buat/hapus bucket, jelajahi folder, upload (satu PUT per file, maksimal 5 GiB), download, hapus objek.
- **Access Keys**: buat satu key per aplikasi dan cabut kapan saja. Secret ditampilkan sekali saat dibuat.
  Secret tidak disimpan: nilainya `HMAC-SHA256(MYS3_SECRET_KEY, access key)`, jadi DB yang bocor tidak membocorkan secret.
  Akibatnya, **mengganti `MYS3_SECRET_KEY` mengganti semua secret app key**.
- **Status**: backend, jumlah bucket/objek, total ukuran, multipart yang belum selesai, ukuran DB.

Keamanan: session cookie `HttpOnly; SameSite=Strict` (12 jam, hilang saat restart), header anti-CSRF wajib untuk semua perubahan,
CSP ketat, dan objek yang di-download lewat console dikirim dengan `Content-Security-Policy: sandbox` + `attachment` sehingga file HTML yang tersimpan tidak bisa menjalankan script di console.

## Konfigurasi klien (wajib path-style)

- **Laravel** (`config/filesystems.php`, disk `s3`): `'endpoint' => 'http://gateway:9000'`, `'use_path_style_endpoint' => true`, `'region' => 'us-east-1'`
- **Spring Boot / AWS SDK Java v2**: `S3Client.builder().endpointOverride(URI.create("http://gateway:9000")).forcePathStyle(true).region(Region.US_EAST_1)`
- **Hono / Node (`@aws-sdk/client-s3`)**: `new S3Client({ endpoint: "http://gateway:9000", forcePathStyle: true, region: "us-east-1", credentials })`
- **rclone**: `type = s3`, `provider = Other`, `force_path_style = true`

## Menambah backend

Implementasikan `store::BlobStore` (`put`, `get` dengan offset/len, `delete`), lalu daftarkan di `main.rs`.

## Test

```bash
cargo test          # unit test
tests/e2e/run.sh    # end-to-end: AWS SDK JS sungguhan melawan gateway (butuh Node >= 18)
```
