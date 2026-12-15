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

# 2) Buat master key enkripsi SEKALI dan simpan di password manager.
#    Kehilangan key = semua data di Telegram tidak bisa dibaca lagi.
openssl rand -base64 32

# 3) Jalankan gateway
TG_API_ID=12345 MYS3_ENCRYPTION_KEY='hasil-openssl-di-atas' \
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
| `MYS3_TG_CHANNEL` | | ID channel format Bot API (`-100…`). Bot harus admin channel dengan izin *Post*, *Edit* (untuk pin pesan backup) dan *Delete messages*; akun user cukup anggota. |
| `MYS3_TG_SEGMENT_BYTES` | 2 097 152 000 | Ukuran maksimum per pesan (batas akun non-Premium) |
| `MYS3_TG_CONCURRENCY` | `2` | Jumlah transfer Telegram paralel, masing-masing untuk upload dan download (untuk menghindari FloodWait) |
| `MYS3_ENCRYPTION_KEY` | | Master key enkripsi at-rest (32 byte, base64). **Wajib untuk backend telegram.** Opsional untuk `local`. |
| `MYS3_ENCRYPTION` | `on` | `off` = izinkan backend telegram tanpa enkripsi (tidak disarankan) |
| `MYS3_BACKUP_INTERVAL_SECS` | `3600` | Interval backup metadata DB ke backend; `0` = mati |
| `MYS3_FREE_DELAY_SECS` | `300` | Jeda sebelum blob yang tidak dipakai dihapus, supaya download yang sedang berjalan dan copy yang bersamaan tetap aman. Antrian hapusnya disimpan di DB, jadi restart tidak meninggalkan blob yatim |

Multipart upload yang tidak selesai lebih dari 7 hari dibatalkan otomatis (dicek setiap menit).

## Enkripsi at-rest

Blob dienkripsi di dalam gateway sebelum dikirim ke backend, jadi Telegram (atau siapa pun yang membaca channel) hanya melihat data acak.

- ChaCha20-Poly1305 per potongan 64 KiB, dengan key unik per blob (diturunkan dari master key + salt acak). Potongan yang diubah, ditukar, atau dipotong ditolak saat dibaca. Range read hanya mengambil potongan yang dibutuhkan; overhead 16 byte per 64 KiB.
- ETag/MD5 tetap dihitung dari data asli, jadi klien S3 tidak melihat perbedaan.
- DB menyimpan sidik jari master key. Gateway **menolak start** jika key berbeda dari yang dipakai sebelumnya, atau jika DB sudah berisi data terenkripsi tetapi key tidak diset, sehingga data baru tidak tercampur key yang salah.
- Data yang ter-upload sebelum enkripsi diaktifkan tetap bisa dibaca (polos); data baru terenkripsi.
- Master key **tidak bisa diganti** saat ini (belum ada re-encrypt). Simpan key dan backup `mys3tele.db` di tempat terpisah: keduanya dibutuhkan untuk membaca data.

## Backup metadata DB

Tanpa `mys3tele.db`, data di backend tidak bisa dibaca. Karena itu gateway mem-backup DB ke backend itu sendiri:

- Setiap `MYS3_BACKUP_INTERVAL_SECS` (default 1 jam), snapshot DB yang konsisten disimpan sebagai blob biasa, jadi **ikut terenkripsi** jika enkripsi aktif. Jika DB tidak berubah, tidak ada upload.
- 7 backup terbaru disimpan; yang lebih lama dihapus.
- Daftar backup ada di satu pesan yang di-pin di channel (backend `local`: file `pointer`), jadi bisa ditemukan tanpa DB. Pesan itu diedit, bukan dikirim ulang, sehingga channel tidak penuh notifikasi pin.
  **Jangan pin pesan lain di channel penyimpanan**: `restore` hanya membaca pesan yang di-pin terakhir.
- Backup baru hanya dibuat jika DB berbeda dari backup terbaru (dicek lewat hash di daftar), jadi restart berulang tidak menggeser riwayat.

Memulihkan di mesin baru (setting backend, channel, dan `MYS3_ENCRYPTION_KEY` sama seperti sebelumnya):

```bash
mys3tele login                # jika telegram.session juga hilang
mys3tele restore              # backup terbaru -> MYS3_DB
mys3tele restore 1            # atau backup sebelumnya (0 = terbaru)
mys3tele serve
```

`restore` menolak menimpa DB yang ada (termasuk file `-wal`/`-shm` sisa). Perubahan setelah backup terakhir (maksimal satu interval) tidak ikut terpulihkan.

## Web console

Buka `http://127.0.0.1:9001` dan login dengan root key. Menu:

- **Browser**: buat/hapus bucket, jelajahi folder, upload (satu PUT per file, maksimal 5 GiB), download, hapus objek.
- **Access Keys**: buat satu key per aplikasi dan cabut kapan saja. Secret ditampilkan sekali saat dibuat.
  Key bisa dibatasi ke daftar bucket tertentu (kosong = semua bucket). Key terbatas hanya bisa membaca, menulis, dan membuat bucket di daftarnya,
  ListBuckets hanya menampilkan bucket miliknya, dan CopyObject dari bucket lain ditolak. Batasan dipilih saat key dibuat; untuk mengubahnya, buat key baru lalu cabut yang lama.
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
