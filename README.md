# MyS3Tele

Gateway **S3-compatible** dengan backend penyimpanan modular. Backend default adalah **Telegram** (MTProto, private channel). Aplikasi apa pun (Laravel, Hono, Spring Boot, rclone, dll.) cukup memakai SDK S3 standar.

```
App ──S3 (SigV4)──▶ s3s ──▶ Gateway ──▶ meta (SQLite: bucket, key, ETag, daftar blob)
                                   └──▶ BlobStore: telegram | local | (tambahkan sendiri)
```

Backend hanya menyimpan **blob tanpa nama yang tidak berubah**. Semua urusan S3 ada di metadata DB. Karena itu CopyObject dan CompleteMultipartUpload hanya mengubah metadata (tanpa upload ulang ke Telegram), dan blob baru dihapus saat tidak ada objek yang merujuknya lagi.

## Operasi S3 yang didukung

ListBuckets, CreateBucket, HeadBucket, DeleteBucket, PutObject, GetObject (+Range), HeadObject, DeleteObject, DeleteObjects, CopyObject, ListObjects (V1), ListObjectsV2, CreateMultipartUpload, UploadPart, CompleteMultipartUpload, AbortMultipartUpload.

User metadata (`x-amz-meta-*`, maksimal 2 KiB) disimpan dan dikembalikan oleh GetObject/HeadObject, ikut tersalin oleh CopyObject (kecuali `MetadataDirective=REPLACE`).

**Presigned URL** (mis. `Storage::temporaryUrl()` di Laravel) untuk GET dan PUT didukung; URL yang diubah, untuk key lain, atau kedaluwarsa ditolak.

Bila Telegram membalas FloodWait lebih lama dari yang ditunggu otomatis, upload dijawab `503 SlowDown` (bagian yang sempat terkirim dihapus). SDK S3 mengulang respons itu sendiri dengan jeda.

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
| `MYS3_BACKEND` | `telegram` bila `MYS3_TG_CHANNEL` diisi, selain itu `none` | Backend dari environment: `telegram`, `local`, atau `none` (semua bucket memakai koneksi dari console) |
| `MYS3_LOCAL_DIR` | `data` | Direktori blob untuk backend `local` |
| `TG_API_ID` / `TG_API_HASH` | | `TG_API_HASH` hanya dibutuhkan saat `login` |
| `MYS3_TG_SESSION` | `telegram.session` | **Rahasia**: akses penuh ke akun Telegram (file dibuat 0600) |
| `MYS3_TG_CHANNEL` | | ID channel format Bot API (`-100…`). Bot harus admin channel dengan izin *Post*, *Edit* (untuk pin pesan backup) dan *Delete messages*; akun user cukup anggota. |
| `MYS3_TG_SEGMENT_BYTES` | 2 097 152 000 | Ukuran maksimum per pesan (batas akun non-Premium) |
| `MYS3_TG_CONCURRENCY` | `2` | Jumlah transfer Telegram paralel per akun (akun utama dan tiap bot pembantu), masing-masing untuk upload dan download (untuk menghindari FloodWait) |
| `MYS3_ENCRYPTION_KEY` | | Master key enkripsi at-rest (32 byte, base64). **Wajib untuk backend telegram.** Opsional untuk `local`. Bila kosong, dibaca dari `MYS3_KEY_FILE`. |
| `MYS3_KEY_FILE` | `mys3tele.key` | File master key yang dibuat dari console (0600). **Rahasia; simpan salinannya di password manager.** |
| `MYS3_CONN_DIR` | `connections` | **Rahasia**: session Telegram dan `rclone.conf` milik koneksi console (file 0600) |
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

## Pindah server

Untuk memindahkan gateway ke komputer lain tanpa kehilangan apa pun:

1. Di console lama, menu **Status** → **Move to another server**: isi password (minimal 16 karakter) lalu **Export**.
   File `mys3tele-export.mys3` berisi snapshot metadata DB, encryption key, session Telegram backend environment,
   semua rahasia koneksi (`MYS3_CONN_DIR`), dan variabel `MYS3_*`/`TG_*` (kecuali path dan `MYS3_ENCRYPTION_KEY`),
   semuanya dienkripsi dengan password itu (PBKDF2-SHA256 600.000 iterasi + ChaCha20-Poly1305).
2. Salin file ke server baru, lalu **sebelum** `serve` pertama:

   ```bash
   mys3tele import mys3tele-export.mys3   # menanyakan password
   ```

   Import menulis ke `MYS3_DB`, `MYS3_KEY_FILE`, `MYS3_TG_SESSION`, `MYS3_CONN_DIR` (default: folder saat ini) dan
   `mys3tele.env`, semuanya 0600, dan menolak bila salah satunya sudah ada.
3. **Matikan server lama untuk selamanya**: dua server dengan session Telegram yang sama bisa membuat session dicabut Telegram,
   dan keduanya akan menimpa backup DB yang sama.
4. Periksa `mys3tele.env` (misalnya `MYS3_LOCAL_DIR` atau alamat listen), lalu `source mys3tele.env && mys3tele serve`.

Siapa pun yang memegang file export **dan** password-nya menguasai seluruh storage. Simpan password di password manager,
dan hapus file export setelah import berhasil. Perubahan setelah export (upload baru) tidak ikut; export ulang tepat sebelum pindah.

## Web console

Buka `http://127.0.0.1:9001` dan login dengan root key. Menu:

- **Browser**: buat/hapus bucket, jelajahi folder, upload (satu PUT per file, maksimal 5 GiB), download, hapus objek.
- **Access Keys**: buat satu key per aplikasi dan cabut kapan saja. Secret ditampilkan sekali saat dibuat.
  Key bisa dibatasi ke daftar bucket tertentu (kosong = semua bucket). Key terbatas hanya bisa membaca, menulis, dan membuat bucket di daftarnya,
  ListBuckets hanya menampilkan bucket miliknya, dan CopyObject dari bucket lain ditolak. Batasan dipilih saat key dibuat; untuk mengubahnya, buat key baru lalu cabut yang lama.
  Secret tidak disimpan: nilainya `HMAC-SHA256(MYS3_SECRET_KEY, access key)`, jadi DB yang bocor tidak membocorkan secret.
  Akibatnya, **mengganti `MYS3_SECRET_KEY` mengganti semua secret app key**.
- **Connections**: tempat data bucket disimpan; lihat bagian berikut.
- **Status**: backend, status koneksinya, jumlah bucket/objek, total ukuran, multipart yang belum selesai, ukuran DB.

Keamanan: session cookie `HttpOnly; SameSite=Strict` (12 jam, hilang saat restart), header anti-CSRF wajib untuk semua perubahan,
CSP ketat, dan objek yang di-download lewat console dikirim dengan `Content-Security-Policy: sandbox` + `attachment` sehingga file HTML yang tersimpan tidak bisa menjalankan script di console.

## Koneksi (Telegram, Google Drive, S3, Dropbox, rclone)

Selain backend dari environment, koneksi bisa ditambahkan dari menu **Connections** di console.
Setiap bucket memilih koneksinya saat dibuat dan tetap di sana. Bucket yang dibuat lewat S3 API memakai backend environment, atau koneksi tertua bila tidak ada.

1. **Encryption key**: buat (atau tempel) master key sekali. Key disimpan di `MYS3_KEY_FILE` dengan izin 0600 dan
   ditampilkan sekali; **simpan salinannya**. Koneksi pihak ketiga ditolak sebelum key ada, karena semua data dienkripsi di server ini sebelum dikirim.
   Bila `MYS3_ENCRYPTION_KEY` sudah diset, key itu yang dipakai.
2. **Telegram**: API ID dan hash (https://my.telegram.org), ID channel, lalu bot token (langsung aktif) atau nomor HP
   (console lalu meminta kode login dan, bila ada, password 2FA).
3. **Google Drive, Dropbox, S3, dan backend [rclone](https://rclone.org/overview/) lain**: butuh program `rclone` di server.
   Untuk Drive/Dropbox, jalankan `rclone authorize "drive"` (atau `"dropbox"`) di komputer yang punya browser, lalu tempel JSON token-nya.
   Untuk S3, pakai key yang dibatasi ke satu bucket.

**Bot pembantu (pool)**: koneksi Telegram (termasuk backend environment) bisa diberi bot tambahan di Connections → **Add a helper bot**
(API hash + bot token). Buat bot di @BotFather lalu jadikan admin channel dengan izin *Post* dan *Delete messages*; saat ditambahkan,
bot dicek dengan mengirim dan menghapus satu pesan. Upload dan download bergiliran memakai semua akun; akun yang kena FloodWait
diistirahatkan sampai waktunya habis, dan bila semua sedang istirahat, klien mendapat `503 SlowDown`. Penghapusan dicoba lewat bot
dulu (admin), karena akun user biasa hanya boleh menghapus pesannya sendiri. Pesan backup DB yang di-pin tetap milik akun utama.
Bot dicek ulang setiap start; yang gagal (token dicabut, bukan admin lagi) dilewati dengan peringatan di log. Bot yang
kehilangan haknya saat berjalan diistirahatkan 10 menit (klien mendapat `503 SlowDown` dan mengulang lewat akun lain).
Bot bisa dilepas lewat tombol **Remove**; session-nya ikut dihapus.

Koneksi dicek saat ditambahkan; yang gagal tidak disimpan. Koneksi hanya bisa dihapus bila tidak ada lagi bucket dan data di dalamnya.

Rahasia koneksi tidak disimpan di DB: session Telegram ada di `MYS3_CONN_DIR` (0600), dan `rclone.conf` dienkripsi dengan password
yang diturunkan dari master key. Backup DB berisi profil koneksi tanpa rahasianya. **Backup `MYS3_CONN_DIR` bersama key**;
`mys3tele restore` hanya membaca dari backend environment.

## Konfigurasi klien (wajib path-style)

- **Laravel** (`config/filesystems.php`, disk `s3`): `'endpoint' => 'http://gateway:9000'`, `'use_path_style_endpoint' => true`, `'region' => 'us-east-1'`
- **Spring Boot / AWS SDK Java v2**: `S3Client.builder().endpointOverride(URI.create("http://gateway:9000")).forcePathStyle(true).region(Region.US_EAST_1)`
- **Hono / Node (`@aws-sdk/client-s3`)**: `new S3Client({ endpoint: "http://gateway:9000", forcePathStyle: true, region: "us-east-1", credentials })`
- **rclone**: `type = s3`, `provider = Other`, `force_path_style = true`

## Mount sebagai drive (rclone)

Bucket bisa dipakai sebagai folder/drive biasa di Linux, Windows dan macOS lewat [rclone](https://rclone.org/downloads/).
Buat key di console (**Access Keys**), lalu buka **Mount as a drive with rclone** pada kartu key baru: isinya
sudah siap ditempel ke `rclone.conf` (lokasinya: `rclone config file`). Sesuaikan `endpoint` bila komputer klien
menjangkau gateway lewat alamat lain.

| OS | Perlu | Perintah |
| --- | --- | --- |
| Linux | `fuse3` | `rclone mount mys3tele:BUCKET ~/MyS3Tele --vfs-cache-mode full` |
| Windows | [WinFsp](https://winfsp.dev) | `rclone mount mys3tele:BUCKET M: --vfs-cache-mode full` |
| macOS | tidak ada (NFS bawaan) | `rclone nfsmount mys3tele:BUCKET ~/MyS3Tele --vfs-cache-mode full` |

`--vfs-cache-mode full` wajib untuk backend selambat Telegram: file dibaca/ditulis di cache lokal dulu dan di-upload
di belakang (setelah ~5 detik tidak berubah), sehingga editor, pemutar video dan seek di file besar berjalan normal.
Tanggal file disimpan sebagai metadata objek (`x-amz-meta-mtime`). Catatan: rename folder = salin + hapus tiap
objek (S3 tidak punya rename), tapi di sini salinan hanya mencatat ulang metadata, tanpa upload ulang. Mengubah
sebagian file besar berarti meng-upload ulang seluruh file. Jangan unmount saat upload di belakang belum selesai.

## Menambah backend

Implementasikan `store::BlobStore` (`put`, `get` dengan offset/len, `delete`), lalu daftarkan di `main.rs` (backend environment)
atau `Connections::open` di `connections.rs` (koneksi console). Kebanyakan layanan cloud sudah tercakup lewat rclone.

## Test

```bash
cargo test          # unit test
tests/e2e/run.sh    # end-to-end: AWS SDK JS sungguhan melawan gateway (butuh Node >= 18)
```
