# CHANGELOG

## v2.7.3 (code 106) — fix tree kosong setelah toolbar pindah ke TopAppBar

- Regresi v2.7.2: `Column` pembungkus tree tertutup terlalu awal sehingga
  `LazyColumn` kehilangan constraint tinggi dan seluruh card/folder tidak
  terlihat. Struktur dipulihkan: baris fokus + `LazyColumn` dengan
  `Modifier.weight(1f)` di dalam `Column`, dialogs setelah `Column` ditutup.

## v2.7.2 (code 105) — toolbar satu baris, tree "subs" bawaan, rotate per kartu, add via URI

- Toolbar tree (New folder, Tree, Expand/collapse, Subscription) dipindah ke
  TopAppBar sehingga sebaris dengan ikon Debug (bug) dan Settings (gear);
  baris ikon di dalam tree dihapus. Ikon Tree punya popup (Export all tree /
  Export this folder / Import tree); Expand/collapse satu ikon dengan popup
  (Expand all / Collapse all) yang ikut membuka header `subs` & Examples.
- Folder **subs** bawaan setara Examples: independen, tanpa opsi hapus/rename,
  berisi satu akun per protokol (VLESS, VMess, Trojan, Shadowsocks) hasil
  generator subscription. Profil di dalamnya ditandai `folderId = -1`
  (`SUBSCRIPTION_SUBS_FOLDER_ID`) dan diblokir dari hapus.
- Rotate 1 akun 1 protokol lewat menu titik tiga di kartu profil `subs`
  ("Rotate account"): hanya protokol itu yang diganti ke node berikutnya dari
  pool feed; pool lama dipakai ulang, fetch ulang hanya bila kosong.
- Dialog Subscription kini hanya memilih sumber feed (tanpa nama folder);
  feed disimpan di prefs `hydra_subscriptions/subs_source`, isi `subs`
  di-refresh di tempat.
- Menu **Add** punya tile **From URI**: menempel `vless://`, `vmess://`,
  `trojan://`, atau `ss://` langsung menambah akun.

## v2.7.1 (code 104) — mirror subs Yuki, dropdown rotate, Shadowsocks, toolbar icon, buang check-update & donasi

- **Subscription Yuki**: seluruh daftar feed bawaan `yuki`
  (`BuiltinSubscriptions.kt`, 40 sumber) disalin ke
  `SubscriptionManager.BUILTINS`. Dialog **Subscription** dan
  **Rotate from subscription…** sekarang punya dropdown/picker sumber feed
  (built-in atau URL custom), jadi rotate bisa memilih subs mana.
  Tetap 1 akun per protokol, protokol dicampur dalam satu folder (VLESS, VMess,
  Trojan, Shadowsocks).
- **Protokol Shadowsocks** ditambahkan: `TunnelType.SHADOWSOCKS`,
  field profil `ssPort`/`ssMethod`/`ssPassword` (DB v48, `MIGRATION_47_48`),
  parser `ss://` SIP002 + legacy di `ConfigImporter`, export `ss://` di
  `ConfigExporter`, dan `ShadowsocksBridge` (SOCKS5 lokal -> AEAD
  aes-128/256-gcm, chacha20-ietf-poly1305, none; TCP). `ss://` juga masuk
  pool subscription dan ikut rotate.
- **Toolbar Profiles** kini icon-only: New folder, Tree (popup: Export all
  tree / Export this folder / Import tree), Expand-collapse satu tombol
  (popup: Expand all / Collapse all), Subscription.
- Judul "HYDRA" di TopAppBar dihapus.
- "Check for updates" dihapus (UI + auto-check).
- Card/dialog dukungan donasi (USDT & Monero) dihapus dari Settings dan About.

## v2.7.0 (code 103) — tree view, folder bersarang, contoh terpisah, subscription

- **Tree view menggantikan daftar kartu.** `presentation/main/ProfileTree.kt`:
  folder bisa bersarang tanpa batas (`folders` table, `parent_id`), chevron
  collapse/expand per folder, tombol **Expand all** / **Collapse all**.
  Membuat folder/subfolder lewat tombol Folder atau menu titik tiga folder.
- **Focus folder.** Menu folder → Focus folder: hanya subtree folder itu yang
  ditampilkan, dengan breadcrumb "Focused: Root / A / B" dan tombol X untuk
  keluar fokus.
- **Contoh punya tree sendiri.** Profil `isExample` tidak lagi bercampur; ada
  header "Examples (built-in)" yang bisa dibuka/tutup di bawah tree user.
  Menu titik tiga tiap profil sekarang punya **Copy / duplicate** dan
  **Move to folder** — contoh bisa disalin jadi profil biasa.
- **Export / import tree.** `data/export/TreeBundle.kt` (format JSON
  `HYDRA-TREE-V1`) mengekspor seluruh tree atau satu folder subtree
  ("Export all tree" / "Export this folder") lengkap dengan folder dan profil
  di dalamnya (memakai format profil yang sudah ada). Import mendeteksi bundle
  itu otomatis di dialog Import yang sama: folder dibuat ulang, profil masuk ke
  folder masing-masing.
- **Subscription.** Tombol **Subscription** menambah folder subscription.
  Default: `github.com/Au1rxx/free-vpn-subscriptions` (`output/v2ray-base64.txt`,
  refresh per jam). `data/export/SubscriptionManager.kt` fetch feed (plain atau
  base64), ambil kandidat VLESS/VMess/Trojan (Shadowsocks/Hysteria2 diabaikan),
  probe TCP untuk memilih node aktif, satu akun per protokol. Menu folder
  subscription: **Update subscription** (fetch ulang) dan **Rotate account**
  (pindah ke kandidat berikutnya yang reachable dari pool tersimpan).
- DB versi 47 (`MIGRATION_46_47`): tabel `folders` + kolom
  `server_profiles.folder_id`.

## v2.6.17 (code 102) — dialog tidak mengulang crash lama + jurnal run aktif

- Dialog crash tidak lagi menampilkan laporan basi tiap launch: setelah
  `hydra-dead-run-*.txt` berhasil dipublikasikan, antreannya dibersihkan
  (`RunJournal.clearPending`), dan menutup dialog membersihkan marker pending
  (`RunJournal`, `CrashHandler`, `NativeCrashLogger`); file di
  `Download/hydra-crash/` tetap ada.
- `CrashBundle` menyertakan `---- 1b. CURRENT RUN JOURNAL ----` (jurnal proses
  yang sedang berjalan), jadi terlihat apakah run setelah update sudah sampai
  `connected` atau masih `connecting`.

## v2.6.16 (code 101) — akar force close saat connect: simbol JNI hev basi

Crashlog v2.6.15 akhirnya menunjukkan penyebab sebenarnya (bukan — tanda
"connect" gagal karena crashlog baru jalan):

- Jurnal dead-run: `STATE connecting:ui` → `STAGE ui-connect tunnel=DNSTT`, lalu
  mati. Log file berhenti di:
  `HevSocks5Tunnel: Stopping tunnel...` — tepat sebelum `nativeStop()`.
- `app/src/main/cpp/hev-socks5-tunnel/hev_jni.c` masih mengekspor nama
  `Java_app_slipnet_tunnel_HevSocks5Tunnel_*` (paket SlipNet lama), sedangkan
  kelas Kotlin-nya `net.hydra.tunnel.tunnel.HevSocks5Tunnel`. Setiap panggilan
  native (`nativeStart`/`nativeStop`/`nativeIsRunning`/...) melempar
  `UnsatisfiedLinkError` → keluar dari `withContext(Dispatchers.IO)` di
  cleanup `connect()` yang hanya `catch (Exception)`, jadi korutin mati, app
  force close sebelum tunnel pernah start. Ini yang bikin semua tipe tunnel
  tidak pernah connect.
- Perbaikan: 6 simbol di `hev_jni.c` dan 3 simbol di
  `socket_ops/socket_ops_jni.c` (`NativeSocket`) diganti ke paket
  `net.hydra.tunnel.tunnel`. Cleanup di `connect()` sekarang `catch Throwable`,
  catch di `HevSocks5Tunnel` juga `Throwable`.
- `LockPasswordUtil` masih `System.loadLibrary("slipstream")` padahal
  `libslipstream.so` sudah tidak dibangun (Slipstream dihapus dari fork) —
  pemicu `UnsatisfiedLinkError` lain di jalur profil terkunci/ekspor config.
  Kunci AES turunan SHA-256 di proses, tanpa native.

## v2.6.15 (code 100) — bukti hidup crashlog + hanya arm64-v8a

Lanjutan v2.6.14: laporan masih tidak muncul sama sekali. Dua perubahan:

- **Status file tiap launch**: `NativeCrashLogger.publishStatus()` menulis
  `Download/hydra-crash/hydra-status.txt` (nama tetap, versi lama dihapus lewat
  query MediaStore) berisi: versi, perangkat, HANDLER STATUS, jurnal run yang
  sedang berjalan (`RunJournal.currentJournal`), dead-run yang masih antre, dan
  session detail. Ini memisahkan dua hal yang dulu tampak sama: "tidak ada yang
  crash" vs "jalur publikasi rusak". Kalau setelah membuka aplikasi file ini
  ada, pipeline tulis jalan; kalau tetap tidak ada, MediaStore perangkatnya yang
  menolak dan salinan ada di `Android/data/net.hydra.tunnel/files/hydra-crash/`.
- **MediaStore insert pakai `IS_PENDING=1` → tulis → `IS_PENDING=0`.** Beberapa
  ROM OEM menolak/menghilangkan insert Download yang tidak pending lebih dulu;
  ini pola resmi Android untuk menulis file ke Downloads. Semua jalur tulis
  (`publish`, status, `CrashHandler`) ikut berbenah.
- **Hanya arm64-v8a**: `splits.abi` dibatasi ke `arm64-v8a`, universal APK
  dimatikan. Varian armeabi-v7a, x86_64, dan universal dibuang dari
  `bin/V2.6.14/`.

## v2.6.14 (code 99) — crashlog dijamin muncul untuk force close saat connect

Gejala: connect → aplikasi hilang (force close), tidak ada `.txt` di
`Download/hydra-crash/`, bahkan folder `crash/` tidak terbentuk. Tidak bisa
mengandalkan adb/logcat — satu-satunya jalur bukti adalah file `.txt`.

Akar masalah yang ditutup:

- **Penghitung mati tanpa handler.** `CrashHandler` (Java) dan
  `NativeCrashLogger` (sinyal) tidak pernah jalan bila proses dibunuh SIGKILL
  (OOM killer), atau keluar lewat `exit()`/`exit_group()` dari kode native, atau
  Go runtime fatal (`os.Exit`). Untuk kasus ini dulu **tidak ada file apa pun**.
  Sekarang `util/RunJournal.kt` menulis jurnal breadcrumb sinkron (append +
  fsync) ke `files/crash/run.txt` (+ salinan external) sejak baris pertama
  `Application.attachBaseContext`, sebelum handler apa pun dipasang.
  Stage yang dicatat: `ui-connect`, `service-connect`, `foreground-ok`,
  `dispatch`, `session-*`, `dnstt-start`, `dnstt-socks-bridge`, `dnstt-ready`,
  `connected`; state `connecting:*` → `connected` → `idle`.
- **Deteksi di launch berikutnya.** `RunJournal.beginRun()` memeriksa jurnal
  run sebelumnya: bila `STATE connecting*` tanpa `RUN-END` (mati saat connect),
  atau proses mati sebelum UI pernah tampil (startup crash), laporan
  `hydra-dead-run-<stamp>.txt` antre dan dipublikasikan ke
  `Download/hydra-crash/` melalui `NativeCrashLogger.publishPendingReport()`.
  Run yang normal (swipe-away/OS kill saat connected atau idle) tetap senyap —
  tidak ada false positive.
- **Publikasi tidak lagi satu jalur dan satu kesempatan.**
  `publishPendingReport()` sekarang menerbitkan tiga sumber sekaligus: laporan
  sinyal native, laporan dead-run, dan laporan Java (`last-crash.txt`) bila
  penulisan langsung ke MediaStore gagal. Dipanggil di `attachBaseContext`,
  `onCreate`, dan `MainActivity.onCreate`. Bila insert MediaStore gagal, file
  tetap disimpan ke `Android/data/net.hydra.tunnel/files/hydra-crash/` dan
  fallback tulis langsung ke `Download/hydra-crash/` (pra-Q / MediaStore gagal).
- **Detail laporan**: `HANDLER STATUS` (handler native terpasang atau tidak),
  `SESSION DETAIL` (kredensial disamarkan), `APP LOG`, dan tail file log harian.
  Laporan dead-run juga muncul di dialog `CrashReportDialog` (bagian 3b).
- `RunJournal` dipanggil dari `VpnConnectionManager.connect/reconnect/connectChain`,
  `SlipNetVpnService.connect/connectChain/finishConnection/disconnect/onRevoke/onDestroy`,
  serta `SessionDetails.record/updateStage`.

## v2.6.13 (code 98) — parser pesan DNS diport ke Goose, paritas 38/38

- `goose/dnstt/message.goose`: port sisi baca `dnstt/dns/dns.go`
  (`MessageFromWireFormat`/`readMessage`).
  - Validasi penuh lebih dulu (`md_walk`): semua nama (batas 255 oktaf,
    pointer maksimal 10), batas field, panjang RDATA, dan penolakan trailing
    bytes — lalu iterasi per record tanpa heap.
  - API: `hydra_dns_msg_open`, `hydra_dns_msg_next_question`,
    `hydra_dns_msg_next_rr(section)` (1=answer, 2=authority, 3=additional),
    accessor id/flags/count/name/type/class/ttl/rdata/status.
- `goose/dnstt/parity_message_ref_test.go` + `scripts/parity_message.sh`:
  **38/38 baris identik** untuk 19 pesan — query, response campuran
  (TXT/A/CNAME/NS/OPT dengan kompresi), dua question, additional-only, TXT
  300 byte, label 63 + case, header kosong, pointer ke suffix, class/TTL
  ekstrem, TXT kosong, dan 10 input rusak (header pendek, pointer loop/range,
  label reserved, RDATA melebihi pesan, nama >255, trailing byte).
- README: tabel + perintah uji paritas diperbarui.

## v2.6.12 (code 97) — smux frame codec diport ke Goose, paritas 28/28

- `goose/smux/frame.goose`: codec frame `github.com/xtaci/smux` v1.5.50.
  - Header 8 byte: `ver:u8 | cmd:u8 | length:u16 LE | streamID:u32 LE`,
    lalu payload.
  - Encode (`hydra_smux_frame_encode`) + parse (`hydra_smux_frame_parse`)
    dengan accessor ver/cmd/sid/len/payload; parse mengembalikan total byte
    atau -1 bila terpotong.
  - Payload `cmdUPD`: `consumed:u32 LE | window:u32 LE` — encode
    (`hydra_smux_upd_encode`) dan parse (`hydra_smux_upd_parse`).
- `goose/smux/parity_smux_ref_test.go` + `scripts/parity_smux.sh`:
  **28/28 vektor identik** — 3 frame hasil tangkapan langsung dari sesi
  `smux.Client` hidup (SYN/PSH/FIN stream pertama), edge encode (ver 1/2,
  sid 0..0xffffffff, payload 0..3000 byte, cmdUPD), decode valid/terpotong,
  encode/decode cmdUPD.
- README: tabel + perintah uji paritas diperbarui.

## v2.6.11 (code 96) — Noise NK handshake + transport diport ke Goose, paritas 20/20

- `goose/noise/noise.goose`: port `NewClient()` dnstt di atas primitif Goose
  (X25519 + ChaCha20-Poly1305 + BLAKE2s/HKDF), `Noise_NK_25519_ChaChaPoly_BLAKE2s`,
  prologue `dnstt 2020-04-13`.
  - Pesan 1 (48 byte): `e || tag` — ephemeral, `es` MixKey, payload kosong
    terenkripsi; hash nama protokol (33 byte > 32 → di-hash) + prologue +
    pubkey server di-mix tiga kali.
  - Pesan 2: `e || tag` — `ee` MixKey, dekripsi payload wajib kosong (aturan
    dnstt), lalu `Split()` → k1 (kirim) / k2 (terima).
  - Transport: AEAD record dengan nonce Noise (`00000000 || LE64(n)`), nonce
    naik per pesan; API: `hydra_noise_hs1`, `hydra_noise_hs2`,
    `hydra_noise_encrypt`, `hydra_noise_decrypt`, `hydra_noise_send_key`,
    `hydra_noise_recv_key`, `hydra_noise_status`, `hydra_noise_stage`.
- `goose/noise/parity_noise_ref_test.go` + `scripts/parity_noise.sh`:
  **20/20 vektor identik** terhadap flynn/noise — 3 skenario handshake penuh
  (termasuk ephemeral nol), pesan dua arah termasuk payload kosong dan 1000
  byte, plus 5 vektor gagal (tag diubah, msg2 terpotong, payload server
  non-empty, pubkey salah, low-order pubkey).
- README: tabel + perintah uji paritas diperbarui.

## v2.6.10 (code 95) — X25519 diport ke Goose, paritas 26/26

- `goose/crypto/x25519.goose`: DH Curve25519 untuk Noise DNSTT.
  - Field arithmetic 16 limb 16-bit (konstruksi TweetNaCl, limb `i64`
    bertanda), carry, swap konstan-waktu (`sel25519`), inversi via 254
    square/multiply, Montgomery ladder 255 bit, clamping scalar RFC 7748.
  - Hasil semua-nol (low-order point) ditolak seperti
    `curve25519.X25519` Go. API: `hydra_x25519`, `hydra_x25519_base`,
    `hydra_x25519_status`.
- `goose/crypto/parity_x25519_ref_test.go` + `scripts/parity_x25519.sh`:
  **26/26 vektor identik** — RFC 7748 §5.2 (2 vektor + iterasi pertama),
  §6.1 Alice/Bob pub + shared, 12 pasangan acak deterministik, scalar
  nol/ff/01, dan 4 low-order point yang harus ditolak.
- README: tabel + perintah uji paritas diperbarui.

## v2.6.9 (code 94) — BLAKE2s + HMAC + Noise HKDF diport ke Goose, paritas 32/32

- `goose/crypto/blake2s.goose`: penutup setengah hash dari cipher suite Noise.
  - BLAKE2s-256 (RFC 7693): 10 ronde SIGMA, counter 64-bit, block 64 byte
    dengan padding nol, digest 32 byte little-endian. API: `hydra_blake2s`.
  - HMAC-BLAKE2s (block 64, kunci >64 di-hash dulu). API:
    `hydra_hmac_blake2s`.
  - Noise HKDF 1–3 output (`temp_key`, `HMAC(temp, 0x01)`, `...||0x02`, `...||0x03`).
    API: `hydra_noise_hkdf`, status `hydra_blake2s_status`.
- `goose/crypto/parity_blake2s_ref_test.go` + `scripts/parity_blake2s.sh`:
  **32/32 vektor identik** — "abc" RFC 7693, ukuran 0..1000 lintas batas
  blok 64, HMAC kunci kosong/1/63/64/65/100, HKDF 1/2/3 output + input
  kosong + jumlah output invalid.
- README: tabel + perintah uji paritas diperbarui.

## v2.6.8 (code 93) — ChaCha20-Poly1305 AEAD diport ke Goose, paritas 47/47

- `goose/crypto/aead.goose`: primitif AEAD untuk lapisan Noise DNSTT
  (`Noise_NK_25519_ChaChaPoly_BLAKE2s`).
  - ChaCha20 block (RFC 8439): key 32 + nonce 12 + counter 32-bit.
    API: `hydra_chacha20_block`.
  - Poly1305 (limb 26-bit gaya donna-32), termasuk blok parsial ber-pad dan
    reduksi `h + 5 - 2^130`. API: `hydra_poly1305`.
  - ChaCha20-Poly1305 AEAD: seal → ciphertext||tag, open verifikasi tag
    sebelum dekripsi, konstruksi MAC AAD||pad16||CT||pad16||len64||len64.
    API: `hydra_aead_seal`, `hydra_aead_open`, `hydra_aead_status`.
- `goose/crypto/parity_aead_ref_test.go` + `scripts/parity_aead.sh`:
  **47/47 vektor identik** — vektor RFC 8439 (block 2.3.2, Poly 2.5.2, AEAD
  2.8.2), ukuran lintas batas blok 0..1024, AAD kosong, plaintext kosong,
  serta penolakan CT/tag/nonce/AAD/key diubah dan input terpotong.
- README: tabel + perintah uji paritas diperbarui.

## v2.6.7 (code 92) — turbotunnel queue layer diport ke Goose, paritas 413/413 operasi

- `goose/dnstt/queue.goose`: port `QueuePacketConn` + `RemoteMap` yang dipakai
  klien DNSTT.
  - Queue keluar per-peer (128 paket, ring), drop saat penuh tapi tetap
    melaporkan panjang (sama seperti Go `WriteTo`).
  - Queue masuk global 128 paket bertag alamat sumber, drop saat penuh.
  - Stash 1 slot per-peer (`hydra_tt_stash` 1/0, `hydra_tt_unstash`).
  - Lookup membuat peer baru, update touch, eviksi peer tertua saat kapasitas
    (4 peer; klien memakai 1).
  - API: `hydra_tt_reset`, `hydra_tt_write_to`, `hydra_tt_outgoing_pop`,
    `hydra_tt_stash`, `hydra_tt_unstash`, `hydra_tt_queue_incoming`,
    `hydra_tt_read_from`, `hydra_tt_last_addr`, `hydra_tt_status`.
  - Batas Goose: alamat peer berupa id `i64` (bukan `net.Addr`), paket maks
    512 byte, tanpa expiry berbasis waktu.
- `goose/dnstt/parity_queue_ref_test.go` + `scripts/parity_queue.sh`: trace
  547 operasi terhadap queue Go asli, **413/413 hasil identik** — FIFO per
  peer, stash, tag alamat, kapasitas 128 keluar/masuk, drop dan pemakaian
  ulang queue.
- README: tabel + perintah uji paritas diperbarui.

## v2.6.6 (code 91) — weightedlist + dnsNameCapacity diport ke Goose, paritas 57/57

- `goose/dnstt/select.goose`: port sisa logika murni `dnstt-client/lib`.
  - `parseWeightedList()`: tokenizer dengan escape backslash, bobot opsional
    `N*label`, default bobot 1, error untuk input rusak (sama seperti Go).
    API: `hydra_dnstt_wl_parse`, `hydra_dnstt_wl_count`,
    `hydra_dnstt_wl_weight`, `hydra_dnstt_wl_label`.
  - `sampleWeighted()`: RNG byte disuplai pemanggil (stream 8-byte big-endian
    seperti `cryptoSource.Int63`), termasuk rejection sampling `Int63n`
    (ambang `2^63-1 - 2^63 % sum`). API: `hydra_dnstt_weighted_sample`.
  - `dnsNameCapacity()`: kapasitas payload setelah domain + base32 + batas
    label. API: `hydra_dnstt_name_capacity`.
- `goose/dnstt/parity_select_ref_test.go` + `scripts/parity_select.sh`:
  **57/57 vektor identik** (27 parse, 10 kapasitas, 20 sampling) — termasuk
  kasus error, u32 max, total bobot nol, dan rejection dua-draw.
- README: tabel + perintah uji paritas diperbarui.

## v2.6.5 (code 90) — DNSTT client framing diport ke Goose, paritas 33/33

- `goose/dnstt/client.goose`: port `send()`, `dnsResponsePayload()`, dan
  `nextPacket()` dari `dnstt/dnstt-client/lib/dns.go`.
  - Query: ClientID (8) + prefix panjang/padding (224+n; poll n=8, data n=0) +
    panjang+payload → base32 tanpa padding, huruf kecil → label 63 oktaf → +
    domain → query TXT/IN + OPT EDNS(0) (default 4096). API: `hydra_dnstt_build_query`.
  - Response: QR=1, RCODE=0, tepat satu answer, nama answer subdomain dari
    domain (case-insensitive), tipe TXT, decode TXT-DATA. API:
    `hydra_dnstt_response_payload`.
  - Stream payload ke paket berpanjang u16 big-endian: `hydra_dnstt_next_packet`
    + `hydra_dnstt_cursor`; `hydra_dnstt_status` untuk kode hasil.
  - Padding dan query ID diberikan pemanggil, jadi modul deterministik dan
    bisa diuji byte-per-byte.
- `goose/dnstt/parity_client_ref_test.go`: vektor referensi dari Go (13 query,
  15 response, 5 stream paket). Bukan bagian submodule; script menyalinnya
  sementara ke `dnstt/dnstt-client/lib/`.
- `scripts/parity_client.sh`: harness paritas Go vs Goose — **33/33 vektor
  identik byte-per-byte**. Submodule `dnstt` tidak diubah.
- `goose/dnstt/hydra_dns.goose`: `hydra_dns_check_name` memakai
  `check_name_impl` internal supaya `export fn` tetap satu signature saat
  modul digabung dengan `client.goose`.
- README: tabel status engine diperbarui; perintah uji paritas ditambahkan.

## v2.6.4 (code 89) — parity harness dnstt vs Goose port

- Parity harness wire codec dnstt (Go, referensi) vs port Goose: **9/9 vektor
  golden identik byte-per-byte** (8 nama + 1 query TXT). Jalankan
  `scripts/parity.sh` kapan saja; gagal = port Goose menyimpang dari wire.
- `dnstt/dns/golden_test.go` (submodule): vektor golden sisi Go.
- `goose/dnstt/parity.goose`: fix `push_str` (tidak ada di Goose) → loop append byte.
- APK built full Debug arm64/armv7/x86_64/universal, dipiket ke `bin/V2.6.4/`.

## v2.6.3 (code 88) — bukti versi di About + crashlog fix lanjutan

- About dialog: baris versi sekarang bisa di-tap untuk menyalin versi lengkap
  (`v2.6.3 (code 88)`) ke clipboard, plus badge yang menunjukkan build yang
  benar-benar berjalan — supaya "APK lama ikut ke device" bisa dideteksi
  langsung dari HP tanpa adb.
- Rebuild penuh supaya perbaikan v2.6.1/v2.6.2 (crashlog handler) benar-benar
  terpasang dalam satu APK — versi sebelumnya bisa jadi campuran.

## v2.6.1 (code 86) — DNSTT force close: crashlog nyata + example kedua

Gejala yang dilaporkan: connect DNSTT → force close, **tidak ada** `.txt` di
`Download/`, dan debug log kosong.

### Akar masalah

`libhydra-crash.so` (penangkap sinyal native) sebenarnya sudah dibangun dan ikut
di dalam APK v2.6.0, kelas `NativeCrashLogger` juga ada di dex — **tetapi
`NativeCrashLogger.install()` tidak pernah dipanggil dari mana pun.**
Satu-satunya handler yang terpasang adalah `CrashHandler` (Java), dan handler
Java tidak pernah jalan untuk `SIGSEGV`/`SIGABRT` dari `libgojni.so`
(Go) / `libslipstream.so` (Rust): sinyal mematikan proses sebelum JVM sempat
mengunyah exception. Itu menjelaskan ketiga gejala sekaligus.

Ditambah: `DnsttBridge.startClient` hanya menangkap `Exception`, sehingga
panic Go yang muncul sebagai `Error` lolos ke handler default → `abort()`.

### Perbaikan

- `NativeCrashLogger.install()` dipanggil di `attachBaseContext`, sebelum
  `onCreate`. Library tetap opsional (`runCatching`), build tanpa modul native
  tidak ikut crash.
- Laporan native disalin ke `Download/hydra-crash/` saat launch berikutnya
  (`publishPendingReport`), karena handler C hanya boleh memakai syscall
  async-signal-safe dan tidak bisa memakai MediaStore. Tanpa langkah ini file
  tertulis di direktori privat yang tidak bisa dijangkau user — persis seperti
  "crashlog tidak pernah muncul".
- `SessionDetails` merekam percobaan connect **sebelum** panggilan native:
  tunnel type, profil, domain, resolver, stage (`connect-start`,
  `dnstt-start`, `dnstt-socks-bridge`, `dnstt-ready`), port. Ditulis ke
  `files/crash/session-detail.txt` supaya selamat dari abort.
- Kredensial di semua log/dump **disamarkan**: akun jadi `T********4`,
  password jadi 12 bintang (panjang asli tidak bocor), public key jadi
  `f7f271b5b2aa…(64 chars)`.
- `DnsttBridge` memvalidasi public key (64 hex) **sebelum** memanggil Go, dan
  menangkap `Throwable` alih-alih hanya `Exception`.
- `LogExporter`/`NativeCrashLogger.exportSessionDetails` menulis file sesi dari
  layar debug log.

### Example profile

- `sample/slowdns-testes444SSH095.hc` **tidak diubah dan tidak dihapus**.
  Salinannya (md5 identik) dipasang di `assets/examples/`.
- `HcDecoder` + `LegacyChaCha20` membuka format `.hc` legacy: codepoint XOR
  11 byte → hex → ChaCha20 64-bit counter (bukan RFC 8439, counter mulai 1) →
  `{"cfg":{"content":…}}` → ChaCha20 lagi → token `[splitConfig]`.
  Diverifikasi byte-per-byte terhadap file asli.
- `ExampleProfileSeeder` sekarang menanam **dua** contoh (SlowDNS+SSH bawaan dan
  hasil decode `.hc`) secara idempoten per-nama, jadi instalasi lama tetap
  mendapat contoh baru tanpa menduplikat yang sudah ada.

### Verifikasi

- `:app:compileFullDebugKotlin` → BUILD SUCCESSFUL
- `:app:assembleFullDebug` → BUILD SUCCESSFUL
- APK memuat `lib/arm64-v8a/libhydra-crash.so`, `assets/examples/*.hc`,
  `NativeCrashLogger`, `HcDecoder`, `SessionDetails`, `LegacyChaCha20`
- `attachBaseContext` + `NativeCrashLogger` berada di dex yang sama (classes3)
- `apksigner verify`: V2 Signer OK (Android Debug)
