# CHANGELOG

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
