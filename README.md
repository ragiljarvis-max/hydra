# HYDRA

Tunnel multi-protokol untuk Android. Ditulis dengan **Kotlin + Jetpack Compose** untuk
antarmuka dan **Goose** untuk lapisan wire-protocol engine.

Fork dari [SlipNet](https://github.com/AnonVector/SlipNet) milik
[AnonVector](https://github.com/AnonVector). Sumbernya bisa kau baca, ubah, dan bangun
sendiri.

## Kenapa Goose

[Goose](https://github.com/aardappel/goose) adalah bahasa sistem tanpa heap, tanpa GC, dan
tanpa anotasi lifetime. Ia mengompilasi ke satu file C, sehingga bisa dijadikan `.so`
Android lewat NDK dan dipanggil dari Kotlin/JNI.

Engine HYDRA ditulis ulang bertahap ke Goose. Yang sudah berjalan:

| Modul | Bahasa | Status |
| --- | --- | --- |
| DNS wire codec (`goose/dnstt/hydra_dns.goose`) | Goose | port selesai, uji paritas 9/9 |
| DNSTT client framing (`goose/dnstt/client.goose`) | Goose | port selesai, uji paritas 33/33 |
| DNSTT client util: weightedlist + `dnsNameCapacity` (`goose/dnstt/select.goose`) | Goose | port selesai, uji paritas 57/57 |
| Turbotunnel queue (`goose/dnstt/queue.goose`) | Goose | port selesai, uji paritas 413/413 operasi |
| Crypto: ChaCha20-Poly1305 + Poly1305 (`goose/crypto/aead.goose`) | Goose | port selesai, uji paritas 47/47 |
| Crypto: BLAKE2s + HMAC + Noise HKDF (`goose/crypto/blake2s.goose`) | Goose | port selesai, uji paritas 32/32 |
| Crypto: X25519 (`goose/crypto/x25519.goose`) | Goose | port selesai, uji paritas 26/26 |
| Noise NK handshake + transport (`goose/noise/noise.goose`) | Goose | port selesai, uji paritas 20/20 |
| smux frame codec (`goose/smux/frame.goose`) | Goose | port selesai, uji paritas 28/28 |
| DNS message parser (`goose/dnstt/message.goose`) | Goose | port selesai, uji paritas 38/38 |
| DNSTT KCP / smux session+stream / poll loop | Go (upstream) | belum diport |
| Slipstream / QUIC | Rust (upstream) | belum disentuh |
| UI, VPN service, profil | Kotlin | tetap Kotlin |

Goose tidak punya runtime UI, jadi antarmuka tetap di Kotlin/Compose. Compiler Goose
di-build terpisah (Apache-2.0) dan tidak di-vendor di repo ini.

Cara menyiapkan compiler, mengompilasi ke `.so` arm64, dan jebakan toolchain yang sudah
ditemukan ada di [`docs/GOOSE-SETUP.md`](docs/GOOSE-SETUP.md).

Uji paritas (gagal = port Goose menyimpang dari wire Go):

```bash
scripts/parity.sh         # DNS wire codec        (9/9)
scripts/parity_client.sh  # DNSTT client framing  (33/33)
scripts/parity_select.sh  # weightedlist + MTU    (57/57)
scripts/parity_queue.sh   # turbotunnel queue     (413/413 hasil operasi)
scripts/parity_aead.sh    # ChaCha20-Poly1305     (47/47)
scripts/parity_blake2s.sh # BLAKE2s + HMAC + HKDF (32/32)
scripts/parity_x25519.sh  # X25519                (26/26)
scripts/parity_noise.sh   # Noise NK + transport  (20/20)
scripts/parity_smux.sh    # smux frame codec      (28/28)
scripts/parity_message.sh # DNS message parser    (38/38)
```

## Protokol

- DNSTT, DNSTT + SSH
- NoizDNS, NoizDNS + SSH
- VayDNS, VayDNS + SSH
- Slipstream (QUIC-over-DNS), Slipstream + SSH
- SSH, DOH (DNS over HTTPS)
- VLESS
- Tor (Snowflake), NaiveProxy
- SOCKS5

## Bangun

```bash
# Native Go bridge (sekali per perubahan submodule)
cd gomobile-build
gomobile bind -trimpath -target android/arm64 -androidapi 24 \
  -ldflags '-s -w -checklinkname=0' \
  -o ../app/libs/golibs-full.aar \
  noizdns/mobile vaydns-mobile/vaydns soar-mobile/soar snowflake-mobile/snowflake

# APK
./gradlew :app:assembleFullDebug
```

Butuh JDK 21, Android SDK 36, NDK `29.0.14206865`, Rust (target
`aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`), dan OpenSSL
Android static untuk tiga ABI di `~/android-openssl/android-ssl`. Setiap kegagalan yang
ditemukan saat menyiapkan ini tercatat di [`docs/BASELINE.md`](docs/BASELINE.md).

## Status

Tahap fork. Baseline upstream: commit `2ed00fd`, versi 2.5.6 (code 81) — rinciannya di
[`docs/BASELINE.md`](docs/BASELINE.md).

## Lisensi

**AGPL-3.0** — lihat [`LICENSE`](LICENSE). Ini lisensi dari upstream dan **tidak boleh
diganti**. Kalau kau memodifikasi HYDRA lalu menjalankannya sebagai layanan jaringan atau
mendistribusikan APK-nya, sumber versi yang kau jalankan wajib tersedia.
Dokumen upstream asli disimpan di [`docs/UPSTREAM-README.md`](docs/UPSTREAM-README.md).

Goose berlisensi Apache-2.0 dan dipakai sebagai alat build, bukan sebagai bagian dari
sumber HYDRA.
