# HYDRA — baseline

Fork dari [AnonVector/SlipNet](https://github.com/AnonVector/SlipNet), lisensi **AGPL-3.0**
(`LICENSE` dipertahankan apa adanya). Fork publik:
<https://github.com/ragiljarvis-max/hydra>.

Dokumen ini merekam keadaan saat fork diambil. Yang ditulis di sini yang dipakai sebagai
pembanding ketika engine ditulis ulang ke Goose — bukan ingatan.

## Commit asal

| Item | Nilai |
| --- | --- |
| Commit upstream | `2ed00fd0072ad0b558e30ec6b5e8b30948f98894` |
| Tanggal commit | 2026-11-03 07:17:50 +0100 |
| Subject | README: restore build, CLI and configuration docs; credit Soar |
| Branch | `main` |

`origin` = `https://github.com/ragiljarvis-max/hydra.git`
`upstream` = `https://github.com/AnonVector/SlipNet.git`

## Toolchain yang dibutuhkan upstream

| Komponen | Diminta upstream | Tersedia di mesin ini |
| --- | --- | --- |
| Gradle | 8.13 (wrapper) | ada di `~/.gradle/caches` |
| `ndkVersion` | `29.0.14206865` | dipasang lewat sdkmanager |
| `compileSdk` / `targetSdk` / `minSdk` | 36 / 35 / 24 | SDK 36 ada |
| JDK | 21 | `~/.local/jdk` |
| CMake | ≥ 3.27 | `~/.local/bin/cmake` |
| C/C++ host compiler | clang/gcc | **tidak ada gcc sistem** — dipakai `zig cc` / `zig c++` (`~/tools/zig-x86_64-linux-0.17.1`) |
| Rust | untuk `slipstream-rust` | `~/.cargo/bin/cargo` |

Catatan penting: mesin ini tidak punya `make` maupun `gcc` sistem. Semua build C/C++
lewat wrapper zig. Ini memengaruhi build native — dicatat di bawah.

## Submodule

| Path | URL | Status |
| --- | --- | --- |
| `app/src/main/rust/slipstream-rust` | anonvector/slipstream-rust | OK |
| `app/src/main/rust/slipstream-rust-plus` | Fox-Fig/slipstream-rust-plus | OK |
| `dnstt` | anonvector/dnstt | OK |
| `noizdns` | anonvector/noizdns | OK |
| `vaydns` | anonvector/vaydns | OK |
| `vaydns-mobile` | anonvector/vaydns-mobile | OK |
| `lyrebird` | gitlab.torproject.org (pluggable-transports) | OK |
| `dnstt-mobile` | anonvector/dnstt-mobile | **404 — repo tidak ada/hapus di upstream** |

`dnstt-mobile` gagal di-clone: `remote: Repository not found`. Ini cacat upstream, bukan
cacat mesin ini. Dicatat sebagai temuan, tidak diakali — sampai ada keputusan bagaimana
menanganinya (vendorkan kode dnstt sendiri, atau lewati modul itu).

## Versi aplikasi saat fork

`applicationId = "app.slipnet"`, `versionCode`/`versionName` dibaca dari variabel
`appVersionCode` / `appVersionName` di `app/build.gradle.kts`. Rilis upstream terakhir yang
tercatat di riwayat commit: **2.5.6 (81)**.

## Arti baseline ini untuk rewrite Goose

Rewrite ke Goose **tidak** boleh mengubah perilaku wire protocol. Karena itu pembandingnya
adalah:

1. `dnstt/` (submodule Go) — implementasi referensi untuk framing QNAME + KCP + Noise.
2. `app/src/main/rust/slipstream-rust*` — implementasi referensi untuk QUIC-over-DNS.
3. `cli/` — klien Go lintas platform; cara termudah menjalankan perbandingan di mesin build
   tanpa HP.

Paritas dianggap terbukti hanya bila keluaran Goose **byte-identik** dengan salah satu
implementasi di atas pada vektor uji yang sama, dan tersambung ke server sungguhan.
