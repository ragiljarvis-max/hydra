# Goose di mesin ini

Rujukan tunggal supaya setup compiler bisa diulang. Semua yang di bawah sudah dijalankan
dan diverifikasi di mesin ini; angka dan path adalah hasil nyata, bukan perkiraan.

## Kenapa butuh langkah khusus

Goose ditulis dalam C++20 dan di-build dengan CMake. Mesin ini **tidak punya `make`,
`gcc`, atau `g++` sistem**. Yang ada hanya wrapper zig di `~/tools/bin`:

- `~/tools/bin/gcc` → `zig cc` (C saja, **tidak** punya header C++ — `#include <algorithm>`
  gagal dengan `'algorithm' file not found`)
- `~/tools/zig-x86_64-linux-0.17.1/zig c++` → clang 22 + libc++ lengkap (**ini yang dipakai**)
- `~/tools/bin/arzig` (LLVM ar 22.1.8), `~/tools/bin/ranlib231`
- `~/tools/bin/ninja` 1.13.2

Karena itu generator **harus Ninja** (Unix Makefiles butuh `make`), dan compiler C++
harus `zig c++`.

## Clone

```bash
git clone --depth 1 https://github.com/aardappel/goose.git ~/projects/goose
```

Di luar repo hydra — Goose punya lisensi sendiri (Apache-2.0) dan tidak di-vendor.

## Build compiler

```bash
cd ~/projects/goose
export CC="$HOME/tools/zig-x86_64-linux-0.17.1/zig cc"
export CXX="$HOME/tools/zig-x86_64-linux-0.17.1/zig c++"
export AR="$HOME/tools/bin/arzig"
export RANLIB="$HOME/tools/bin/ranlib231"

cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER="$HOME/tools/zig-x86_64-linux-0.17.1/zig" \
  -DCMAKE_CXX_COMPILER="$HOME/tools/zig-x86_64-linux-0.17.1/zig" \
  -DCMAKE_CXX_COMPILER_ARG1=c++ \
  -DCMAKE_C_COMPILER_ARG1=cc \
  -DCMAKE_AR:FILEPATH="$AR" \
  -DCMAKE_RANLIB:FILEPATH="$RANLIB"

cmake --build build --config Release -j"$(nproc)"
```

Jebakan yang sudah kena dan jangan diulang:

- **`CMAKE_AR-NOTFOUND` saat link `libtcc.a`.** Kalau `CMAKE_AR` di-set sebagai
  `-DCMAKE_AR=...` biasa, CMake menyimpannya sebagai `STRING` dan nilai yang gagal
  ter-cache tetap `NOTFOUND`. Pakai bentuk `-DCMAKE_AR:FILEPATH=...`, dan hapus `build/`
  dulu karena nilai buruknya sudah ter-cache.
- **`'algorithm' file not found`.** Terjadi kalau CXX diarahkan ke `zig cc`. Harus
  `zig c++` (`-DCMAKE_CXX_COMPILER_ARG1=c++`).
- **`CMake was unable to find a build program corresponding to "Unix Makefiles"`.** Tidak
  ada `make`. Pakai `-G Ninja`.

Hasil: `~/projects/goose/build/goose`, ±69 MB, `goose a8de9df (runtime 07e5b04d5a0e)`.

Verifikasi:

```bash
cd ~/projects/goose
./build/goose --version
./build/goose samples/01_tour.goose     # mencetak tabel keluaran, bukan error
```

## Cross-compile ke Android arm64 (`.so`)

Sudah diuji, berhasil. NDK 29 di `~/android-sdk/ndk/29.0.14206865`.

```bash
NDKBIN=~/android-sdk/ndk/29.0.14206865/toolchains/llvm/prebuilt/linux-x86_64/bin
cd ~/projects/goose

./build/goose build path/ke/modul.goose \
  --shared \
  --header path/ke/modul.h \
  -o path/ke/libmodul.so \
  --cc "$NDKBIN/aarch64-linux-android24-clang"
```

Hasil uji nyata:

```
$ file /tmp/goosetest/libprobe.so
ELF 64-bit LSB shared object, ARM aarch64, version 1 (SYSV), dynamically linked, not stripped
```

Aturan yang perlu diingat:

- **`--shared` butuh `export fn`** — library tanpa `main`, host API-nya `goose_init`,
  `goose_exit`, dan fungsi-fungsi `export fn`. Fungsi tanpa `export` tidak akan terlihat
  dari JNI.
- **`--cc` harus path eksplisit.** `goose toolchain` mencari compiler di PATH; di mesin ini
  `gcc` di PATH adalah `zig cc` yang menghasilkan binary x86, bukan Android.
- ABI `arm64-v8a` saja, sesuai keputusan proyek. `aarch64-linux-android24-clang` = API 24,
  cocok dengan `minSdk 24`.
- `extern fn` dipakai Goose untuk **memanggil** C. Arah sebaliknya (C/JNI memanggil Goose)
  memakai `export fn`.

## Perintah harian

```bash
G=~/projects/goose/build/goose
$G check file.goose      # parse + typecheck saja
$G run   file.goose      # kompilasi + jalankan in-process
$G format file.goose     # rapikan ke layout standar
$G toolchain             # laporkan compiler C, cmake, git, GOOSE_HOME
```
