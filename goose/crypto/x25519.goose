// HYDRA X25519 (Curve25519 scalar multiplication), in Goose.
//
// Needed by the DNSTT Noise layer: Noise_NK_25519_ChaChaPoly_BLAKE2s DH.
// Field arithmetic follows the TweetNaCl 16x16-bit limb construction
// (signed i64 limbs), clamped scalar, Montgomery ladder over 255 bits, RFC 7748.
// Reference: golang.org/x/crypto/curve25519.X25519 (which also rejects an
// all-zero result for low-order points).
//
// License: AGPL-3.0 (inherited from upstream SlipNet/dnstt).

const X_OK: i32 = 0;
const X_ERR: i32 = -1;

var x_a: i64[16];
var x_b: i64[16];
var x_c: i64[16];
var x_d: i64[16];
var x_e: i64[16];
var x_f: i64[16];
var x_x: i64[16];

var x_k: i64[16] = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
var x_base: u8[32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
var x_z: u8[32];
var x_buf: u8[32];
var x_out: u8[>..];
var x_status: i32 = 0;

fn x_car(o: i64[16]&) {
    var i: i32 = 0;
    while i < 16 {
        o[i] = o[i] + ((1 as i64) << 16);
        let c: i64 = o[i] >> 16;
        o[i] = o[i] - (c << 16);
        if i < 15 {
            o[i + 1] = o[i + 1] + c - 1;
        } else {
            o[0] = o[0] + (c - 1) * 38;
        }
        i = i + 1;
    }
}

fn x_sel(p: i64[16]&, q: i64[16]&, b: i32) {
    var c: i64 = 0;
    if b != 0 {
        c = -1;
    }
    var i: i32 = 0;
    while i < 16 {
        let t = c & (p[i] ^ q[i]);
        p[i] = p[i] ^ t;
        q[i] = q[i] ^ t;
        i = i + 1;
    }
}

fn x_add(o: i64[16]&, a: const i64[16]&, b: const i64[16]&) {
    var i: i32 = 0;
    while i < 16 {
        o[i] = a[i] + b[i];
        i = i + 1;
    }
}

fn x_sub(o: i64[16]&, a: const i64[16]&, b: const i64[16]&) {
    var i: i32 = 0;
    while i < 16 {
        o[i] = a[i] - b[i];
        i = i + 1;
    }
}

fn x_mul(o: i64[16]&, a: const i64[16]&, b: const i64[16]&) {
    var t: i64[31] = [0; 31];
    var i: i32 = 0;
    while i < 16 {
        var j: i32 = 0;
        while j < 16 {
            t[i + j] = t[i + j] + a[i] * b[j];
            j = j + 1;
        }
        i = i + 1;
    }
    i = 0;
    while i < 15 {
        t[i] = t[i] + 38 * t[i + 16];
        i = i + 1;
    }
    i = 0;
    while i < 16 {
        o[i] = t[i];
        i = i + 1;
    }
    x_car(o);
    x_car(o);
}

fn x_sqr(o: i64[16]&, a: const i64[16]&) {
    x_mul(o, a, a);
}

fn x_inv(o: i64[16]&, inp: const i64[16]&) {
    var c: i64[16] = [0; 16];
    var a: i32 = 0;
    while a < 16 {
        c[a] = inp[a];
        a = a + 1;
    }
    a = 253;
    while a >= 0 {
        x_sqr(c, c);
        if a != 2 && a != 4 {
            x_mul(c, c, inp);
        }
        a = a - 1;
    }
    a = 0;
    while a < 16 {
        o[a] = c[a];
        a = a + 1;
    }
}

fn x_unpack(o: i64[16]&, n: const u8[:]) {
    var i: i32 = 0;
    while i < 16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
        i = i + 1;
    }
    o[15] = o[15] & 0x7fff;
}

fn x_pack(o: u8[32]&, n: const i64[16]&) {
    var t: i64[16] = [0; 16];
    var m: i64[16] = [0; 16];
    var i: i32 = 0;
    while i < 16 {
        t[i] = n[i];
        i = i + 1;
    }
    x_car(t);
    x_car(t);
    x_car(t);
    var j: i32 = 0;
    while j < 2 {
        m[0] = t[0] - 0xffed;
        i = 1;
        while i < 15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] = m[i - 1] & 0xffff;
            i = i + 1;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b: i32 = ((m[15] >> 16) & 1) as i32;
        m[14] = m[14] & 0xffff;
        x_sel(t, m, 1 - b);
        j = j + 1;
    }
    i = 0;
    while i < 16 {
        o[2 * i] = (t[i] & 255) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 255) as u8;
        i = i + 1;
    }
}

export fn hydra_x25519(scalar: const u8[:], point: const u8[:]) -> const u8[:] {
    x_out.clear();
    x_status = X_ERR;
    if scalar.len as i32 != 32 || point.len as i32 != 32 {
        return "";
    }
    var i: i32 = 0;
    while i < 32 {
        x_z[i] = scalar[i];
        i = i + 1;
    }
    x_z[31] = (x_z[31] & 127) | 64;
    x_z[0] = x_z[0] & 248;

    x_unpack(x_x, point);
    i = 0;
    while i < 16 {
        x_b[i] = x_x[i];
        x_a[i] = 0;
        x_c[i] = 0;
        x_d[i] = 0;
        i = i + 1;
    }
    x_a[0] = 1;
    x_d[0] = 1;

    i = 254;
    while i >= 0 {
        let bv = x_z[i >> 3] as i32;
        let r: i32 = (bv >> (i & 7)) & 1;
        x_sel(x_a, x_b, r);
        x_sel(x_c, x_d, r);
        x_add(x_e, x_a, x_c);
        x_sub(x_a, x_a, x_c);
        x_add(x_c, x_b, x_d);
        x_sub(x_b, x_b, x_d);
        x_sqr(x_d, x_e);
        x_sqr(x_f, x_a);
        x_mul(x_a, x_c, x_a);
        x_mul(x_c, x_b, x_e);
        x_add(x_e, x_a, x_c);
        x_sub(x_a, x_a, x_c);
        x_sqr(x_b, x_a);
        x_sub(x_c, x_d, x_f);
        x_mul(x_a, x_c, x_k);
        x_add(x_a, x_a, x_d);
        x_mul(x_c, x_c, x_a);
        x_mul(x_a, x_d, x_f);
        x_mul(x_d, x_b, x_x);
        x_sqr(x_b, x_e);
        x_sel(x_a, x_b, r);
        x_sel(x_c, x_d, r);
        i = i - 1;
    }
    x_inv(x_f, x_c);
    x_mul(x_a, x_a, x_f);
    x_pack(x_buf, x_a);

    var nonzero: i32 = 0;
    i = 0;
    while i < 32 {
        nonzero = nonzero | (x_buf[i] as i32);
        i = i + 1;
    }
    if nonzero == 0 {
        return "";
    }
    i = 0;
    while i < 32 {
        x_out.push(x_buf[i]);
        i = i + 1;
    }
    x_status = X_OK;
    return x_out[..];
}

export fn hydra_x25519_base(scalar: const u8[:]) -> const u8[:] {
    return hydra_x25519(scalar, x_base);
}

export fn hydra_x25519_status() -> i32 {
    return x_status;
}

fn main() {
    var sc: u8[32] = [0; 32];
    sc[0] = 1;
    let out = hydra_x25519_base(sc);
    print("base len=", out.len as i32, " status=", hydra_x25519_status());
}
