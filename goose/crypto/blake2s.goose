// HYDRA BLAKE2s-256 + HMAC-BLAKE2s + Noise HKDF, in Goose.
//
// Completes the hash half of the DNSTT Noise cipher suite
// (Noise_NK_25519_ChaChaPoly_BLAKE2s). Reference: RFC 7693 / Go
// golang.org/x/crypto/blake2s and crypto/hmac; Noise HKDF per spec
// (https://noiseprotocol.org/noise.html#cipher-functions).
//
// API: hydra_blake2s, hydra_hmac_blake2s, hydra_noise_hkdf.
// License: AGPL-3.0 (inherited from upstream SlipNet/dnstt).

const B2_OK: i32 = 0;
const B2_ERR: i32 = -1;

var b2_iv: u32[8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

var b2_sigma: u8[160] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
    11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
    7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
    9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
    2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
    12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
    13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
    6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
    10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
];

var b2_h: u32[8];
var b2_v: u32[16];
var b2_m: u32[16];

var b2_out: u8[>..];
var b2_digest: u8[32];
var b2_hmac_in: u8[>..];
var b2_hmac_key: u8[>..];
var b2_hkdf_out: u8[>..];
var b2_status: i32 = 0;

fn b2_rotr(v: u32, n: u32) -> u32 {
    return (v >> n) | (v << (32 - n));
}

fn b2_g(a: i32, b: i32, c: i32, d: i32, x: u32, y: u32) {
    b2_v[a] = b2_v[a] + b2_v[b] + x;
    b2_v[d] = b2_rotr(b2_v[d] ^ b2_v[a], 16);
    b2_v[c] = b2_v[c] + b2_v[d];
    b2_v[b] = b2_rotr(b2_v[b] ^ b2_v[c], 12);
    b2_v[a] = b2_v[a] + b2_v[b] + y;
    b2_v[d] = b2_rotr(b2_v[d] ^ b2_v[a], 8);
    b2_v[c] = b2_v[c] + b2_v[d];
    b2_v[b] = b2_rotr(b2_v[b] ^ b2_v[c], 7);
}

fn b2_compress(blk: const u8[:], t: u64, last: bool) {
    var i: i32 = 0;
    while i < 16 {
        let o = i * 4;
        b2_m[i] = (blk[o] as u32) | ((blk[o + 1] as u32) << 8) |
                  ((blk[o + 2] as u32) << 16) | ((blk[o + 3] as u32) << 24);
        i = i + 1;
    }
    i = 0;
    while i < 8 {
        b2_v[i] = b2_h[i];
        b2_v[8 + i] = b2_iv[i];
        i = i + 1;
    }
    let low: u32 = (t & (0xffffffff as u64)) as u32;
    let high: u32 = (t >> (32 as u64)) as u32;
    b2_v[12] = b2_v[12] ^ low;
    b2_v[13] = b2_v[13] ^ high;
    if last {
        b2_v[14] = b2_v[14] ^ (0xffffffff as u32);
    }
    var r: i32 = 0;
    while r < 10 {
        let sb = r * 16;
        b2_g(0, 4, 8, 12, b2_m[b2_sigma[sb + 0] as i32], b2_m[b2_sigma[sb + 1] as i32]);
        b2_g(1, 5, 9, 13, b2_m[b2_sigma[sb + 2] as i32], b2_m[b2_sigma[sb + 3] as i32]);
        b2_g(2, 6, 10, 14, b2_m[b2_sigma[sb + 4] as i32], b2_m[b2_sigma[sb + 5] as i32]);
        b2_g(3, 7, 11, 15, b2_m[b2_sigma[sb + 6] as i32], b2_m[b2_sigma[sb + 7] as i32]);
        b2_g(0, 5, 10, 15, b2_m[b2_sigma[sb + 8] as i32], b2_m[b2_sigma[sb + 9] as i32]);
        b2_g(1, 6, 11, 12, b2_m[b2_sigma[sb + 10] as i32], b2_m[b2_sigma[sb + 11] as i32]);
        b2_g(2, 7, 8, 13, b2_m[b2_sigma[sb + 12] as i32], b2_m[b2_sigma[sb + 13] as i32]);
        b2_g(3, 4, 9, 14, b2_m[b2_sigma[sb + 14] as i32], b2_m[b2_sigma[sb + 15] as i32]);
        r = r + 1;
    }
    i = 0;
    while i < 8 {
        b2_h[i] = b2_h[i] ^ b2_v[i] ^ b2_v[i + 8];
        i = i + 1;
    }
}

// Writes the 32-byte BLAKE2s digest of data into b2_out.
fn b2_sum(data: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i32 = 0;
    while i < 8 {
        b2_h[i] = b2_iv[i];
        i = i + 1;
    }
    // parameter block: digest_length=32, key_length=0, fanout=1, depth=1
    b2_h[0] = b2_h[0] ^ (0x01010020 as u32);
    let n = data.len as i32;
    if n == 0 {
        let first_blk: u8[64] = [0; 64];
        b2_compress(first_blk, 0, true);
    } else {
        var off: i32 = 0;
        while off < n {
            let blk: u8[64] = [0; 64];
            var take: i32 = n - off;
            if take > 64 {
                take = 64;
            }
            var k: i32 = 0;
            while k < take {
                blk[k] = data[off + k];
                k = k + 1;
            }
            let last = off + take >= n;
            b2_compress(blk, (off + take) as u64, last);
            off = off + take;
        }
    }
    i = 0;
    while i < 8 {
        let w = b2_h[i];
        out.push((w & 255) as u8);
        out.push(((w >> 8) & 255) as u8);
        out.push(((w >> 16) & 255) as u8);
        out.push(((w >> 24) & 255) as u8);
        i = i + 1;
    }
}

// HMAC-BLAKE2s(key, msg) writing 32 bytes into b2_digest.
fn b2_hmac(key: const u8[:], msg: const u8[:]) {
    let kb: u8[64] = [0; 64];
    var k: i32 = 0;
    var klen = key.len as i32;
    if klen > 64 {
        b2_sum(key, b2_out);
        klen = 32;
        k = 0;
        while k < 32 {
            kb[k] = b2_out[k];
            k = k + 1;
        }
    } else {
        k = 0;
        while k < klen {
            kb[k] = key[k];
            k = k + 1;
        }
    }
    // inner = H((K^ipad) || msg)
    b2_hmac_in.clear();
    k = 0;
    while k < 64 {
        b2_hmac_in.push(kb[k] ^ 0x36);
        k = k + 1;
    }
    k = 0;
    while k < msg.len as i32 {
        b2_hmac_in.push(msg[k]);
        k = k + 1;
    }
    b2_sum(b2_hmac_in, b2_out);
    var inner: u8[32] = [0; 32];
    k = 0;
    while k < 32 {
        inner[k] = b2_out[k];
        k = k + 1;
    }
    // outer = H((K^opad) || inner)
    b2_hmac_in.clear();
    k = 0;
    while k < 64 {
        b2_hmac_in.push(kb[k] ^ 0x5c);
        k = k + 1;
    }
    k = 0;
    while k < 32 {
        b2_hmac_in.push(inner[k]);
        k = k + 1;
    }
    b2_sum(b2_hmac_in, b2_out);
    k = 0;
    while k < 32 {
        b2_digest[k] = b2_out[k];
        k = k + 1;
    }
}

// ---------------------------------------------------------------------------
// Host API
// ---------------------------------------------------------------------------

export fn hydra_blake2s(data: const u8[:]) -> const u8[:] {
    b2_sum(data, b2_out);
    b2_status = B2_OK;
    return b2_out[..];
}

export fn hydra_hmac_blake2s(key: const u8[:], msg: const u8[:]) -> const u8[:] {
    b2_hmac(key, msg);
    b2_out.clear();
    var k: i32 = 0;
    while k < 32 {
        b2_out.push(b2_digest[k]);
        k = k + 1;
    }
    b2_status = B2_OK;
    return b2_out[..];
}

// Noise spec HKDF(chaining_key, input_key_material, num_outputs):
//   temp_key = HMAC-HASH(chaining_key, input_key_material)
//   output1  = HMAC-HASH(temp_key, 0x01)
//   output2  = HMAC-HASH(temp_key, output1 || 0x02)
//   output3  = HMAC-HASH(temp_key, output2 || 0x03)
// Returns the concatenated outputs (num_outputs * 32 bytes).
export fn hydra_noise_hkdf(ck: const u8[:], ikm: const u8[:],
                           num_outputs: i32) -> const u8[:] {
    b2_hkdf_out.clear();
    b2_status = B2_ERR;
    if num_outputs < 1 || num_outputs > 3 {
        return "";
    }
    b2_hmac(ck, ikm);
    var temp: u8[32] = [0; 32];
    var k: i32 = 0;
    while k < 32 {
        temp[k] = b2_digest[k];
        k = k + 1;
    }
    var prev: u8[32] = [0; 32];
    var have_prev = false;
    var out_i: i32 = 0;
    while out_i < num_outputs {
        b2_hmac_in.clear();
        if have_prev {
            k = 0;
            while k < 32 {
                b2_hmac_in.push(prev[k]);
                k = k + 1;
            }
        }
        b2_hmac_in.push((out_i + 1) as u8);
        // direct HMAC(temp, b2_hmac_in) without clobbering b2_hmac_in
        var inner_msg: u8[>..] = [];
        k = 0;
        while k < b2_hmac_in.len as i32 {
            inner_msg.push(b2_hmac_in[k]);
            k = k + 1;
        }
        b2_hmac(temp, inner_msg);
        k = 0;
        while k < 32 {
            prev[k] = b2_digest[k];
            b2_hkdf_out.push(b2_digest[k]);
            k = k + 1;
        }
        have_prev = true;
        out_i = out_i + 1;
    }
    b2_status = B2_OK;
    return b2_hkdf_out[..];
}

export fn hydra_blake2s_status() -> i32 {
    return b2_status;
}

fn main() {
    let d = hydra_blake2s("abc");
    print("abc len=", d.len as i32);
}
