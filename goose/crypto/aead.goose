// HYDRA ChaCha20-Poly1305 AEAD + Poly1305 + ChaCha20 block, in Goose.
//
// Needed by the DNSTT Noise layer (Noise_NK_25519_ChaChaPoly_BLAKE2s): the
// AEAD half of the cipher suite. Go (golang.org/x/crypto/chacha20poly1305 and
// poly1305) is the reference; scripts/parity_aead.sh diffs the vectors.
//
// License: AGPL-3.0 (inherited from upstream SlipNet/dnstt).

const CHACHA_C0: u32 = 0x61707865;
const CHACHA_C1: u32 = 0x3320646e;
const CHACHA_C2: u32 = 0x79622d32;
const CHACHA_C3: u32 = 0x6b206574;

const PL_M26: u32 = 0x3ffffff;
const PL_M20: u32 = 0xfffff;

const AEAD_OK: i32 = 0;
const AEAD_ERR: i32 = -1;

var cc_s: u32[16];
var cc_init: u32[16];

var aead_out: u8[>..];
var aead_pt: u8[>..];
var aead_mac: u8[>..];
var aead_ct: u8[>..];
var aead_ks: u8[64];
var aead_polykey: u8[32];
var aead_tag: u8[16];
var aead_status: i32 = 0;

fn rotl32(v: u32, n: u32) -> u32 {
    return (v << n) | (v >> (32 - n));
}

fn cc_qr(a: i32, b: i32, c: i32, d: i32) {
    cc_s[a] = cc_s[a] + cc_s[b];
    cc_s[d] = rotl32(cc_s[d] ^ cc_s[a], 16);
    cc_s[c] = cc_s[c] + cc_s[d];
    cc_s[b] = rotl32(cc_s[b] ^ cc_s[c], 12);
    cc_s[a] = cc_s[a] + cc_s[b];
    cc_s[d] = rotl32(cc_s[d] ^ cc_s[a], 8);
    cc_s[c] = cc_s[c] + cc_s[d];
    cc_s[b] = rotl32(cc_s[b] ^ cc_s[c], 7);
}

fn cc_read32(b: const u8[:], o: i32) -> u32 {
    return (b[o] as u32) | ((b[o + 1] as u32) << 8) |
           ((b[o + 2] as u32) << 16) | ((b[o + 3] as u32) << 24);
}

fn cc_write32(out: u8[>..]&, v: u32) {
    out.push((v & 255) as u8);
    out.push(((v >> 8) & 255) as u8);
    out.push(((v >> 16) & 255) as u8);
    out.push(((v >> 24) & 255) as u8);
}

// ChaCha20 block into aead_ks (64 bytes). key 32 bytes, nonce 12 bytes.
fn cc_block(key: const u8[:], counter: u32, nonce: const u8[:]) {
    cc_init[0] = CHACHA_C0;
    cc_init[1] = CHACHA_C1;
    cc_init[2] = CHACHA_C2;
    cc_init[3] = CHACHA_C3;
    var i: i32 = 0;
    while i < 8 {
        cc_init[4 + i] = cc_read32(key, i * 4);
        i = i + 1;
    }
    cc_init[12] = counter;
    cc_init[13] = cc_read32(nonce, 0);
    cc_init[14] = cc_read32(nonce, 4);
    cc_init[15] = cc_read32(nonce, 8);
    i = 0;
    while i < 16 {
        cc_s[i] = cc_init[i];
        i = i + 1;
    }
    var r: i32 = 0;
    while r < 10 {
        cc_qr(0, 4, 8, 12);
        cc_qr(1, 5, 9, 13);
        cc_qr(2, 6, 10, 14);
        cc_qr(3, 7, 11, 15);
        cc_qr(0, 5, 10, 15);
        cc_qr(1, 6, 11, 12);
        cc_qr(2, 7, 8, 13);
        cc_qr(3, 4, 9, 14);
        r = r + 1;
    }
    var o: u8[>..] = [];
    i = 0;
    while i < 16 {
        let v = cc_s[i] + cc_init[i];
        o.push((v & 255) as u8);
        o.push(((v >> 8) & 255) as u8);
        o.push(((v >> 16) & 255) as u8);
        o.push(((v >> 24) & 255) as u8);
        i = i + 1;
    }
    i = 0;
    while i < 64 {
        aead_ks[i] = o[i];
        i = i + 1;
    }
}

// XOR plaintext/data with ChaCha20 keystream starting at counter 1 (RFC 8439
// AEAD construction). Writes ciphertext into out.
fn cc_xor(key: const u8[:], nonce: const u8[:], data: const u8[:], out: u8[>..]&) {
    out.clear();
    let n = data.len as i32;
    var off: i32 = 0;
    var ctr: u32 = 1;
    while off < n {
        cc_block(key, ctr, nonce);
        var k: i32 = 0;
        while k < 64 && off + k < n {
            out.push(data[off + k] ^ aead_ks[k]);
            k = k + 1;
        }
        off = off + 64;
        ctr = ctr + 1;
    }
}

// ---------------------------------------------------------------------------
// Poly1305 (donna-32 style: five 26-bit limbs).
// ---------------------------------------------------------------------------

var pl_r: u32[5];
var pl_s: u32[5];
var pl_h: u32[5];
var pl_pad: u32[4];
var pl_tmp: u8[>..];
var pl_tmp16: u8[16];

fn pl_read32(b: const u8[:], o: i32) -> u32 {
    return (b[o] as u32) | ((b[o + 1] as u32) << 8) |
           ((b[o + 2] as u32) << 16) | ((b[o + 3] as u32) << 24);
}

fn pl_block(b: const u8[:], o: i32, hibit: bool) {
    let full: u32 = if hibit { (1 as u32) << 24 } else { 0 as u32 };
    pl_h[0] = pl_h[0] + (pl_read32(b, o) & PL_M26);
    pl_h[1] = pl_h[1] + ((pl_read32(b, o + 3) >> 2) & PL_M26);
    pl_h[2] = pl_h[2] + ((pl_read32(b, o + 6) >> 4) & PL_M26);
    pl_h[3] = pl_h[3] + ((pl_read32(b, o + 9) >> 6) & PL_M26);
    pl_h[4] = pl_h[4] + ((pl_read32(b, o + 12) >> 8) | full);

    let d0: u64 = (pl_h[0] as u64) * (pl_r[0] as u64) +
                  (pl_h[1] as u64) * (pl_s[4] as u64) +
                  (pl_h[2] as u64) * (pl_s[3] as u64) +
                  (pl_h[3] as u64) * (pl_s[2] as u64) +
                  (pl_h[4] as u64) * (pl_s[1] as u64);
    let d1: u64 = (pl_h[0] as u64) * (pl_r[1] as u64) +
                  (pl_h[1] as u64) * (pl_r[0] as u64) +
                  (pl_h[2] as u64) * (pl_s[4] as u64) +
                  (pl_h[3] as u64) * (pl_s[3] as u64) +
                  (pl_h[4] as u64) * (pl_s[2] as u64);
    let d2: u64 = (pl_h[0] as u64) * (pl_r[2] as u64) +
                  (pl_h[1] as u64) * (pl_r[1] as u64) +
                  (pl_h[2] as u64) * (pl_r[0] as u64) +
                  (pl_h[3] as u64) * (pl_s[4] as u64) +
                  (pl_h[4] as u64) * (pl_s[3] as u64);
    let d3: u64 = (pl_h[0] as u64) * (pl_r[3] as u64) +
                  (pl_h[1] as u64) * (pl_r[2] as u64) +
                  (pl_h[2] as u64) * (pl_r[1] as u64) +
                  (pl_h[3] as u64) * (pl_r[0] as u64) +
                  (pl_h[4] as u64) * (pl_s[4] as u64);
    let d4: u64 = (pl_h[0] as u64) * (pl_r[4] as u64) +
                  (pl_h[1] as u64) * (pl_r[3] as u64) +
                  (pl_h[2] as u64) * (pl_r[2] as u64) +
                  (pl_h[3] as u64) * (pl_r[1] as u64) +
                  (pl_h[4] as u64) * (pl_r[0] as u64);

    var c: u64 = d0 >> 26;
    pl_h[0] = (d0 as u32) & PL_M26;
    var acc: u64 = d1 + c;
    c = acc >> 26;
    pl_h[1] = (acc as u32) & PL_M26;
    acc = d2 + c;
    c = acc >> 26;
    pl_h[2] = (acc as u32) & PL_M26;
    acc = d3 + c;
    c = acc >> 26;
    pl_h[3] = (acc as u32) & PL_M26;
    acc = d4 + c;
    c = acc >> 26;
    pl_h[4] = (acc as u32) & PL_M26;
    pl_h[0] = pl_h[0] + ((c as u32) * 5);
    c = (pl_h[0] >> 26) as u64;
    pl_h[0] = pl_h[0] & PL_M26;
    pl_h[1] = pl_h[1] + (c as u32);
}

// tag = Poly1305(key32, msg), written to aead_tag (16 bytes).
fn poly1305(key: const u8[:], msg: const u8[:]) {
    let r0 = pl_read32(key, 0) & PL_M26;
    let r1 = (pl_read32(key, 3) >> 2) & 0x3ffff03;
    let r2 = (pl_read32(key, 6) >> 4) & 0x3ffc0ff;
    let r3 = (pl_read32(key, 9) >> 6) & 0x3f03fff;
    let r4 = (pl_read32(key, 12) >> 8) & PL_M20;
    pl_r[0] = r0;
    pl_r[1] = r1;
    pl_r[2] = r2;
    pl_r[3] = r3;
    pl_r[4] = r4;
    pl_s[1] = r1 * 5;
    pl_s[2] = r2 * 5;
    pl_s[3] = r3 * 5;
    pl_s[4] = r4 * 5;
    pl_pad[0] = pl_read32(key, 16);
    pl_pad[1] = pl_read32(key, 20);
    pl_pad[2] = pl_read32(key, 24);
    pl_pad[3] = pl_read32(key, 28);

    pl_h[0] = 0;
    pl_h[1] = 0;
    pl_h[2] = 0;
    pl_h[3] = 0;
    pl_h[4] = 0;

    let n = msg.len as i32;
    var off: i32 = 0;
    while off + 16 <= n {
        pl_block(msg, off, true);
        off = off + 16;
    }
    let rem = n - off;
    if rem > 0 {
        // zero-pad to 16 and append the final 1 byte
        var t: u8[16];
        var k: i32 = 0;
        while k < 16 {
            t[k] = 0;
            k = k + 1;
        }
        k = 0;
        while k < rem {
            t[k] = msg[off + k];
            k = k + 1;
        }
        t[rem] = 1;
        var tb: u8[>..] = [];
        k = 0;
        while k < 16 {
            tb.push(t[k]);
            k = k + 1;
        }
        pl_block(tb, 0, false);
    }

    // Final carry chain.
    var c: u32 = pl_h[1] >> 26;
    pl_h[1] = pl_h[1] & PL_M26;
    pl_h[2] = pl_h[2] + c;
    c = pl_h[2] >> 26;
    pl_h[2] = pl_h[2] & PL_M26;
    pl_h[3] = pl_h[3] + c;
    c = pl_h[3] >> 26;
    pl_h[3] = pl_h[3] & PL_M26;
    pl_h[4] = pl_h[4] + c;
    c = pl_h[4] >> 26;
    pl_h[4] = pl_h[4] & PL_M26;
    pl_h[0] = pl_h[0] + c * 5;
    c = pl_h[0] >> 26;
    pl_h[0] = pl_h[0] & PL_M26;
    pl_h[1] = pl_h[1] + c;

    // g = h + 5 - 2^130
    var g: u32[5];
    var gc: u32 = 0;
    g[0] = pl_h[0] + 5;
    gc = g[0] >> 26;
    g[0] = g[0] & PL_M26;
    g[1] = pl_h[1] + gc;
    gc = g[1] >> 26;
    g[1] = g[1] & PL_M26;
    g[2] = pl_h[2] + gc;
    gc = g[2] >> 26;
    g[2] = g[2] & PL_M26;
    g[3] = pl_h[3] + gc;
    gc = g[3] >> 26;
    g[3] = g[3] & PL_M26;
    g[4] = pl_h[4] + gc - ((1 as u32) << 26);

    let negmask: u32 = (g[4] >> 31) - 1;  // 0 if g4 borrowed, all-ones otherwise
    var use_mask: u32 = negmask;
    var keep_mask: u32 = negmask ^ 0xffffffff;
    var i: i32 = 0;
    while i < 5 {
        pl_h[i] = (pl_h[i] & keep_mask) | (g[i] & use_mask);
        i = i + 1;
    }

    // Pack 26-bit limbs into 4x32-bit words and add pad.
    let f0: u32 = pl_h[0] | (pl_h[1] << 26);
    let f1: u32 = (pl_h[1] >> 6) | (pl_h[2] << 20);
    let f2: u32 = (pl_h[2] >> 12) | (pl_h[3] << 14);
    let f3: u32 = (pl_h[3] >> 18) | (pl_h[4] << 8);
    var carry: u64 = 0;
    var fv: u64 = (f0 as u64) + (pl_pad[0] as u64);
    let w0: u32 = fv as u32;
    carry = fv >> 32;
    fv = (f1 as u64) + (pl_pad[1] as u64) + carry;
    let w1: u32 = fv as u32;
    carry = fv >> 32;
    fv = (f2 as u64) + (pl_pad[2] as u64) + carry;
    let w2: u32 = fv as u32;
    carry = fv >> 32;
    fv = (f3 as u64) + (pl_pad[3] as u64) + carry;
    let w3: u32 = fv as u32;

    var tagb: u8[>..] = [];
    cc_write32(tagb, w0);
    cc_write32(tagb, w1);
    cc_write32(tagb, w2);
    cc_write32(tagb, w3);
    i = 0;
    while i < 16 {
        aead_tag[i] = tagb[i];
        i = i + 1;
    }
}

// Builds the Poly1305 input: AAD || pad16 || ct || pad16 || LE64(len aad) || LE64(len ct)
fn build_mac_data(aad: const u8[:], ct: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i32 = 0;
    while i < aad.len as i32 {
        out.push(aad[i]);
        i = i + 1;
    }
    while out.len as i32 % 16 != 0 {
        out.push(0);
    }
    i = 0;
    while i < ct.len as i32 {
        out.push(ct[i]);
        i = i + 1;
    }
    while out.len as i32 % 16 != 0 {
        out.push(0);
    }
    var v: u64 = aad.len as u64;
    var k: i32 = 0;
    while k < 8 {
        out.push(((v >> ((k * 8) as u64)) & 255) as u8);
        k = k + 1;
    }
    v = ct.len as u64;
    k = 0;
    while k < 8 {
        out.push(((v >> ((k * 8) as u64)) & 255) as u8);
        k = k + 1;
    }
}

fn aead_compute_tag(key: const u8[:], nonce: const u8[:],
                    aad: const u8[:], ct: const u8[:]) {
    cc_block(key, 0, nonce);
    var i: i32 = 0;
    while i < 32 {
        aead_polykey[i] = aead_ks[i];
        i = i + 1;
    }
    build_mac_data(aad, ct, aead_mac);
    poly1305(aead_polykey, aead_mac);
}

// ---------------------------------------------------------------------------
// Host API
// ---------------------------------------------------------------------------

export fn hydra_chacha20_block(key: const u8[:], counter: u32,
                               nonce: const u8[:]) -> const u8[:] {
    aead_out.clear();
    if key.len as i32 != 32 || nonce.len as i32 != 12 {
        aead_status = AEAD_ERR;
        return "";
    }
    cc_block(key, counter, nonce);
    var i: i32 = 0;
    while i < 64 {
        aead_out.push(aead_ks[i]);
        i = i + 1;
    }
    aead_status = AEAD_OK;
    return aead_out[..];
}

export fn hydra_poly1305(key: const u8[:], msg: const u8[:]) -> const u8[:] {
    aead_out.clear();
    if key.len as i32 != 32 {
        aead_status = AEAD_ERR;
        return "";
    }
    poly1305(key, msg);
    var i: i32 = 0;
    while i < 16 {
        aead_out.push(aead_tag[i]);
        i = i + 1;
    }
    aead_status = AEAD_OK;
    return aead_out[..];
}

// Seal: returns ciphertext || 16-byte tag.
export fn hydra_aead_seal(key: const u8[:], nonce: const u8[:],
                          aad: const u8[:], plaintext: const u8[:]) -> const u8[:] {
    aead_out.clear();
    if key.len as i32 != 32 || nonce.len as i32 != 12 {
        aead_status = AEAD_ERR;
        return "";
    }
    cc_xor(key, nonce, plaintext, aead_ct);
    aead_compute_tag(key, nonce, aad, aead_ct);
    var i: i32 = 0;
    while i < aead_ct.len as i32 {
        aead_out.push(aead_ct[i]);
        i = i + 1;
    }
    i = 0;
    while i < 16 {
        aead_out.push(aead_tag[i]);
        i = i + 1;
    }
    aead_status = AEAD_OK;
    return aead_out[..];
}

// Open: input is ciphertext || 16-byte tag. Verifies before decrypting.
export fn hydra_aead_open(key: const u8[:], nonce: const u8[:],
                          aad: const u8[:], sealed: const u8[:]) -> const u8[:] {
    aead_out.clear();
    aead_status = AEAD_ERR;
    let slen = sealed.len as i32;
    if key.len as i32 != 32 || nonce.len as i32 != 12 || slen < 16 {
        return "";
    }
    let clen = slen - 16;
    aead_ct.clear();
    var i: i32 = 0;
    while i < clen {
        aead_ct.push(sealed[i]);
        i = i + 1;
    }
    aead_compute_tag(key, nonce, aad, aead_ct);
    var diff: u32 = 0;
    i = 0;
    while i < 16 {
        diff = diff | ((aead_tag[i] ^ sealed[clen + i]) as u32);
        i = i + 1;
    }
    if diff != 0 {
        return "";
    }
    cc_xor(key, nonce, aead_ct, aead_pt);
    i = 0;
    while i < aead_pt.len as i32 {
        aead_out.push(aead_pt[i]);
        i = i + 1;
    }
    aead_status = AEAD_OK;
    return aead_out[..];
}

export fn hydra_aead_status() -> i32 {
    return aead_status;
}

fn main() {
    let key: u8[32] = [
        128, 129, 130, 131, 132, 133, 134, 135,
        136, 137, 138, 139, 140, 141, 142, 143,
        144, 145, 146, 147, 148, 149, 150, 151,
        152, 153, 154, 155, 156, 157, 158, 159,
    ];
    let nonce: u8[12] = [0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
    let aad: u8[12] = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
    let pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let sealed = hydra_aead_seal(key, nonce, aad, pt);
    print("sealed len=", sealed.len as i32, " status=", hydra_aead_status());
    var copied: u8[>..] = [];
    var ci: i32 = 0;
    while ci < sealed.len as i32 {
        copied.push(sealed[ci]);
        ci = ci + 1;
    }
    let open = hydra_aead_open(key, nonce, aad, copied);
    print("open status=", hydra_aead_status(), " match=", open.len as i32 == pt.len as i32);
}
