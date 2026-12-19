// Parity harness helpers for aead.goose. Generated calls appended by
// scripts/parity_aead.sh.

var pa_key: u8[>..];
var pa_nonce: u8[>..];
var pa_aad: u8[>..];
var pa_data: u8[>..];
var pa_sealed: u8[>..];
var pa_line: u8[>..];

fn pa_hexval(c: u8) -> i32 {
    if c >= 48 && c <= 57 {
        return (c - 48) as i32;
    }
    if c >= 97 && c <= 102 {
        return (c - 97 + 10) as i32;
    }
    if c >= 65 && c <= 70 {
        return (c - 65 + 10) as i32;
    }
    return -1;
}

fn pa_from_hex(s: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    let n = s.len as i32;
    if n % 2 != 0 {
        return -1;
    }
    var i: i32 = 0;
    while i < n {
        let hi = pa_hexval(s[i]);
        let lo = pa_hexval(s[i + 1]);
        if hi < 0 || lo < 0 {
            return -1;
        }
        out.push(((hi << 4) | lo) as u8);
        i = i + 2;
    }
    return out.len as i32;
}

fn pa_hex_digit(v: u8) -> u8 {
    if v < 10 {
        return 48 + v;
    }
    return 87 + v;
}

fn pa_start(tag: const u8[:], label: const u8[:]) {
    pa_line.clear();
    var i: i32 = 0;
    while i < tag.len as i32 {
        pa_line.push(tag[i]);
        i = i + 1;
    }
    pa_line.push(58);  // ':'
    i = 0;
    while i < label.len as i32 {
        pa_line.push(label[i]);
        i = i + 1;
    }
    pa_line.push(124);  // '|'
}

fn pa_hex(data: const u8[:]) {
    var i: i32 = 0;
    while i < data.len as i32 {
        let b = data[i];
        pa_line.push(pa_hex_digit(b >> 4));
        pa_line.push(pa_hex_digit(b & 15));
        i = i + 1;
    }
}

fn pa_word(w: const u8[:]) {
    var i: i32 = 0;
    while i < w.len as i32 {
        pa_line.push(w[i]);
        i = i + 1;
    }
}

fn cvec(label: const u8[:], key_hex: const u8[:], counter: u32,
        nonce_hex: const u8[:]) {
    pa_from_hex(key_hex, pa_key);
    pa_from_hex(nonce_hex, pa_nonce);
    let out = hydra_chacha20_block(pa_key, counter, pa_nonce);
    let st = hydra_aead_status();
    pa_start("c", label);
    if st < 0 {
        pa_word("ERR");
    } else {
        pa_hex(out);
    }
    print(pa_line);
}

fn pvec(label: const u8[:], key_hex: const u8[:], msg_hex: const u8[:]) {
    pa_from_hex(key_hex, pa_key);
    pa_from_hex(msg_hex, pa_data);
    let out = hydra_poly1305(pa_key, pa_data);
    let st = hydra_aead_status();
    pa_start("p", label);
    if st < 0 {
        pa_word("ERR");
    } else {
        pa_hex(out);
    }
    print(pa_line);
}

fn svec(label: const u8[:], key_hex: const u8[:], nonce_hex: const u8[:],
        aad_hex: const u8[:], pt_hex: const u8[:]) {
    pa_from_hex(key_hex, pa_key);
    pa_from_hex(nonce_hex, pa_nonce);
    pa_from_hex(aad_hex, pa_aad);
    pa_from_hex(pt_hex, pa_data);
    let out = hydra_aead_seal(pa_key, pa_nonce, pa_aad, pa_data);
    let st = hydra_aead_status();
    pa_start("s", label);
    if st < 0 {
        pa_word("ERR");
    } else {
        pa_hex(out);
    }
    print(pa_line);
}

fn ovec(label: const u8[:], key_hex: const u8[:], nonce_hex: const u8[:],
        aad_hex: const u8[:], sealed_hex: const u8[:]) {
    pa_from_hex(key_hex, pa_key);
    pa_from_hex(nonce_hex, pa_nonce);
    pa_from_hex(aad_hex, pa_aad);
    pa_from_hex(sealed_hex, pa_sealed);
    let out = hydra_aead_open(pa_key, pa_nonce, pa_aad, pa_sealed);
    let st = hydra_aead_status();
    pa_start("o", label);
    if st < 0 {
        pa_word("ERR");
    } else {
        pa_hex(out);
    }
    print(pa_line);
}
