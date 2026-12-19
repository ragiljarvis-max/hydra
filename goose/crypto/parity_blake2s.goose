// Parity harness helpers for blake2s.goose. Generated calls appended by
// scripts/parity_blake2s.sh.

var pb_data: u8[>..];
var pb_key: u8[>..];
var pb_ck: u8[>..];
var pb_ikm: u8[>..];
var pb_line: u8[>..];

fn pb_hexval(c: u8) -> i32 {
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

fn pb_from_hex(s: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    let n = s.len as i32;
    if n % 2 != 0 {
        return -1;
    }
    var i: i32 = 0;
    while i < n {
        let hi = pb_hexval(s[i]);
        let lo = pb_hexval(s[i + 1]);
        if hi < 0 || lo < 0 {
            return -1;
        }
        out.push(((hi << 4) | lo) as u8);
        i = i + 2;
    }
    return out.len as i32;
}

fn pb_hex_digit(v: u8) -> u8 {
    if v < 10 {
        return 48 + v;
    }
    return 87 + v;
}

fn pb_start(tag: const u8[:], label: const u8[:]) {
    pb_line.clear();
    pb_line.push(tag[0]);
    pb_line.push(58);
    var i: i32 = 0;
    while i < label.len as i32 {
        pb_line.push(label[i]);
        i = i + 1;
    }
    pb_line.push(124);
}

fn pb_hex(data: const u8[:]) {
    var i: i32 = 0;
    while i < data.len as i32 {
        let b = data[i];
        pb_line.push(pb_hex_digit(b >> 4));
        pb_line.push(pb_hex_digit(b & 15));
        i = i + 1;
    }
}

fn pb_word(w: const u8[:]) {
    var i: i32 = 0;
    while i < w.len as i32 {
        pb_line.push(w[i]);
        i = i + 1;
    }
}

fn bvec(label: const u8[:], data_hex: const u8[:]) {
    pb_from_hex(data_hex, pb_data);
    let out = hydra_blake2s(pb_data);
    pb_start("b", label);
    pb_hex(out);
    print(pb_line);
}

fn mvec(label: const u8[:], key_hex: const u8[:], msg_hex: const u8[:]) {
    pb_from_hex(key_hex, pb_key);
    pb_from_hex(msg_hex, pb_data);
    let out = hydra_hmac_blake2s(pb_key, pb_data);
    pb_start("m", label);
    pb_hex(out);
    print(pb_line);
}

fn hvec(label: const u8[:], ck_hex: const u8[:], ikm_hex: const u8[:], n: i32) {
    pb_from_hex(ck_hex, pb_ck);
    pb_from_hex(ikm_hex, pb_ikm);
    let out = hydra_noise_hkdf(pb_ck, pb_ikm, n);
    let st = hydra_blake2s_status();
    pb_start("h", label);
    if st < 0 {
        pb_word("ERR");
    } else {
        pb_hex(out);
    }
    print(pb_line);
}
