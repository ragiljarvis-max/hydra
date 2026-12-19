// Parity harness helpers for x25519.goose. Generated calls appended by
// scripts/parity_x25519.sh.

var px_scalar: u8[>..];
var px_point: u8[>..];
var px_line: u8[>..];

fn px_hexval(c: u8) -> i32 {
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

fn px_from_hex(s: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    let n = s.len as i32;
    if n % 2 != 0 {
        return -1;
    }
    var i: i32 = 0;
    while i < n {
        let hi = px_hexval(s[i]);
        let lo = px_hexval(s[i + 1]);
        if hi < 0 || lo < 0 {
            return -1;
        }
        out.push(((hi << 4) | lo) as u8);
        i = i + 2;
    }
    return out.len as i32;
}

fn px_hex_digit(v: u8) -> u8 {
    if v < 10 {
        return 48 + v;
    }
    return 87 + v;
}

fn px_word(w: const u8[:]) {
    var i: i32 = 0;
    while i < w.len as i32 {
        px_line.push(w[i]);
        i = i + 1;
    }
}

fn xvec(label: const u8[:], scalar_hex: const u8[:], point_hex: const u8[:]) {
    px_from_hex(scalar_hex, px_scalar);
    px_from_hex(point_hex, px_point);
    let out = hydra_x25519(px_scalar, px_point);
    let st = hydra_x25519_status();
    px_line.clear();
    px_line.push(120);  // 'x'
    px_line.push(58);
    var i: i32 = 0;
    while i < label.len as i32 {
        px_line.push(label[i]);
        i = i + 1;
    }
    px_line.push(124);
    if st < 0 {
        px_word("ERR");
    } else {
        i = 0;
        while i < out.len as i32 {
            let b = out[i];
            px_line.push(px_hex_digit(b >> 4));
            px_line.push(px_hex_digit(b & 15));
            i = i + 1;
        }
    }
    print(px_line);
}
