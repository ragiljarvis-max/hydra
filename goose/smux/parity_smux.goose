// Parity harness helpers for smux/frame.goose. Generated calls appended by
// scripts/parity_smux.sh.

var ps_payload: u8[>..];
var ps_buf: u8[>..];
var ps_line: u8[>..];

fn ps_hexval(c: u8) -> i32 {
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

fn ps_from_hex(s: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    let n = s.len as i32;
    if n % 2 != 0 {
        return -1;
    }
    var i: i32 = 0;
    while i < n {
        let hi = ps_hexval(s[i]);
        let lo = ps_hexval(s[i + 1]);
        if hi < 0 || lo < 0 {
            return -1;
        }
        out.push(((hi << 4) | lo) as u8);
        i = i + 2;
    }
    return out.len as i32;
}

fn ps_hex_digit(v: u8) -> u8 {
    if v < 10 {
        return 48 + v;
    }
    return 87 + v;
}

fn ps_push_dec(n: i64, out: u8[>..]&) {
    if n < 0 {
        out.push(45);
        ps_push_dec_u(-n, out);
        return;
    }
    ps_push_dec_u(n, out);
}

fn ps_push_dec_u(n: i64, out: u8[>..]&) {
    var digits: u8[24];
    var dc: i32 = 0;
    var v = n;
    if v == 0 {
        out.push(48);
        return;
    }
    while v > 0 {
        digits[dc] = (48 + (v % 10)) as u8;
        dc = dc + 1;
        v = v / 10;
    }
    while dc > 0 {
        dc = dc - 1;
        out.push(digits[dc]);
    }
}

fn ps_start(tag: const u8[:], label: const u8[:]) {
    ps_line.clear();
    var i: i32 = 0;
    while i < tag.len as i32 {
        ps_line.push(tag[i]);
        i = i + 1;
    }
    ps_line.push(58);
    i = 0;
    while i < label.len as i32 {
        ps_line.push(label[i]);
        i = i + 1;
    }
    ps_line.push(124);
}

fn ps_hex(data: const u8[:]) {
    var i: i32 = 0;
    while i < data.len as i32 {
        let b = data[i];
        ps_line.push(ps_hex_digit(b >> 4));
        ps_line.push(ps_hex_digit(b & 15));
        i = i + 1;
    }
}

fn ps_word(w: const u8[:]) {
    var i: i32 = 0;
    while i < w.len as i32 {
        ps_line.push(w[i]);
        i = i + 1;
    }
}

fn enc(label: const u8[:], ver: i32, cmd: i32, sid: i64, payload_hex: const u8[:]) {
    ps_from_hex(payload_hex, ps_payload);
    let out = hydra_smux_frame_encode(ver as u8, cmd as u8, sid as u32, ps_payload);
    ps_start("enc", label);
    if hydra_smux_status() < 0 {
        ps_word("ERR");
    } else {
        ps_hex(out);
    }
    print(ps_line);
}

fn dec(label: const u8[:], frame_hex: const u8[:]) {
    ps_from_hex(frame_hex, ps_buf);
    let rc = hydra_smux_frame_parse(ps_buf);
    ps_start("dec", label);
    if rc < 0 {
        ps_word("ERR");
        print(ps_line);
        return;
    }
    ps_word("OK|");
    ps_push_dec(hydra_smux_frame_ver() as i64, ps_line);
    ps_line.push(124);
    ps_push_dec(hydra_smux_frame_cmd() as i64, ps_line);
    ps_line.push(124);
    ps_push_dec(hydra_smux_frame_sid() as i64, ps_line);
    ps_line.push(124);
    ps_push_dec(hydra_smux_frame_len() as i64, ps_line);
    ps_line.push(124);
    ps_hex(hydra_smux_frame_payload());
    print(ps_line);
}

fn uenc(label: const u8[:], consumed: i64, window: i64) {
    let out = hydra_smux_upd_encode(consumed as u32, window as u32);
    ps_start("uenc", label);
    ps_hex(out);
    print(ps_line);
}

fn udec(label: const u8[:], buf_hex: const u8[:]) {
    ps_from_hex(buf_hex, ps_buf);
    let rc = hydra_smux_upd_parse(ps_buf);
    ps_start("udec", label);
    if rc < 0 {
        ps_word("ERR");
    } else {
        ps_push_dec(hydra_smux_upd_consumed() as i64, ps_line);
        ps_line.push(124);
        ps_push_dec(hydra_smux_upd_window() as i64, ps_line);
    }
    print(ps_line);
}
