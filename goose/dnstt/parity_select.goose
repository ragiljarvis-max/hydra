// Parity harness helpers for select.goose. Generated calls (wvec/cvec/svec)
// are appended by scripts/parity_select.sh.

var ps_spec: u8[>..];
var ps_domain: u8[>..];
var ps_rand: u8[>..];
var ps_line: u8[>..];
var ps_weights: u32[64];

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
        out.push(45);  // '-'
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
    ps_line.push(tag[0]);
    ps_line.push(58);  // ':'
    var i: i32 = 0;
    while i < label.len as i32 {
        ps_line.push(label[i]);
        i = i + 1;
    }
    ps_line.push(124);  // '|'
}

fn ps_err() {
    ps_line.push(69);
    ps_line.push(82);
    ps_line.push(82);
    print(ps_line);
}

fn wvec(label: const u8[:], spec_hex: const u8[:]) {
    ps_from_hex(spec_hex, ps_spec);
    let rc = hydra_dnstt_wl_parse(ps_spec);
    ps_start("w", label);
    if rc < 0 {
        ps_err();
        return;
    }
    let count = hydra_dnstt_wl_count();
    var i: i32 = 0;
    while i < count {
        if i > 0 {
            ps_line.push(59);  // ';'
        }
        let lab = hydra_dnstt_wl_label(i);
        var k: i32 = 0;
        while k < lab.len as i32 {
            let b = lab[k];
            ps_line.push(ps_hex_digit(b >> 4));
            ps_line.push(ps_hex_digit(b & 15));
            k = k + 1;
        }
        ps_line.push(61);  // '='
        ps_push_dec(hydra_dnstt_wl_weight(i), ps_line);
        i = i + 1;
    }
    print(ps_line);
}

fn cvec(label: const u8[:], domain_hex: const u8[:]) {
    ps_from_hex(domain_hex, ps_domain);
    let cap = hydra_dnstt_name_capacity(ps_domain);
    ps_start("c", label);
    ps_push_dec(cap as i64, ps_line);
    print(ps_line);
}

fn svec(label: const u8[:], weights_hex: const u8[:], rand_hex: const u8[:]) {
    let wlen = ps_from_hex(weights_hex, ps_spec);
    ps_from_hex(rand_hex, ps_rand);
    let wn = wlen / 4;
    var i: i32 = 0;
    while i < wn {
        let o = i * 4;
        let w: u32 = ((ps_spec[o] as u32) << 24) |
                     ((ps_spec[o + 1] as u32) << 16) |
                     ((ps_spec[o + 2] as u32) << 8) |
                     (ps_spec[o + 3] as u32);
        ps_weights[i] = w;
        i = i + 1;
    }
    let idx = hydra_dnstt_weighted_sample(ps_weights[0..wn], ps_rand);
    ps_start("s", label);
    if idx < 0 {
        ps_err();
        return;
    }
    ps_push_dec(idx as i64, ps_line);
    print(ps_line);
}
