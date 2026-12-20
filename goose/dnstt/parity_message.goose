// Parity harness helpers for message.goose. Generated mvec calls appended by
// scripts/parity_message.sh.

var pm_msg: u8[>..];
var pm_line: u8[>..];

fn pm_hexval(c: u8) -> i32 {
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

fn pm_from_hex(s: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    let n = s.len as i32;
    if n % 2 != 0 {
        return -1;
    }
    var i: i32 = 0;
    while i < n {
        let hi = pm_hexval(s[i]);
        let lo = pm_hexval(s[i + 1]);
        if hi < 0 || lo < 0 {
            return -1;
        }
        out.push(((hi << 4) | lo) as u8);
        i = i + 2;
    }
    return out.len as i32;
}

fn pm_hex_digit(v: u8) -> u8 {
    if v < 10 {
        return 48 + v;
    }
    return 87 + v;
}

fn pm_push_dec(n: i64, out: u8[>..]&) {
    if n < 0 {
        out.push(45);
        pm_push_dec_u(-n, out);
        return;
    }
    pm_push_dec_u(n, out);
}

fn pm_push_dec_u(n: i64, out: u8[>..]&) {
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

fn pm_hex(data: const u8[:]) {
    var i: i32 = 0;
    while i < data.len as i32 {
        let b = data[i];
        pm_line.push(pm_hex_digit(b >> 4));
        pm_line.push(pm_hex_digit(b & 15));
        i = i + 1;
    }
}

fn pm_word(w: const u8[:]) {
    var i: i32 = 0;
    while i < w.len as i32 {
        pm_line.push(w[i]);
        i = i + 1;
    }
}

fn pm_label(tag: const u8[:], label: const u8[:], idx: i32) {
    pm_line.clear();
    var i: i32 = 0;
    while i < tag.len as i32 {
        pm_line.push(tag[i]);
        i = i + 1;
    }
    pm_line.push(58);
    i = 0;
    while i < label.len as i32 {
        pm_line.push(label[i]);
        i = i + 1;
    }
    if idx >= 0 {
        pm_line.push(58);
        pm_push_dec(idx as i64, pm_line);
    }
    pm_line.push(124);
}

fn mvec(label: const u8[:], msg_hex: const u8[:]) {
    pm_from_hex(msg_hex, pm_msg);
    let rc = hydra_dns_msg_open(pm_msg);
    pm_label("m", label, -1);
    if rc < 0 {
        pm_word("ERR");
        print(pm_line);
        return;
    }
    pm_push_dec(hydra_dns_msg_id() as i64, pm_line);
    pm_line.push(124);
    pm_push_dec(hydra_dns_msg_flags() as i64, pm_line);
    pm_line.push(124);
    pm_push_dec(hydra_dns_msg_qdcount() as i64, pm_line);
    pm_line.push(124);
    pm_push_dec(hydra_dns_msg_ancount() as i64, pm_line);
    pm_line.push(124);
    pm_push_dec(hydra_dns_msg_nscount() as i64, pm_line);
    pm_line.push(124);
    pm_push_dec(hydra_dns_msg_arcount() as i64, pm_line);
    print(pm_line);

    var qi: i32 = 0;
    while hydra_dns_msg_next_question() == 1 {
        pm_label("q", label, qi);
        pm_hex(hydra_dns_msg_name());
        pm_line.push(124);
        pm_push_dec(hydra_dns_msg_rr_type() as i64, pm_line);
        pm_line.push(124);
        pm_push_dec(hydra_dns_msg_rr_class() as i64, pm_line);
        print(pm_line);
        qi = qi + 1;
    }
    var sec: i32 = 1;
    while sec <= 3 {
        var ri: i32 = 0;
        while hydra_dns_msg_next_rr(sec) == 1 {
            // r:<label>:<section>:<idx>|...
            pm_line.clear();
            pm_line.push(114);  // 'r'
            pm_line.push(58);
            var i: i32 = 0;
            while i < label.len as i32 {
                pm_line.push(label[i]);
                i = i + 1;
            }
            pm_line.push(58);
            pm_push_dec(sec as i64, pm_line);
            pm_line.push(58);
            pm_push_dec(ri as i64, pm_line);
            pm_line.push(124);
            pm_hex(hydra_dns_msg_name());
            pm_line.push(124);
            pm_push_dec(hydra_dns_msg_rr_type() as i64, pm_line);
            pm_line.push(124);
            pm_push_dec(hydra_dns_msg_rr_class() as i64, pm_line);
            pm_line.push(124);
            pm_push_dec(hydra_dns_msg_rr_ttl() as i64, pm_line);
            pm_line.push(124);
            pm_hex(hydra_dns_msg_rdata());
            print(pm_line);
            ri = ri + 1;
        }
        sec = sec + 1;
    }
}
