// Parity harness helpers for queue.goose. Generated op calls are appended by
// scripts/parity_queue.sh.

var pq_data: u8[>..];
var pq_line: u8[>..];

fn pq_hexval(c: u8) -> i32 {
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

fn pq_from_hex(s: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    let n = s.len as i32;
    if n % 2 != 0 {
        return -1;
    }
    var i: i32 = 0;
    while i < n {
        let hi = pq_hexval(s[i]);
        let lo = pq_hexval(s[i + 1]);
        if hi < 0 || lo < 0 {
            return -1;
        }
        out.push(((hi << 4) | lo) as u8);
        i = i + 2;
    }
    return out.len as i32;
}

fn pq_hex_digit(v: u8) -> u8 {
    if v < 10 {
        return 48 + v;
    }
    return 87 + v;
}

fn pq_push_dec(n: i64, out: u8[>..]&) {
    if n < 0 {
        out.push(45);
        pq_push_dec_u(-n, out);
        return;
    }
    pq_push_dec_u(n, out);
}

fn pq_push_dec_u(n: i64, out: u8[>..]&) {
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

fn pq_start(tag: const u8[:], label: const u8[:]) {
    pq_line.clear();
    var i: i32 = 0;
    while i < tag.len as i32 {
        pq_line.push(tag[i]);
        i = i + 1;
    }
    pq_line.push(58);  // ':'
    i = 0;
    while i < label.len as i32 {
        pq_line.push(label[i]);
        i = i + 1;
    }
    pq_line.push(124);  // '|'
}

fn pq_hex(data: const u8[:]) {
    var i: i32 = 0;
    while i < data.len as i32 {
        let b = data[i];
        pq_line.push(pq_hex_digit(b >> 4));
        pq_line.push(pq_hex_digit(b & 15));
        i = i + 1;
    }
}

fn pq_word(w: const u8[:]) {
    var i: i32 = 0;
    while i < w.len as i32 {
        pq_line.push(w[i]);
        i = i + 1;
    }
}

fn write_op(label: const u8[:], addr: i64, datahex: const u8[:]) {
    pq_from_hex(datahex, pq_data);
    let rc = hydra_tt_write_to(addr, pq_data);
    pq_start("write", label);
    pq_push_dec(rc as i64, pq_line);
    print(pq_line);
}

fn out_op(label: const u8[:], addr: i64) {
    let p = hydra_tt_outgoing_pop(addr);
    let st = hydra_tt_status();
    pq_start("out", label);
    if st == 0 {
        pq_hex(p);
    } else if st == 1 {
        pq_word("EMPTY");
    } else {
        pq_word("ERR");
    }
    print(pq_line);
}

fn stash_op(label: const u8[:], addr: i64, datahex: const u8[:]) {
    pq_from_hex(datahex, pq_data);
    let rc = hydra_tt_stash(addr, pq_data);
    pq_start("stash", label);
    pq_push_dec(rc as i64, pq_line);
    print(pq_line);
}

fn unstash_op(label: const u8[:], addr: i64) {
    let p = hydra_tt_unstash(addr);
    let st = hydra_tt_status();
    pq_start("unstash", label);
    if st == 0 {
        pq_hex(p);
    } else {
        pq_word("EMPTY");
    }
    print(pq_line);
}

fn in_op(label: const u8[:], addr: i64, datahex: const u8[:]) {
    pq_from_hex(datahex, pq_data);
    let ignored = hydra_tt_queue_incoming(addr, pq_data);
    let unused = ignored;
}

fn read_op(label: const u8[:]) {
    let p = hydra_tt_read_from();
    let st = hydra_tt_status();
    let src = hydra_tt_last_addr();
    pq_start("read", label);
    if st == 0 {
        pq_hex(p);
    } else {
        pq_word("EMPTY");
    }
    pq_line.push(124);  // '|'
    pq_push_dec(src, pq_line);
    print(pq_line);
}
