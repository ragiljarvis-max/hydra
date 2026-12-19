// Parity harness helpers for the DNSTT client framing module. The Go golden
// test (parity_client_ref_test.go) is the reference: scripts/parity_client.sh
// runs it, turns its VEC lines into calls to qvec()/rvec() appended after this
// file, runs the whole Goose program, and diffs the two outputs.

var pc_cid: u8[>..];
var pc_payload: u8[>..];
var pc_domain: u8[>..];
var pc_pad: u8[>..];
var pc_wire: u8[>..];
var pc_line: u8[>..];

fn pc_hexval(c: u8) -> i32 {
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

fn pc_from_hex(s: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    let n = s.len as i32;
    if n % 2 != 0 {
        return -1;
    }
    var i: i32 = 0;
    while i < n {
        let hi = pc_hexval(s[i]);
        let lo = pc_hexval(s[i + 1]);
        if hi < 0 || lo < 0 {
            return -1;
        }
        out.push(((hi << 4) | lo) as u8);
        i = i + 2;
    }
    return out.len as i32;
}

fn pc_hex_digit(v: u8) -> u8 {
    if v < 10 {
        return 48 + v;
    }
    return 87 + v;
}

fn pc_print(tag: const u8[:], label: const u8[:], data: const u8[:], is_err: bool) {
    pc_line.clear();
    var i: i32 = 0;
    while i < tag.len as i32 {
        pc_line.push(tag[i]);
        i = i + 1;
    }
    i = 0;
    while i < label.len as i32 {
        pc_line.push(label[i]);
        i = i + 1;
    }
    pc_line.push(124);  // '|'
    if is_err {
        pc_line.push(69);  // 'E'
        pc_line.push(82);  // 'R'
        pc_line.push(82);  // 'R'
    } else {
        i = 0;
        while i < data.len as i32 {
            let b = data[i];
            pc_line.push(pc_hex_digit(b >> 4));
            pc_line.push(pc_hex_digit(b & 15));
            i = i + 1;
        }
    }
    print(pc_line);
}

fn qvec(label: const u8[:], cid_hex: const u8[:], payload_hex: const u8[:],
        domain_hex: const u8[:], edns: i32, id: i32, padding_hex: const u8[:]) {
    pc_from_hex(cid_hex, pc_cid);
    pc_from_hex(payload_hex, pc_payload);
    pc_from_hex(domain_hex, pc_domain);
    pc_from_hex(padding_hex, pc_pad);
    let q = hydra_dnstt_build_query(pc_cid, pc_payload, pc_domain,
                                    edns as u16, id as u16, pc_pad);
    let st = hydra_dnstt_status();
    if st < 0 {
        pc_print("q:", label, "", true);
        return;
    }
    pc_print("q:", label, q, false);
}

fn rvec(label: const u8[:], domain_hex: const u8[:], wire_hex: const u8[:]) {
    pc_from_hex(domain_hex, pc_domain);
    pc_from_hex(wire_hex, pc_wire);
    let out = hydra_dnstt_response_payload(pc_wire, pc_domain);
    let st = hydra_dnstt_status();
    if st < 0 {
        pc_print("r:", label, "", true);
        return;
    }
    pc_print("r:", label, out, false);
}

fn pc_print_pkt(label: const u8[:], idx: i32, data: const u8[:]) {
    pc_line.clear();
    pc_line.push(112);  // 'p'
    pc_line.push(58);   // ':'
    var i: i32 = 0;
    while i < label.len as i32 {
        pc_line.push(label[i]);
        i = i + 1;
    }
    pc_line.push(58);   // ':'
    var digits: u8[12];
    var dc: i32 = 0;
    var v = idx;
    if v == 0 {
        pc_line.push(48);
    }
    while v > 0 {
        digits[dc] = (48 + (v % 10)) as u8;
        dc = dc + 1;
        v = v / 10;
    }
    while dc > 0 {
        dc = dc - 1;
        pc_line.push(digits[dc]);
    }
    pc_line.push(124);  // '|'
    i = 0;
    while i < data.len as i32 {
        let b = data[i];
        pc_line.push(pc_hex_digit(b >> 4));
        pc_line.push(pc_hex_digit(b & 15));
        i = i + 1;
    }
    print(pc_line);
}

fn pvec(label: const u8[:], stream_hex: const u8[:]) {
    pc_from_hex(stream_hex, pc_wire);
    var off: i32 = 0;
    var idx: i32 = 0;
    while true {
        let p = hydra_dnstt_next_packet(pc_wire, off);
        let st = hydra_dnstt_status();
        if st < 0 {
            break;
        }
        pc_print_pkt(label, idx, p);
        idx = idx + 1;
        off = hydra_dnstt_cursor();
        if off >= pc_wire.len as i32 {
            break;
        }
    }
}
