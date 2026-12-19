// Parity harness helpers for noise.goose. Generated calls appended by
// scripts/parity_noise.sh.

var pn_spub: u8[>..];
var pn_ceph: u8[>..];
var pn_msg2: u8[>..];
var pn_in: u8[>..];
var pn_saved: u8[>..];
var pn_line: u8[>..];

fn pn_hexval(c: u8) -> i32 {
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

fn pn_from_hex(s: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    let n = s.len as i32;
    if n % 2 != 0 {
        return -1;
    }
    var i: i32 = 0;
    while i < n {
        let hi = pn_hexval(s[i]);
        let lo = pn_hexval(s[i + 1]);
        if hi < 0 || lo < 0 {
            return -1;
        }
        out.push(((hi << 4) | lo) as u8);
        i = i + 2;
    }
    return out.len as i32;
}

fn pn_hex_digit(v: u8) -> u8 {
    if v < 10 {
        return 48 + v;
    }
    return 87 + v;
}

fn pn_start(tag: const u8[:], label: const u8[:]) {
    pn_line.clear();
    var i: i32 = 0;
    while i < tag.len as i32 {
        pn_line.push(tag[i]);
        i = i + 1;
    }
    pn_line.push(58);
    i = 0;
    while i < label.len as i32 {
        pn_line.push(label[i]);
        i = i + 1;
    }
    pn_line.push(124);
}

fn pn_hex(data: const u8[:]) {
    var i: i32 = 0;
    while i < data.len as i32 {
        let b = data[i];
        pn_line.push(pn_hex_digit(b >> 4));
        pn_line.push(pn_hex_digit(b & 15));
        i = i + 1;
    }
}

fn pn_word(w: const u8[:]) {
    var i: i32 = 0;
    while i < w.len as i32 {
        pn_line.push(w[i]);
        i = i + 1;
    }
}

fn hvec(label: const u8[:], spub_hex: const u8[:], ceph_hex: const u8[:],
        msg2_hex: const u8[:]) {
    pn_from_hex(spub_hex, pn_spub);
    pn_from_hex(ceph_hex, pn_ceph);
    pn_from_hex(msg2_hex, pn_msg2);
    let m1 = hydra_noise_hs1(pn_spub, pn_ceph);
    if hydra_noise_status() < 0 || m1.len as i32 != 48 {
        pn_start("h", label);
        pn_word("ERR");
        print(pn_line);
        return;
    }
    pn_saved.clear();
    var i: i32 = 0;
    while i < m1.len as i32 {
        pn_saved.push(m1[i]);
        i = i + 1;
    }
    let rc = hydra_noise_hs2(pn_msg2);
    if rc != 0 {
        pn_start("h", label);
        pn_word("ERR");
        print(pn_line);
        return;
    }
    pn_start("h", label);
    pn_word("OK");
    pn_line.push(124);
    pn_hex(pn_saved);
    pn_line.push(124);
    let sk = hydra_noise_send_key();
    pn_hex(sk);
    pn_line.push(124);
    let rk = hydra_noise_recv_key();
    pn_hex(rk);
    print(pn_line);
}

fn evec(label: const u8[:], dir: const u8[:], in_hex: const u8[:]) {
    pn_from_hex(in_hex, pn_in);
    pn_start("e", label);
    if dir[0] == 99 {  // 'c'
        pn_word("c2s|");
        let out = hydra_noise_encrypt(pn_in);
        if hydra_noise_status() < 0 {
            pn_word("ERR");
        } else {
            pn_hex(out);
        }
    } else {
        pn_word("s2c|");
        let out = hydra_noise_decrypt(pn_in);
        if hydra_noise_status() < 0 {
            pn_word("ERR");
        } else {
            pn_hex(out);
        }
    }
    print(pn_line);
}

fn fvec(label: const u8[:], spub_hex: const u8[:], ceph_hex: const u8[:],
        msg2_hex: const u8[:]) {
    pn_from_hex(spub_hex, pn_spub);
    pn_from_hex(ceph_hex, pn_ceph);
    pn_from_hex(msg2_hex, pn_msg2);
    pn_start("f", label);
    let m1 = hydra_noise_hs1(pn_spub, pn_ceph);
    if hydra_noise_status() < 0 || m1.len as i32 != 48 {
        pn_word("ERR");
        print(pn_line);
        return;
    }
    let rc = hydra_noise_hs2(pn_msg2);
    if rc != 0 {
        pn_word("ERR");
    } else {
        pn_word("OK");
    }
    print(pn_line);
}
