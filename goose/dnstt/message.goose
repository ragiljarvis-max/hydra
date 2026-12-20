// HYDRA DNS message parser, in Goose.
//
// Port of the readMessage()/Unpack side of dnstt/dns/dns.go: parses a whole
// wire-format message (header, question section, answer/authority/additional
// resource records), validates it exactly like MessageFromWireFormat (all
// names, bounds and trailing bytes), then exposes the fields record by record
// without a heap.
//
// Depends on hydra_dns.goose (skip_name, read_name_into, rd_u16,
// rd_u8) via whole-program concat.
//
// Host API:
//   hydra_dns_msg_open(msg) -> 0 ok, -1 invalid
//   hydra_dns_msg_next_question() -> 1 record, 0 done, -1 error
//   hydra_dns_msg_next_rr(section) -> 1 record, 0 done, -1 error   (1=answer, 2=authority, 3=additional)
//   accessors: id, flags, counts, name, rr_type, rr_class, rr_ttl, rdata, status
//
// License: AGPL-3.0 (inherited from upstream SlipNet/dnstt).

const MD_MAX_MSG: i32 = 65535;

var md_msg: u8[65535];
var md_len: i32 = 0;
var md_off: i32 = 0;
var md_id: i32 = 0;
var md_flags: i32 = 0;
var md_qd: i32 = 0;
var md_an: i32 = 0;
var md_ns: i32 = 0;
var md_ar: i32 = 0;
var md_rem: i32[4];
var md_name: u8[>..];
var md_rr_type: i32 = 0;
var md_rr_class: i32 = 0;
var md_rr_ttl: u32 = 0;
var md_rdata_off: i32 = 0;
var md_rdata_len: i32 = 0;
var md_status: i32 = 0;

fn md_slice() -> const u8[:] {
    return md_msg[0..md_len];
}

fn md_read32(off: i32) -> i64 {
    if off < 0 || off + 4 > md_len {
        return -1;
    }
    return (((md_msg[off] as i64) << 24) |
            ((md_msg[off + 1] as i64) << 16) |
            ((md_msg[off + 2] as i64) << 8) |
            (md_msg[off + 3] as i64));
}

// Expanded wire length of the name at `off` (length octets included,
// compression pointers followed), or -1. RFC 1035 limit is 255.
fn md_name_len(off0: i32) -> i32 {
    var off: i32 = off0;
    var total: i32 = 0;
    var ptrs: i32 = 0;
    while true {
        let b = rd_u8(md_slice(), off);
        if b < 0 {
            return -1;
        }
        let tag = (b as i32) & 0xc0;
        if tag == 0 {
            let n = (b as i32) & 0x3f;
            if n == 0 {
                return total + 1;
            }
            total = total + 1 + n;
            off = off + 1 + n;
            continue;
        }
        if tag == 0xc0 {
            let lo = rd_u8(md_slice(), off + 1);
            if lo < 0 {
                return -1;
            }
            ptrs = ptrs + 1;
            if ptrs > 10 {
                return -1;
            }
            off = (((b as i32) & 0x3f) << 8) | (lo as i32);
            continue;
        }
        return -1;
    }
    return -1;
}

// Walks the whole message exactly as the Go reader would, without storing.
fn md_walk() -> i32 {
    var off: i32 = 12;
    var q: i32 = 0;
    while q < md_qd {
        let nl = md_name_len(off);
        if nl < 0 || nl > 255 {
            return -1;
        }
        off = skip_name(md_slice(), off);
        if off < 0 {
            return -1;
        }
        off = off + 4;
        if off > md_len {
            return -1;
        }
        q = q + 1;
    }
    var total: i32 = md_an + md_ns + md_ar;
    var s: i32 = 0;
    while s < total {
        let nl = md_name_len(off);
        if nl < 0 || nl > 255 {
            return -1;
        }
        off = skip_name(md_slice(), off);
        if off < 0 {
            return -1;
        }
        if off + 10 > md_len {
            return -1;
        }
        let rdlen = rd_u16(md_slice(), off + 8);
        if rdlen < 0 {
            return -1;
        }
        off = off + 10 + rdlen;
        if off > md_len {
            return -1;
        }
        s = s + 1;
    }
    if off != md_len {
        return -1;  // trailing bytes, like MessageFromWireFormat
    }
    return 0;
}

export fn hydra_dns_msg_open(msg: const u8[:]) -> i32 {
    md_status = -1;
    md_len = msg.len as i32;
    if md_len < 12 || md_len > MD_MAX_MSG {
        return -1;
    }
    var i: i32 = 0;
    while i < md_len {
        md_msg[i] = msg[i];
        i = i + 1;
    }
    md_id = rd_u16(md_slice(), 0);
    md_flags = rd_u16(md_slice(), 2);
    md_qd = rd_u16(md_slice(), 4);
    md_an = rd_u16(md_slice(), 6);
    md_ns = rd_u16(md_slice(), 8);
    md_ar = rd_u16(md_slice(), 10);
    if md_id < 0 || md_flags < 0 || md_qd < 0 || md_an < 0 || md_ns < 0 || md_ar < 0 {
        return -1;
    }
    if md_walk() < 0 {
        return -1;
    }
    md_off = 12;
    md_rem[0] = md_qd;
    md_rem[1] = md_an;
    md_rem[2] = md_ns;
    md_rem[3] = md_ar;
    md_status = 0;
    return 0;
}

export fn hydra_dns_msg_next_question() -> i32 {
    md_status = -1;
    if md_rem[0] <= 0 {
        md_status = 0;
        return 0;
    }
    let name_start = md_off;
    let after = skip_name(md_slice(), md_off);
    if after < 0 || after + 4 > md_len {
        return -1;
    }
    let t = rd_u16(md_slice(), after);
    let c = rd_u16(md_slice(), after + 2);
    if t < 0 || c < 0 {
        return -1;
    }
    md_name.clear();
    if read_name_into(md_slice(), name_start, md_name) < 0 {
        return -1;
    }
    md_rr_type = t;
    md_rr_class = c;
    md_rr_ttl = 0;
    md_rdata_off = 0;
    md_rdata_len = 0;
    md_off = after + 4;
    md_rem[0] = md_rem[0] - 1;
    md_status = 0;
    return 1;
}

export fn hydra_dns_msg_next_rr(section: i32) -> i32 {
    md_status = -1;
    if section < 1 || section > 3 {
        return -1;
    }
    if md_rem[section] <= 0 {
        md_status = 0;
        return 0;
    }
    let name_start = md_off;
    let after = skip_name(md_slice(), md_off);
    if after < 0 || after + 10 > md_len {
        return -1;
    }
    let t = rd_u16(md_slice(), after);
    let c = rd_u16(md_slice(), after + 2);
    let ttl = md_read32(after + 4);
    let rdlen = rd_u16(md_slice(), after + 8);
    if t < 0 || c < 0 || ttl < 0 || rdlen < 0 {
        return -1;
    }
    if after + 10 + rdlen > md_len {
        return -1;
    }
    md_name.clear();
    if read_name_into(md_slice(), name_start, md_name) < 0 {
        return -1;
    }
    md_rr_type = t;
    md_rr_class = c;
    md_rr_ttl = ttl as u32;
    md_rdata_off = after + 10;
    md_rdata_len = rdlen;
    md_off = after + 10 + rdlen;
    md_rem[section] = md_rem[section] - 1;
    md_status = 0;
    return 1;
}

export fn hydra_dns_msg_id() -> i32 {
    return md_id;
}

export fn hydra_dns_msg_flags() -> i32 {
    return md_flags;
}

export fn hydra_dns_msg_qdcount() -> i32 {
    return md_qd;
}

export fn hydra_dns_msg_ancount() -> i32 {
    return md_an;
}

export fn hydra_dns_msg_nscount() -> i32 {
    return md_ns;
}

export fn hydra_dns_msg_arcount() -> i32 {
    return md_ar;
}

export fn hydra_dns_msg_name() -> const u8[:] {
    return md_name[..];
}

export fn hydra_dns_msg_rr_type() -> i32 {
    return md_rr_type;
}

export fn hydra_dns_msg_rr_class() -> i32 {
    return md_rr_class;
}

export fn hydra_dns_msg_rr_ttl() -> u32 {
    return md_rr_ttl;
}

export fn hydra_dns_msg_rdata() -> const u8[:] {
    if md_rdata_len <= 0 {
        return "";
    }
    let a = md_rdata_off;
    let b = a + md_rdata_len;
    return md_msg[a..b];
}

export fn hydra_dns_msg_status() -> i32 {
    return md_status;
}

fn main() {
    let q = hydra_dns_build_query(0x1234, "example.com", RRTYPE_TXT, 0);
    print("open=", hydra_dns_msg_open(q), " qd=", hydra_dns_msg_qdcount());
    let n = hydra_dns_msg_next_question();
    print("next=", n, " name=", hydra_dns_msg_name(), " type=", hydra_dns_msg_rr_type());
}
