// HYDRA DNS wire-format codec, in Goose — host API.
//
// Port of the framing layer from dnstt/dns/dns.go (Go), the layer both client
// and server must agree on byte for byte.
//
// Parity contract: for every message the Go implementation builds, the bytes
// here are identical, name-compression pointers included. test/wire_parity_test
// holds the golden vectors and runs both implementations.
//
// License: AGPL-3.0 (inherited from upstream SlipNet/dnstt).

const ERR_OK: i32 = 0;
const ERR_ZERO_LENGTH_LABEL: i32 = 1;
const ERR_LABEL_TOO_LONG: i32 = 2;
const ERR_NAME_TOO_LONG: i32 = 3;
const ERR_RESERVED_LABEL_TYPE: i32 = 4;
const ERR_TOO_MANY_POINTERS: i32 = 5;
const ERR_TRAILING_BYTES: i32 = 6;
const ERR_INTEGER_OVERFLOW: i32 = 7;
const ERR_TRUNCATED: i32 = 8;
const ERR_BUFFER_FULL: i32 = 9;

const MAX_LABEL: i32 = 63;
const MAX_NAME: i32 = 255;
const MAX_MESSAGE: i32 = 65535;
const POINTER_LIMIT: i32 = 10;
const MAX_RR: i32 = 64;

// Record types and classes: RFC 1035 §3.2.2, §3.2.4, RFC 6891 §6.1.1.
const RRTYPE_A: u16 = 1;
const RRTYPE_AAAA: u16 = 28;
const RRTYPE_TXT: u16 = 16;
const RRTYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;

const RCODE_NOERROR: u16 = 0;
const RCODE_FORMERROR: u16 = 1;
const RCODE_SERVFAIL: u16 = 2;
const RCODE_NXDOMAIN: u16 = 3;
const RCODE_NOTIMPL: u16 = 4;
const RCODE_REFUSED: u16 = 5;

// DNS header flag bits: RFC 1035 §4.1.1.
const FLAG_QR: u16 = 0x8000;
const FLAG_AA: u16 = 0x0400;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;

// A label in a fixed 63-byte cell, so a parsed name needs no heap.
struct Label { bytes: u8[80], len: i32 }

struct Name { labels: Label[MAX_RR * 2], count: i32 }

// Offsets of name suffixes already written, for compression pointers. A suffix
// is identified by (offset, encoded length); matching compares the encoded
// bytes at that offset against what is about to be written.
struct Writer {
    buf: u8[MAX_MESSAGE],
    pos: i32,
    offsets: i32[128],
    lens: i32[128],
    count: i32,
}

// One resource record, with its RDATA inline.
struct RR {
    name: Name,
    rrtype: u16,
    class: u16,
    ttl: u32,
    data: u8[512],
    data_len: i32,
}

struct Message {
    id: u16,
    flags: u16,
    qname: Name,
    qtype: u16,
    qclass: u16,
    // The most recent message written, so a caller can read the bytes back.
    wire: u8[MAX_MESSAGE],
    wire_len: i32,
    scratch: Writer,
}

fn writer_reset(w: Writer&) {
    w.pos = 0;
    w.count = 0;
}

fn put_u8(w: Writer&, v: u8) -> i32 {
    if w.pos >= MAX_MESSAGE {
        return ERR_BUFFER_FULL;
    }
    w.buf[w.pos] = v;
    w.pos = w.pos + 1;
    return ERR_OK;
}

fn put_u16(w: Writer&, v: u16) -> i32 {
    if MAX_MESSAGE - w.pos < 2 {
        return ERR_BUFFER_FULL;
    }
    w.buf[w.pos] = (v >> 8) as u8;
    w.buf[w.pos + 1] = (v & 255) as u8;
    w.pos = w.pos + 2;
    return ERR_OK;
}

fn put_u32(w: Writer&, v: u32) -> i32 {
    if MAX_MESSAGE - w.pos < 4 {
        return ERR_BUFFER_FULL;
    }
    w.buf[w.pos] = (v >> 24) as u8;
    w.buf[w.pos + 1] = ((v >> 16) & 255) as u8;
    w.buf[w.pos + 2] = ((v >> 8) & 255) as u8;
    w.buf[w.pos + 3] = (v & 255) as u8;
    w.pos = w.pos + 4;
    return ERR_OK;
}

fn lower(c: u8) -> u8 {
    if c >= 65 && c <= 90 {
        return c + 32;
    }
    return c;
}

// Encoded length of the name starting at `off`, not counting the final zero.
fn suffix_len(w: const Writer&, off: i32) -> i32 {
    var i: i32 = off;
    while i < w.pos {
        let n = (w.buf[i] & 63) as i32;
        if n == 0 {
            return i - off;
        }
        i = i + n + 1;
    }
    return w.pos - off;
}

// Does the name at `off` equal the dotted sequence `name[from..to)`?
// Case-insensitive, as RFC 1035 requires.
fn matches(w: const Writer&, off: i32, name: const u8[:], from: i32, to: i32) -> bool {
    var b = off;
    var s = from;
    while true {
        if b >= w.pos || s > to {
            return false;
        }
        let n = (w.buf[b] & 63) as i32;
        if n == 0 {
            return s == to;
        }
        b = b + 1;
        var k = 0;
        while k < n {
            if s + k >= to {
                return false;
            }
            let c = name[s + k];
            if c == 46 {
                return false;
            }
            if lower(c) != lower(w.buf[b + k]) {
                return false;
            }
            k = k + 1;
        }
        b = b + n;
        s = s + n;
        if s == to {
            return b < w.pos && (w.buf[b] & 63) == 0;
        }
        if name[s] != 46 {
            return false;
        }
        s = s + 1;
    }
    return false;
}

fn remember(w: Writer&, off: i32) {
    if w.count >= 128 || off > 0x3fff {
        return;
    }
    w.offsets[w.count] = off;
    w.lens[w.count] = suffix_len(w, off);
    w.count = w.count + 1;
}

// Writes a dotted name with compression pointers. Returns ERR_OK or a negative
// error code, and sets the encoded length in `out_len`.
fn write_name(w: Writer&, name: const u8[:], out_len: i32&) -> i32 {
    var end: i32 = name.len as i32;
    if end > 0 && name[end - 1] == 46 {
        end = end - 1;
    }
    let start = w.pos;
    if end == 0 {
        let rc0 = put_u8(w, 0);
        out_len = w.pos - start;
        return rc0;
    }

    var from: i32 = 0;
    var done = false;
    while !done {
        var i = from;
        while i < end && name[i] != 46 {
            i = i + 1;
        }
        let n = i - from;
        if n == 0 {
            return -ERR_ZERO_LENGTH_LABEL;
        }
        if n > MAX_LABEL {
            return -ERR_LABEL_TOO_LONG;
        }

        var found = -1;
        var c = 0;
        while c < w.count {
            if matches(w, w.offsets[c], name, from, end) {
                found = w.offsets[c];
                break;
            }
            c = c + 1;
        }
        if found >= 0 {
            let rc = put_u16(w, (0xc000 as u16) | (found as u16));
            if rc != ERR_OK {
                return -rc;
            }
            out_len = w.pos - start;
            return ERR_OK;
        }

        let at = w.pos;
        let rc = put_u8(w, n as u8);
        if rc != ERR_OK {
            return -rc;
        }
        var k = 0;
        while k < n {
            let rc2 = put_u8(w, name[from + k]);
            if rc2 != ERR_OK {
                return -rc2;
            }
            k = k + 1;
        }
        remember(w, at);

        if i >= end {
            done = true;
        } else {
            from = i + 1;
        }
    }

    let rc = put_u8(w, 0);
    if rc != ERR_OK {
        return -rc;
    }
    out_len = w.pos - start;
    return ERR_OK;
}

// Validates a dotted name against the RFC 1035 limits. Returns ERR_OK or a
// positive error code.
fn check_name_impl(name: const u8[:]) -> i32 {
    var end: i32 = name.len as i32;
    if end > 0 && name[end - 1] == 46 {
        end = end - 1;
    }
    if end == 0 {
        return ERR_OK;
    }
    var total: i32 = 0;
    var from: i32 = 0;
    while from <= end {
        var i = from;
        while i < end && name[i] != 46 {
            i = i + 1;
        }
        let n = i - from;
        if n == 0 {
            return ERR_ZERO_LENGTH_LABEL;
        }
        if n > MAX_LABEL {
            return ERR_LABEL_TOO_LONG;
        }
        total = total + n + 1;
        if i >= end {
            break;
        }
        from = i + 1;
    }
    if total + 1 > MAX_NAME {
        return ERR_NAME_TOO_LONG;
    }
    return ERR_OK;
}

export fn hydra_dns_check_name(name: const u8[:]) -> i32 {
    return check_name_impl(name);
}

// Writes `n` bytes from `src` at `dst[off..]`. Returns ERR_OK or ERR_BUFFER_FULL.
fn store(dst: u8[>..]&, off: i32, src: const u8[:], n: i32) -> i32 {
    if off + n > dst.len as i32 {
        return ERR_BUFFER_FULL;
    }
    var k = 0;
    while k < n {
        dst[off + k] = src[k];
        k = k + 1;
    }
    return ERR_OK;
}

// Encodes a dotted name to DNS wire format with no compression (a lone name has
// nothing to compress against). Appends to `out`.
// Returns the encoded length, or a negative error code.
fn encode_name_into(name: const u8[:], out: u8[>..]&) -> i32 {
    let rc = check_name_impl(name);
    if rc != ERR_OK {
        return -rc;
    }
    var end: i32 = name.len as i32;
    if end > 0 && name[end - 1] == 46 {
        end = end - 1;
    }
    var pos: i32 = 0;
    if end == 0 {
        out.push(0);
        return 1;
    }
    var from: i32 = 0;
    var done = false;
    while !done {
        var i = from;
        while i < end && name[i] != 46 {
            i = i + 1;
        }
        let n = i - from;
        out.push(n as u8);
        pos = pos + 1;
        var k = 0;
        while k < n {
            out.push(name[from + k]);
            pos = pos + 1;
            k = k + 1;
        }
        if i >= end {
            done = true;
        } else {
            from = i + 1;
        }
    }
    out.push(0);
    pos = pos + 1;
    return pos;
}

// Encodes a full query: header, one question, plus the OPT pseudo-record when
// `edns_size` is non-zero (RFC 6891). Returns the message length, or a
// negative error code.
fn build_query_into(id: u16, name: const u8[:], rrtype: u16,
                    edns_size: u16, out: u8[>..]&) -> i32 {
    let rc = check_name_impl(name);
    if rc != ERR_OK {
        return -rc;
    }
    // Header: RD set, one question, AR = 0 or 1.
    out.push((id >> 8) as u8);
    out.push((id & 255) as u8);
    out.push((FLAG_RD >> 8) as u8);
    out.push((FLAG_RD & 255) as u8);
    out.push(0);
    out.push(1);
    out.push(0);
    out.push(0);
    out.push(0);
    out.push(0);
    out.push(0);
    out.push(if edns_size != 0 { 1 } else { 0 });

    let name_len = encode_name_into(name, out);
    if name_len < 0 {
        return name_len;
    }

    out.push((rrtype >> 8) as u8);
    out.push((rrtype & 255) as u8);
    out.push((CLASS_IN >> 8) as u8);
    out.push((CLASS_IN & 255) as u8);

    if edns_size != 0 {
        out.push(0);
        out.push((RRTYPE_OPT >> 8) as u8);
        out.push((RRTYPE_OPT & 255) as u8);
        out.push((edns_size >> 8) as u8);
        out.push((edns_size & 255) as u8);
        var z = 0;
        while z < 6 {
            out.push(0);
            z = z + 1;
        }
    }
    return out.len as i32;
}

// Reads a 16-bit big-endian field at `off`, or -1 when out of range.
fn rd_u16(b: const u8[:], off: i32) -> i32 {
    if off < 0 || off + 2 > b.len as i32 {
        return -1;
    }
    return (((b[off] as i32) << 8) | (b[off + 1] as i32));
}

fn rd_u8(b: const u8[:], off: i32) -> i32 {
    if off < 0 || off >= b.len as i32 {
        return -1;
    }
    return b[off] as i32;
}

// Extracts the transaction ID of a message, or -1 if it is too short.
export fn hydra_dns_msg_id(msg: const u8[:]) -> i32 {
    let v = rd_u16(msg, 0);
    if v < 0 {
        return -1;
    }
    return v as i32;
}

// Extracts the flags field, or -1 if the message is too short.
export fn hydra_dns_msg_flags(msg: const u8[:]) -> i32 {
    let v = rd_u16(msg, 2);
    if v < 0 {
        return -1;
    }
    return v as i32;
}

// Extracts the RCODE from the flags field, or -1 if the message is too short.
export fn hydra_dns_msg_rcode(msg: const u8[:]) -> i32 {
    let v = rd_u16(msg, 2);
    if v < 0 {
        return -1;
    }
    return (v & 0xf) as i32;
}

// Skips over a name at `off`, following compression pointers, and returns the
// offset just past the name as it appeared at `off` (not past the pointer
// target). Returns -1 on a malformed name.
fn skip_name(msg: const u8[:], off: i32) -> i32 {
    var i: i32 = off;
    var pointers: i32 = 0;
    var after: i32 = -1;
    let len = msg.len as i32;
    while true {
        let b = rd_u8(msg, i);
        if b < 0 {
            return -1;
        }
        let tag = (b as i32) & 0xc0;
        if tag == 0 {
            let n = (b as i32) & 0x3f;
            if n == 0 {
                if after < 0 {
                    return i + 1;
                }
                return after;
            }
            i = i + 1 + n;
            if i > len {
                return -1;
            }
            continue;
        }
        if tag == 0xc0 {
            let lo = rd_u8(msg, i + 1);
            if lo < 0 {
                return -1;
            }
            pointers = pointers + 1;
            if pointers > POINTER_LIMIT {
                return -1;
            }
            if after < 0 {
                after = i + 2;
            }
            let target = (((b as i32) & 0x3f) << 8) | (lo as i32);
            if target >= len {
                return -1;
            }
            i = target;
            continue;
        }
        // 0x40 and 0x80 are reserved label types.
        return -1;
    }
    return -1;
}

// Copies a name at `off` into `out` as dotted text (lowercase preserved).
// Returns the text length, or a negative error code.
fn read_name_into(msg: const u8[:], off: i32, out: u8[>..]&) -> i32 {
    out.clear();
    var i: i32 = off;
    var pointers: i32 = 0;
    var after: i32 = -1;
    let len = msg.len as i32;
    while true {
        let b = rd_u8(msg, i);
        if b < 0 {
            return -ERR_TRUNCATED;
        }
        let tag = (b as i32) & 0xc0;
        if tag == 0 {
            let n = (b as i32) & 0x3f;
            if n == 0 {
                return out.len as i32;
            }
            if out.len > 0 {
                out.push(46);
            }
            var k: i32 = 0;
            while k < n {
                let c = rd_u8(msg, i + 1 + k);
                if c < 0 {
                    return -ERR_TRUNCATED;
                }
                out.push(c as u8);
                k = k + 1;
            }
            i = i + 1 + n;
            if i > len {
                return -ERR_TRUNCATED;
            }
            continue;
        }
        if tag == 0xc0 {
            let lo = rd_u8(msg, i + 1);
            if lo < 0 {
                return -ERR_TRUNCATED;
            }
            pointers = pointers + 1;
            if pointers > POINTER_LIMIT {
                return -ERR_TOO_MANY_POINTERS;
            }
            if after < 0 {
                after = i + 2;
            }
            i = (((b as i32) & 0x3f) << 8) | (lo as i32);
            continue;
        }
        return -ERR_RESERVED_LABEL_TYPE;
    }
    return -ERR_TRUNCATED;
}

// Offset of the first TXT answer's RDATA, following the answer section.
// Returns the RDATA offset, or -1 when there is no TXT answer.
fn first_txt_rdata(msg: const u8[:]) -> i32 {
    let qd = rd_u16(msg, 4);
    let an = rd_u16(msg, 6);
    if qd < 0 || an < 0 {
        return -1;
    }
    var off: i32 = 12;
    var i: i32 = 0;
    while i < (qd as i32) {
        off = skip_name(msg, off);
        if off < 0 {
            return -1;
        }
        off = off + 4;
        i = i + 1;
    }
    var seen: i32 = 0;
    while seen < (an as i32) {
        off = skip_name(msg, off);
        if off < 0 {
            return -1;
        }
        let rrtype = rd_u16(msg, off);
        let rdlen = rd_u16(msg, off + 8);
        if rrtype < 0 || rdlen < 0 {
            return -1;
        }
        let data_off = off + 10;
        if rrtype == RRTYPE_TXT as i32 {
            return data_off;
        }
        off = data_off + rdlen;
        seen = seen + 1;
    }
    return -1;
}

// Concatenates every <character-string> of the first TXT answer into `out`
// (RFC 1035 §3.3.14). Returns the byte count, or a negative error code.
fn read_txt_into(msg: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    let data_off = first_txt_rdata(msg);
    if data_off < 0 {
        return -ERR_TRUNCATED;
    }
    // Find the record's RDATA length: the TXT record starts 10 bytes before
    // its RDATA, so re-read it from there.
    let rdlen = rd_u16(msg, data_off - 2);
    if rdlen < 0 {
        return -ERR_TRUNCATED;
    }
    let end = data_off + rdlen;
    var p = data_off;
    while p < end {
        let n = rd_u8(msg, p);
        if n < 0 {
            return -ERR_TRUNCATED;
        }
        p = p + 1;
        var k: i32 = 0;
        while k < n {
            let c = rd_u8(msg, p + k);
            if c < 0 {
                return -ERR_TRUNCATED;
            }
            out.push(c as u8);
            k = k + 1;
        }
        p = p + n;
    }
    return out.len as i32;
}

// Wraps bytes as TXT-DATA: one or more <character-string>s (RFC 1035 §3.3.14).
// Returns the byte count, or a negative error code.
fn encode_txt_into(data: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    var p: i32 = 0;
    let len = data.len as i32;
    while len - p > 255 {
        out.push(255);
        var k = 0;
        while k < 255 {
            out.push(data[p + k]);
            k = k + 1;
        }
        p = p + 255;
    }
    // Always write the final string, even when empty: "one or more".
    out.push((len - p) as u8);
    var k = 0;
    while k < len - p {
        out.push(data[p + k]);
        k = k + 1;
    }
    return out.len as i32;
}

// ---------------------------------------------------------------------------
// Host API. Goose has no heap, so results are built into module-level buffers
// and handed back as a slice; the C wrapper receives { pointer, length } and
// must copy before the next call. This is the shape the tutorial prescribes for
// export fn returning text.
// ---------------------------------------------------------------------------

var out_name: u8[>..];
var out_query: u8[>..];
var out_txt: u8[>..];

export fn hydra_dns_encode_name(name: const u8[:]) -> const u8[:] {
    out_name.clear();
    let rc = encode_name_into(name, out_name);
    if rc < 0 {
        return "";
    }
    return out_name[..];
}

export fn hydra_dns_build_query(id: u16, name: const u8[:], rrtype: u16,
                               edns_size: u16) -> const u8[:] {
    out_query.clear();
    let rc = build_query_into(id, name, rrtype, edns_size, out_query);
    if rc < 0 {
        return "";
    }
    return out_query[..];
}

export fn hydra_dns_parse_name(msg: const u8[:], off: i32) -> const u8[:] {
    out_name.clear();
    let rc = read_name_into(msg, off, out_name);
    if rc < 0 {
        return "";
    }
    return out_name[..];
}

export fn hydra_dns_parse_txt(msg: const u8[:]) -> const u8[:] {
    out_txt.clear();
    let rc = read_txt_into(msg, out_txt);
    if rc < 0 {
        return "";
    }
    return out_txt[..];
}

export fn hydra_dns_wrap_txt(data: const u8[:]) -> const u8[:] {
    out_txt.clear();
    let rc = encode_txt_into(data, out_txt);
    if rc < 0 {
        return "";
    }
    return out_txt[..];
}

fn main() {
    let n = hydra_dns_encode_name("example.com");
    print("name=", n);
    let q = hydra_dns_build_query(0x1234, "example.com", RRTYPE_TXT, 1232);
    print("query len=", q.len as i32, " id=", hydra_dns_msg_id(q));
    let back = hydra_dns_parse_name(q, 12);
    print("read=", back);
}
