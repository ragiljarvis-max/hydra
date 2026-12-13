// HYDRA DNS wire-format codec, in Goose.
//
// Port of the framing layer from dnstt/dns/dns.go (Go). The DNS wire format is
// the layer both client and server must agree on byte for byte, so it is the
// safest place to start the engine rewrite and the easiest to verify against
// the Go original.
//
// Parity contract: for every message the Go implementation can build, the bytes
// produced here must be identical, name-compression pointers included.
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
const MAX_LABELS: i32 = 128;

// A label lives in a fixed 63-byte cell, so a parsed name is a fixed array with
// no heap. `count` says how many cells are in use.
struct Label { bytes: u8[63], len: i32 }

struct Name { labels: Label[128], count: i32 }

// Offsets of name suffixes already written, for compression pointers. A suffix
// is identified by (offset, encoded length); matching compares the encoded
// bytes at that offset against what is about to be written.
struct Writer {
    buf: u8[65535],
    pos: i32,
    offsets: i32[64],
    lens: i32[64],
    count: i32,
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
    w.buf[w.pos + 1] = (v & (255 as u16)) as u8;
    w.pos = w.pos + 2;
    return ERR_OK;
}

fn put_u32(w: Writer&, v: u32) -> i32 {
    if MAX_MESSAGE - w.pos < 4 {
        return ERR_BUFFER_FULL;
    }
    w.buf[w.pos] = (v >> 24) as u8;
    w.buf[w.pos + 1] = ((v >> 16) & (255 as u32)) as u8;
    w.buf[w.pos + 2] = ((v >> 8) & (255 as u32)) as u8;
    w.buf[w.pos + 3] = (v & (255 as u32)) as u8;
    w.pos = w.pos + 4;
    return ERR_OK;
}

fn lower(c: u8) -> u8 {
    if c >= (65 as u8) && c <= (90 as u8) {
        return c + 32;
    }
    return c;
}

// Encoded length of the name starting at `off`, not counting the final zero.
fn suffix_len(w: const Writer&, off: i32) -> i32 {
    var i = off;
    while i < w.pos {
        let n = (w.buf[i] & (63 as u8)) as i32;
        if n == 0 {
            return i - off;
        }
        i = i + n + 1;
    }
    return w.pos - off;
}

// Does the name at `off` in the buffer equal the dotted label sequence
// `name[from..to)`? Case-insensitive, as RFC 1035 requires.
fn matches(w: const Writer&, off: i32, name: const u8[:], from: i32, to: i32) -> bool {
    var b = off;
    var s = from;
    while true {
        if b >= w.pos || s > to {
            return false;
        }
        let n = (w.buf[b] & (63 as u8)) as i32;
        if n == 0 {
            // Buffer name ended; equal only if the source did too.
            return s == to;
        }
        b = b + 1;
        // Compare this label with the source up to the next dot.
        var k = 0;
        while k < n {
            if s + k >= to {
                return false;
            }
            let c = name[s + k];
            if c == (46 as u8) {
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
            // Source name ended: the buffer must end here too.
            return b < w.pos && (w.buf[b] & (63 as u8)) == 0;
        }
        if s > to || name[s] != (46 as u8) {
            return false;
        }
        s = s + 1;
    }
    return false;
}

fn remember(w: Writer&, off: i32) {
    if w.count >= 64 || off > 0x3fff {
        return;
    }
    w.offsets[w.count] = off;
    w.lens[w.count] = suffix_len(w, off);
    w.count = w.count + 1;
}

// Writes a dotted name with compression pointers. Returns ERR_OK or a negative
// error code.
fn write_name(w: Writer&, name: const u8[:]) -> i32 {
    var end: i32 = name.len as i32;
    if end > 0 && name[end - 1] == (46 as u8) {
        end = end - 1;
    }
    if end == 0 {
        return put_u8(w, 0);
    }

    var from: i32 = 0;
    while from <= end {
        var i = from;
        while i < end && name[i] != (46 as u8) {
            i = i + 1;
        }
        let n = i - from;
        if n == 0 {
            return -ERR_ZERO_LENGTH_LABEL;
        }
        if n > MAX_LABEL {
            return -ERR_LABEL_TOO_LONG;
        }

        // Is this whole remaining suffix already in the message?
        var found = -1;
        var c = 0;
        while c < w.count {
            if w.lens[c] >= 0 && matches(w, w.offsets[c], name, from, end) {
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
            return ERR_OK;
        }

        // Not cached: encode verbatim, then remember this suffix's offset.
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
            break;
        }
        from = i + 1;
    }

    let rc = put_u8(w, 0);
    if rc != ERR_OK {
        return -rc;
    }
    return ERR_OK;
}

fn main() {
    var w: Writer = Writer { [0; 65535], 0, [0; 64], [0; 64], 0 };
    writer_reset(w);
    let rc = write_name(w, "example.com");
    print("rc=", rc, " bytes=", w.pos);
    var k = 0;
    while k < w.pos {
        print(" ", w.buf[k]);
        k = k + 1;
    }
}
