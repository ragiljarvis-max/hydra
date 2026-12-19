// HYDRA DNSTT client selection/utility logic, in Goose.
//
// Port of two remaining pure-logic pieces of dnstt/dnstt-client/lib:
//   - weightedlist.go: parseWeightedList() and sampleWeighted()
//   - client.go: dnsNameCapacity()
//
// Go is the reference. scripts/parity_select.sh runs the Go vectors and diffs
// them against this module byte-for-byte.
//
// License: AGPL-3.0 (inherited from upstream SlipNet/dnstt).

const WL_KIND_EOF: i32 = 0;
const WL_KIND_COMMA: i32 = 1;
const WL_KIND_ASTERISK: i32 = 2;
const WL_KIND_TEXT: i32 = 3;
const WL_KIND_ERROR: i32 = 4;

const WL_STATE_BEGIN: i32 = 0;
const WL_STATE_LABEL: i32 = 1;
const WL_STATE_END: i32 = 2;
const WL_STATE_DONE: i32 = 3;
const WL_STATE_UNEXPECTED: i32 = 4;

const WL_MAX_ENTRIES: i32 = 64;
const WL_LABEL_AREA: i32 = 4096;

var wl_weights: u32[64];
var wl_label_off: i32[64];
var wl_label_len: i32[64];
var wl_label_area: u8[4096];
var wl_label_used: i32 = 0;
var wl_count: i32 = 0;
var wl_tok_bytes: u8[>..];
var wl_tok_kind: i32 = 0;
var wl_weight_tmp: u8[>..];
var wl_label_tmp: u8[>..];

// Does not touch wl_tok_bytes: used to peek at the token after a TEXT token.
fn wl_peek_kind(s: const u8[:], pos: i32) -> i32 {
    let n = s.len as i32;
    var i = pos;
    if i >= n {
        return WL_KIND_EOF;
    }
    if s[i] == 44 {
        return WL_KIND_COMMA;
    }
    if s[i] == 42 {
        return WL_KIND_ASTERISK;
    }
    while i < n && s[i] != 44 && s[i] != 42 {
        if s[i] == 92 {
            i = i + 1;
            if i >= n {
                return WL_KIND_ERROR;
            }
        }
        i = i + 1;
    }
    return WL_KIND_TEXT;
}

// Go nextToken(): backslash escapes the next byte; ',' and '*' delimit.
fn wl_next(s: const u8[:], pos: i32&) -> i32 {
    wl_tok_bytes.clear();
    let n = s.len as i32;
    var i: i32 = pos;
    if i >= n {
        wl_tok_kind = WL_KIND_EOF;
        pos = i;
        return WL_KIND_EOF;
    }
    if s[i] == 44 {
        wl_tok_kind = WL_KIND_COMMA;
        pos = i + 1;
        return WL_KIND_COMMA;
    }
    if s[i] == 42 {
        wl_tok_kind = WL_KIND_ASTERISK;
        pos = i + 1;
        return WL_KIND_ASTERISK;
    }
    while i < n && s[i] != 44 && s[i] != 42 {
        if s[i] == 92 {
            i = i + 1;
            if i >= n {
                wl_tok_kind = WL_KIND_ERROR;
                pos = i;
                return WL_KIND_ERROR;
            }
        }
        wl_tok_bytes.push(s[i]);
        i = i + 1;
    }
    pos = i;
    wl_tok_kind = WL_KIND_TEXT;
    return WL_KIND_TEXT;
}

fn wl_copy(src: const u8[:], dst: u8[>..]&) {
    dst.clear();
    var i: i32 = 0;
    while i < src.len as i32 {
        dst.push(src[i]);
        i = i + 1;
    }
}

// strconv.ParseUint(text, 10, 32); returns -1 on error.
fn wl_parse_u32(text: const u8[:]) -> i64 {
    if text.len as i32 == 0 {
        return -1;
    }
    var acc: u64 = 0;
    var i: i32 = 0;
    while i < text.len as i32 {
        let c = text[i];
        if c < 48 || c > 57 {
            return -1;
        }
        acc = acc * (10 as u64) + ((c - 48) as u64);
        if acc > (4294967295 as u64) {
            return -1;
        }
        i = i + 1;
    }
    return acc as i64;
}

fn wl_emit(weight: u32) -> i32 {
    if wl_count >= WL_MAX_ENTRIES {
        return -1;
    }
    let llen = wl_label_tmp.len as i32;
    if wl_label_used + llen > WL_LABEL_AREA {
        return -1;
    }
    wl_weights[wl_count] = weight;
    wl_label_off[wl_count] = wl_label_used;
    wl_label_len[wl_count] = llen;
    var i: i32 = 0;
    while i < llen {
        wl_label_area[wl_label_used + i] = wl_label_tmp[i];
        i = i + 1;
    }
    wl_label_used = wl_label_used + llen;
    wl_count = wl_count + 1;
    return 0;
}

// parseWeightedList(): list ::= entry ("," entry)*, entry ::= (weight "*")? label
fn wl_parse(spec: const u8[:]) -> i32 {
    wl_count = 0;
    wl_label_used = 0;
    var pos: i32 = 0;
    var state: i32 = WL_STATE_BEGIN;
    while state != WL_STATE_DONE {
        if state == WL_STATE_BEGIN {
            let tkind = wl_next(spec, pos);
            if tkind == WL_KIND_TEXT {
                let pk = wl_peek_kind(spec, pos);
                if pk == WL_KIND_ASTERISK {
                    wl_copy(wl_tok_bytes, wl_weight_tmp);
                    let ignored = wl_next(spec, pos);  // consume '*'
                    state = WL_STATE_LABEL;
                } else {
                    wl_weight_tmp.clear();
                    wl_weight_tmp.push(49);  // '1'
                    wl_copy(wl_tok_bytes, wl_label_tmp);
                    state = WL_STATE_END;
                }
            } else {
                state = WL_STATE_UNEXPECTED;
            }
        } else if state == WL_STATE_LABEL {
            let tkind2 = wl_next(spec, pos);
            if tkind2 == WL_KIND_TEXT {
                wl_copy(wl_tok_bytes, wl_label_tmp);
                state = WL_STATE_END;
            } else {
                state = WL_STATE_UNEXPECTED;
            }
        } else if state == WL_STATE_END {
            let w = wl_parse_u32(wl_weight_tmp);
            if w < 0 {
                return -1;
            }
            if wl_emit(w as u32) < 0 {
                return -1;
            }
            let tkind3 = wl_next(spec, pos);
            if tkind3 == WL_KIND_EOF {
                state = WL_STATE_DONE;
            } else if tkind3 == WL_KIND_COMMA {
                state = WL_STATE_BEGIN;
            } else {
                state = WL_STATE_UNEXPECTED;
            }
        } else {
            return -1;
        }
    }
    return 0;
}

// cryptoSource.Int63(): 8 bytes big-endian, high bit cleared.
fn wl_next63(rand_bytes: const u8[:], pos: i32&) -> i64 {
    var i: i32 = pos;
    if i + 8 > rand_bytes.len as i32 {
        return -1;
    }
    var v: u64 = 0;
    var k: i32 = 0;
    while k < 8 {
        v = (v << (8 as u64)) | (rand_bytes[i + k] as u64);
        k = k + 1;
    }
    v = v & (0x7fffffffffffffff as u64);
    pos = i + 8;
    return v as i64;
}

// ---------------------------------------------------------------------------
// Host API
// ---------------------------------------------------------------------------

// Parses "2*apple,orange,10*cookie" into module storage. Returns 0 or -1.
export fn hydra_dnstt_wl_parse(spec: const u8[:]) -> i32 {
    return wl_parse(spec);
}

export fn hydra_dnstt_wl_count() -> i32 {
    return wl_count;
}

export fn hydra_dnstt_wl_weight(i: i32) -> i64 {
    if i < 0 || i >= wl_count {
        return -1;
    }
    return wl_weights[i] as i64;
}

export fn hydra_dnstt_wl_label(i: i32) -> const u8[:] {
    if i < 0 || i >= wl_count {
        return "";
    }
    let a = wl_label_off[i];
    let b = a + wl_label_len[i];
    return wl_label_area[a..b];
}

// dnsNameCapacity(): usable payload bytes left after the tunnel domain,
// base32 expansion and label overhead.
export fn hydra_dnstt_name_capacity(domain: const u8[:]) -> i32 {
    var end = domain.len as i32;
    if end > 0 && domain[end - 1] == 46 {
        end = end - 1;
    }
    var cap: i32 = 254;
    if end > 0 {
        var from: i32 = 0;
        while from <= end {
            var i: i32 = from;
            while i < end && domain[i] != 46 {
                i = i + 1;
            }
            cap = cap - (i - from + 1);
            if i >= end {
                break;
            }
            from = i + 1;
        }
    }
    cap = (cap * 63) / 64;
    cap = (cap * 5) / 8;
    return cap;
}

// sampleWeighted() with the RNG bytes supplied by the caller (same stream
// cryptoSource.Int63 would consume, 8 bytes big-endian per draw). Returns the
// selected index, or -1 where Go panics (zero/overflow total or RNG failure).
export fn hydra_dnstt_weighted_sample(weights: const u32[:],
                                      rand_bytes: const u8[:]) -> i32 {
    var sum: u64 = 0;
    var i: i32 = 0;
    let n = weights.len as i32;
    while i < n {
        let w = weights[i] as u64;
        sum = sum + w;
        if sum < w {
            return -1;
        }
        i = i + 1;
    }
    if sum == 0 {
        return -1;
    }
    let two63: u64 = 0x8000000000000000 as u64;
    let max_v: u64 = (0x7fffffffffffffff as u64) - (two63 % sum);
    var pos: i32 = 0;
    var v: i64 = -1;
    while true {
        v = wl_next63(rand_bytes, pos);
        if v < 0 {
            return -1;
        }
        if (v as u64) <= max_v {
            break;
        }
    }
    var r: u64 = (v as u64) % sum;
    i = 0;
    while i < n {
        let w2 = weights[i] as u64;
        if r < w2 {
            return i;
        }
        r = r - w2;
        i = i + 1;
    }
    return -1;
}

fn main() {
    let rc = hydra_dnstt_wl_parse("3*Firefox,2*Chrome,1*iOS");
    print("parse rc=", rc, " count=", hydra_dnstt_wl_count(),
          " cap=", hydra_dnstt_name_capacity("t.example.com"));
    if rc == 0 {
        print("first=", hydra_dnstt_wl_label(0), " w=", hydra_dnstt_wl_weight(0));
    }
}
