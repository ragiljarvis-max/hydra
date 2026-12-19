// HYDRA DNSTT client framing, in Goose.
//
// Port of the client-side framing layer in dnstt/dnstt-client/lib/dns.go:
// send() turns one payload packet into a DNS query (clientID + length/padding
// prefix + payload -> base32 lowercase -> 63-char labels -> + domain -> TXT
// query with EDNS0), dnsResponsePayload() pulls the TXT answer payload out of
// a DNS response, and nextPacket() splits that payload stream into
// length-prefixed packets.
//
// The Go implementation is the reference. Parity contract: for every vector in
// the Go golden test, the bytes here are identical. scripts/parity_client.sh
// runs both sides and diffs them.
//
// This file depends on hydra_dns.goose (whole-program language: concatenate
// both modules into one .goose file before compiling; script does it).
//
// License: AGPL-3.0 (inherited from upstream SlipNet/dnstt).

const CL_CLIENT_ID_LEN: i32 = 8;
const CL_LEN_PREFIX_BASE: i32 = 224;
const CL_POLL_PADDING: i32 = 8;
const CL_DATA_PADDING: i32 = 0;
const CL_MAX_PAYLOAD: i32 = 224;
const CL_LABEL_CHUNK: i32 = 63;
const CL_EDNS_DEFAULT: u16 = 4096;

const CL_ERR_BAD_CID: i32 = -1;
const CL_ERR_TOO_LONG: i32 = -2;
const CL_ERR_SHORT_PAD: i32 = -3;
const CL_ERR_BAD_NAME: i32 = -4;
const CL_ERR_NOT_RESPONSE: i32 = -5;
const CL_ERR_RCODE: i32 = -6;
const CL_ERR_ANSWER_COUNT: i32 = -7;
const CL_ERR_PACKET: i32 = -8;
const CL_ERR_NO_SUFFIX: i32 = -9;
const CL_ERR_NOT_TXT: i32 = -10;
const CL_ERR_TXT: i32 = -11;

var cl_decoded: u8[>..];
var cl_b32: u8[>..];
var cl_name: u8[>..];
var cl_query: u8[>..];
var cl_resp_payload: u8[>..];
var cl_packet: u8[>..];
var cl_status: i32 = 0;
var cl_cursor: i32 = -1;

fn cl_lower(c: u8) -> u8 {
    if c >= 65 && c <= 90 {
        return c + 32;
    }
    return c;
}

// RFC 4648 base32 alphabet, lowercased (Go: base32.StdEncoding with no padding,
// then bytes.ToLower).
fn cl_b32_digit(v: u8) -> u8 {
    if v < 26 {
        return 97 + v;
    }
    return 50 + (v - 26);
}

fn cl_b32_encode(data: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    let n = data.len as i32;
    var i: i32 = 0;
    while i + 5 <= n {
        var acc: u64 = 0;
        var k: i32 = 0;
        while k < 5 {
            acc = (acc << (8 as u64)) | (data[i + k] as u64);
            k = k + 1;
        }
        var c: i32 = 0;
        while c < 8 {
            let sh: u64 = (35 - 5 * c) as u64;
            let v = ((acc >> sh) & (31 as u64)) as u8;
            out.push(cl_b32_digit(v));
            c = c + 1;
        }
        i = i + 5;
    }
    let rem = n - i;
    if rem > 0 {
        var acc2: u64 = 0;
        var k2: i32 = 0;
        while k2 < rem {
            acc2 = (acc2 << (8 as u64)) | (data[i + k2] as u64);
            k2 = k2 + 1;
        }
        acc2 = acc2 << ((40 - rem * 8) as u64);
        let chars = (rem * 8 + 4) / 5;
        var c2: i32 = 0;
        while c2 < chars {
            let sh2: u64 = (35 - 5 * c2) as u64;
            let v2 = ((acc2 >> sh2) & (31 as u64)) as u8;
            out.push(cl_b32_digit(v2));
            c2 = c2 + 1;
        }
    }
    return out.len as i32;
}

// Case-insensitive label-suffix test on dotted names (Go: Name.TrimSuffix).
fn cl_name_has_suffix(name: const u8[:], suffix: const u8[:]) -> bool {
    var slen = suffix.len as i32;
    if slen > 0 && suffix[slen - 1] == 46 {
        slen = slen - 1;
    }
    if slen == 0 {
        return true;
    }
    var si: i32 = slen;
    var ni: i32 = name.len as i32;
    while si > 0 {
        if ni <= 0 {
            return false;
        }
        var ss: i32 = si;
        while ss > 0 && suffix[ss - 1] != 46 {
            ss = ss - 1;
        }
        var ns: i32 = ni;
        while ns > 0 && name[ns - 1] != 46 {
            ns = ns - 1;
        }
        let sl = si - ss;
        let nl = ni - ns;
        if sl != nl {
            return false;
        }
        var k: i32 = 0;
        while k < sl {
            if cl_lower(name[ns + k]) != cl_lower(suffix[ss + k]) {
                return false;
            }
            k = k + 1;
        }
        if ss > 0 {
            si = ss - 1;
        } else {
            si = 0;
        }
        if ns > 0 {
            ni = ns - 1;
        } else {
            ni = 0;
        }
    }
    if ni == 0 {
        return true;
    }
    return name[ni] == 46;
}

// Builds one DNS query carrying `payload` for `domain`, exactly as Go send().
// cid must be 8 bytes (turbotunnel.ClientID). pad supplies the random padding
// bytes (8 needed for an empty poll packet, 0 for a data packet); the caller
// owns randomness so this function is deterministic and testable.
fn cl_query_into(cid: const u8[:], payload: const u8[:], domain: const u8[:],
                 edns_size: u16, id: u16, padding: const u8[:],
                 out: u8[>..]&) -> i32 {
    out.clear();
    if cid.len as i32 != CL_CLIENT_ID_LEN {
        return CL_ERR_BAD_CID;
    }
    let plen = payload.len as i32;
    if plen >= CL_MAX_PAYLOAD {
        return CL_ERR_TOO_LONG;
    }
    var n: i32 = CL_DATA_PADDING;
    if plen == 0 {
        n = CL_POLL_PADDING;
    }
    if padding.len as i32 < n {
        return CL_ERR_SHORT_PAD;
    }

    // 1. ClientID, 2. length/padding prefix, 3. payload.
    cl_decoded.clear();
    var i: i32 = 0;
    while i < CL_CLIENT_ID_LEN {
        cl_decoded.push(cid[i]);
        i = i + 1;
    }
    cl_decoded.push((CL_LEN_PREFIX_BASE + n) as u8);
    i = 0;
    while i < n {
        cl_decoded.push(padding[i]);
        i = i + 1;
    }
    if plen > 0 {
        cl_decoded.push(plen as u8);
        i = 0;
        while i < plen {
            cl_decoded.push(payload[i]);
            i = i + 1;
        }
    }

    // Base32, lower case, no padding.
    cl_b32_encode(cl_decoded, cl_b32);

    // Labels of at most 63 octets, then the tunnel domain.
    cl_name.clear();
    var pos: i32 = 0;
    let elen = cl_b32.len as i32;
    var first = true;
    while pos < elen {
        var take: i32 = elen - pos;
        if take > CL_LABEL_CHUNK {
            take = CL_LABEL_CHUNK;
        }
        if !first {
            cl_name.push(46);
        }
        first = false;
        var k: i32 = 0;
        while k < take {
            cl_name.push(cl_b32[pos + k]);
            k = k + 1;
        }
        pos = pos + take;
    }
    var slen = domain.len as i32;
    if slen > 0 && domain[slen - 1] == 46 {
        slen = slen - 1;
    }
    if slen > 0 {
        if !first {
            cl_name.push(46);
        }
        first = false;
        var d: i32 = 0;
        while d < slen {
            cl_name.push(domain[d]);
            d = d + 1;
        }
    }
    if check_name_impl(cl_name) != 0 {
        return CL_ERR_BAD_NAME;
    }

    var eds: u16 = edns_size;
    if eds == 0 {
        eds = CL_EDNS_DEFAULT;
    }
    let qlen = build_query_into(id, cl_name, RRTYPE_TXT, eds, out);
    if qlen < 0 {
        return CL_ERR_BAD_NAME;
    }
    return 0;
}

// Go dnsResponsePayload: QR=1, RCODE=0, exactly one answer, answer name is a
// subdomain of domain, answer is TXT, and its RDATA decodes as TXT-DATA.
fn cl_response_payload_into(resp: const u8[:], domain: const u8[:],
                            out: u8[>..]&) -> i32 {
    out.clear();
    if resp.len as i32 < 12 {
        return CL_ERR_PACKET;
    }
    let flags = rd_u16(resp, 2);
    if flags < 0 {
        return CL_ERR_PACKET;
    }
    if (flags & 0x8000) != 0x8000 {
        return CL_ERR_NOT_RESPONSE;
    }
    if (flags & 0x000f) != 0 {
        return CL_ERR_RCODE;
    }
    let qd = rd_u16(resp, 4);
    let an = rd_u16(resp, 6);
    if qd < 0 || an < 0 {
        return CL_ERR_PACKET;
    }
    if an != 1 {
        return CL_ERR_ANSWER_COUNT;
    }
    var off: i32 = 12;
    var qi: i32 = 0;
    while qi < qd {
        off = skip_name(resp, off);
        if off < 0 {
            return CL_ERR_PACKET;
        }
        off = off + 4;
        qi = qi + 1;
    }
    let name_off = off;
    off = skip_name(resp, off);
    if off < 0 {
        return CL_ERR_PACKET;
    }
    let rrtype = rd_u16(resp, off);
    let rdlen = rd_u16(resp, off + 8);
    if rrtype < 0 || rdlen < 0 {
        return CL_ERR_PACKET;
    }
    let data_off = off + 10;
    let end = data_off + (rdlen as i32);
    if end > resp.len as i32 {
        return CL_ERR_PACKET;
    }

    cl_name.clear();
    if read_name_into(resp, name_off, cl_name) < 0 {
        return CL_ERR_PACKET;
    }
    if !cl_name_has_suffix(cl_name, domain) {
        return CL_ERR_NO_SUFFIX;
    }
    let txt_type: i32 = RRTYPE_TXT as i32;
    if rrtype != txt_type {
        return CL_ERR_NOT_TXT;
    }

    // DecodeRDataTXT: one or more <character-string>s.
    var p = data_off;
    if p >= end {
        return CL_ERR_TXT;
    }
    while p < end {
        let n = rd_u8(resp, p);
        if n < 0 {
            return CL_ERR_TXT;
        }
        p = p + 1;
        if p + (n as i32) > end {
            return CL_ERR_TXT;
        }
        var k: i32 = 0;
        while k < (n as i32) {
            out.push(resp[p + k]);
            k = k + 1;
        }
        p = p + (n as i32);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Host API (same shape as hydra_dns.goose): module-level buffers, returned as
// slices the C/JNI caller must copy before the next call.
// ---------------------------------------------------------------------------

export fn hydra_dnstt_build_query(cid: const u8[:], payload: const u8[:],
                                  domain: const u8[:], edns_size: u16, id: u16,
                                  padding: const u8[:]) -> const u8[:] {
    let rc = cl_query_into(cid, payload, domain, edns_size, id, padding, cl_query);
    cl_status = rc;
    if rc < 0 {
        return "";
    }
    return cl_query[..];
}

export fn hydra_dnstt_response_payload(resp: const u8[:],
                                       domain: const u8[:]) -> const u8[:] {
    let rc = cl_response_payload_into(resp, domain, cl_resp_payload);
    cl_status = rc;
    if rc < 0 {
        return "";
    }
    return cl_resp_payload[..];
}

// Reads the length-prefixed packet at `off` from a response payload stream.
// Returns the packet bytes, or "" on truncation. The next offset is available
// through hydra_dnstt_cursor() (-1 after an error, matching nextPacket's
// io.ErrUnexpectedEOF break).
export fn hydra_dnstt_next_packet(stream: const u8[:], off: i32) -> const u8[:] {
    cl_packet.clear();
    cl_cursor = -1;
    let len = stream.len as i32;
    if off < 0 || off + 2 > len {
        cl_status = CL_ERR_PACKET;
        return "";
    }
    let n = ((stream[off] as i32) << 8) | (stream[off + 1] as i32);
    if off + 2 + n > len {
        cl_status = CL_ERR_PACKET;
        return "";
    }
    var i: i32 = 0;
    while i < n {
        cl_packet.push(stream[off + 2 + i]);
        i = i + 1;
    }
    cl_cursor = off + 2 + n;
    cl_status = 0;
    return cl_packet[..];
}

export fn hydra_dnstt_status() -> i32 {
    return cl_status;
}

export fn hydra_dnstt_cursor() -> i32 {
    return cl_cursor;
}

fn main() {
    let cid = "CLIENTID";
    let payload = "supercalifragilisticexpialidocious";
    let q = hydra_dnstt_build_query(cid, payload, "t.example.com", 0, 0x1234, "");
    print("data query len=", q.len as i32, " status=", hydra_dnstt_status());
    let p = hydra_dnstt_build_query(cid, "", "example.com", 1232, 0xabcd, "PADPADPA");
    print("poll query len=", p.len as i32, " status=", hydra_dnstt_status());
}
