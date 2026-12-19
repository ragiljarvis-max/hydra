// HYDRA turbotunnel queue layer, in Goose.
//
// Port of dnstt/turbotunnel/queuepacketconn.go + remotemap.go semantics used
// by the DNSTT client: per-peer outgoing queues (128 packets), one global
// incoming queue of 128 packets tagged with the source address, a one-slot
// stash per peer, drop-when-full behaviour, and LRU eviction of the oldest
// peer (Go: RemoteMap evicts the record with the oldest LastSeen; here a
// monotonic touch counter stands in for time.Now).
//
// Differences from Go, by design:
//   - peer address is an i64 id chosen by the host instead of net.Addr
//   - at most 4 peers tracked at once (client uses 1); Go MaxClients = 4096
//   - packet payload capped at TT_MAX_PACKET bytes (512); DNS MTU for DNSTT is
//     far below this. Longer packets return -1.
//   - no time-based expiry goroutine; eviction happens on capacity only.
//
// License: AGPL-3.0 (inherited from upstream SlipNet/dnstt).

const TT_MAX_REMOTES: i32 = 4;
const TT_QUEUE_SIZE: i32 = 128;
const TT_MAX_PACKET: i32 = 512;
const TT_OUT_SLOTS: i32 = TT_MAX_REMOTES * TT_QUEUE_SIZE;
const TT_OUT_BYTES: i32 = TT_OUT_SLOTS * TT_MAX_PACKET;
const TT_IN_BYTES: i32 = TT_QUEUE_SIZE * TT_MAX_PACKET;
const TT_STASH_BYTES: i32 = TT_MAX_REMOTES * TT_MAX_PACKET;

const TT_OK: i32 = 0;
const TT_EMPTY: i32 = 1;
const TT_ERR: i32 = -1;

// remote table
var tt_used: i32[4];
var tt_addr: i64[4];
var tt_touch: i64[4];
var tt_out_head: i32[4];
var tt_out_count: i32[4];
var tt_clock: i64 = 0;

// per-remote outgoing rings, flat arrays indexed remote*128 + slot
var tt_out_len: u16[512];
var tt_out_data: u8[TT_OUT_BYTES];

// one-slot stash per remote
var tt_stash_used: i32[4];
var tt_stash_len: u16[4];
var tt_stash_data: u8[TT_STASH_BYTES];

// global incoming queue (FIFO, tagged with source addr id)
var tt_in_len: u16[128];
var tt_in_addr: i64[128];
var tt_in_data: u8[TT_IN_BYTES];
var tt_in_head: i32 = 0;
var tt_in_count: i32 = 0;

var tt_status: i32 = 0;
var tt_last_addr: i64 = 0;
var tt_out_buf: u8[>..];

fn tt_init_remote(i: i32, addr: i64) {
    tt_used[i] = 1;
    tt_addr[i] = addr;
    tt_clock = tt_clock + 1;
    tt_touch[i] = tt_clock;
    tt_out_head[i] = 0;
    tt_out_count[i] = 0;
    tt_stash_used[i] = 0;
}

// Go remoteMapInner.Lookup: find or create; update LastSeen; evict oldest
// when at capacity.
fn tt_lookup(addr: i64) -> i32 {
    var i: i32 = 0;
    while i < TT_MAX_REMOTES {
        if tt_used[i] != 0 && tt_addr[i] == addr {
            tt_clock = tt_clock + 1;
            tt_touch[i] = tt_clock;
            return i;
        }
        i = i + 1;
    }
    i = 0;
    while i < TT_MAX_REMOTES {
        if tt_used[i] == 0 {
            tt_init_remote(i, addr);
            return i;
        }
        i = i + 1;
    }
    var oldest: i32 = 0;
    i = 1;
    while i < TT_MAX_REMOTES {
        if tt_touch[i] < tt_touch[oldest] {
            oldest = i;
        }
        i = i + 1;
    }
    tt_init_remote(oldest, addr);
    return oldest;
}

export fn hydra_tt_reset() {
    var i: i32 = 0;
    while i < TT_MAX_REMOTES {
        tt_used[i] = 0;
        tt_addr[i] = 0;
        tt_touch[i] = 0;
        tt_out_head[i] = 0;
        tt_out_count[i] = 0;
        tt_stash_used[i] = 0;
        tt_stash_len[i] = 0;
        i = i + 1;
    }
    tt_clock = 0;
    tt_in_head = 0;
    tt_in_count = 0;
    tt_status = TT_OK;
    tt_last_addr = 0;
}

// Go QueuePacketConn.WriteTo: enqueue on addr's outgoing queue; drop (but
// still report len) when the queue is full.
export fn hydra_tt_write_to(addr: i64, p: const u8[:]) -> i32 {
    let plen = p.len as i32;
    if plen > TT_MAX_PACKET {
        return TT_ERR;
    }
    let r = tt_lookup(addr);
    if r < 0 {
        return TT_ERR;
    }
    if tt_out_count[r] >= TT_QUEUE_SIZE {
        return plen;
    }
    let slot = (tt_out_head[r] + tt_out_count[r]) % TT_QUEUE_SIZE;
    tt_out_len[r * TT_QUEUE_SIZE + slot] = plen as u16;
    let base = (r * TT_QUEUE_SIZE + slot) * TT_MAX_PACKET;
    var k: i32 = 0;
    while k < plen {
        tt_out_data[base + k] = p[k];
        k = k + 1;
    }
    tt_out_count[r] = tt_out_count[r] + 1;
    return plen;
}

// Pop the head of addr's outgoing queue. status: 0 packet, 1 empty, -1 error.
export fn hydra_tt_outgoing_pop(addr: i64) -> const u8[:] {
    tt_out_buf.clear();
    let r = tt_lookup(addr);
    if r < 0 {
        tt_status = TT_ERR;
        return "";
    }
    if tt_out_count[r] == 0 {
        tt_status = TT_EMPTY;
        return "";
    }
    let slot = tt_out_head[r];
    let n = tt_out_len[r * TT_QUEUE_SIZE + slot] as i32;
    let base = (r * TT_QUEUE_SIZE + slot) * TT_MAX_PACKET;
    var k: i32 = 0;
    while k < n {
        tt_out_buf.push(tt_out_data[base + k]);
        k = k + 1;
    }
    tt_out_head[r] = (slot + 1) % TT_QUEUE_SIZE;
    tt_out_count[r] = tt_out_count[r] - 1;
    tt_status = TT_OK;
    return tt_out_buf[..];
}

// Stash(p, addr): 1 placed, 0 stash already occupied, -1 error.
export fn hydra_tt_stash(addr: i64, p: const u8[:]) -> i32 {
    let plen = p.len as i32;
    if plen > TT_MAX_PACKET {
        return TT_ERR;
    }
    let r = tt_lookup(addr);
    if r < 0 {
        return TT_ERR;
    }
    if tt_stash_used[r] != 0 {
        return 0;
    }
    tt_stash_len[r] = plen as u16;
    let base = r * TT_MAX_PACKET;
    var k: i32 = 0;
    while k < plen {
        tt_stash_data[base + k] = p[k];
        k = k + 1;
    }
    tt_stash_used[r] = 1;
    return 1;
}

// Unstash(addr): non-blocking receive of the stash. status: 0 packet, 1 empty.
export fn hydra_tt_unstash(addr: i64) -> const u8[:] {
    tt_out_buf.clear();
    let r = tt_lookup(addr);
    if r < 0 {
        tt_status = TT_ERR;
        return "";
    }
    if tt_stash_used[r] == 0 {
        tt_status = TT_EMPTY;
        return "";
    }
    let n = tt_stash_len[r] as i32;
    let base = r * TT_MAX_PACKET;
    var k: i32 = 0;
    while k < n {
        tt_out_buf.push(tt_stash_data[base + k]);
        k = k + 1;
    }
    tt_stash_used[r] = 0;
    tt_status = TT_OK;
    return tt_out_buf[..];
}

// QueueIncoming(p, addr): push to the shared incoming queue; silently drop
// when full. Returns 1 queued, 0 dropped, -1 too long.
export fn hydra_tt_queue_incoming(addr: i64, p: const u8[:]) -> i32 {
    let plen = p.len as i32;
    if plen > TT_MAX_PACKET {
        return TT_ERR;
    }
    if tt_in_count >= TT_QUEUE_SIZE {
        return 0;
    }
    let slot = (tt_in_head + tt_in_count) % TT_QUEUE_SIZE;
    tt_in_len[slot] = plen as u16;
    tt_in_addr[slot] = addr;
    let base = slot * TT_MAX_PACKET;
    var k: i32 = 0;
    while k < plen {
        tt_in_data[base + k] = p[k];
        k = k + 1;
    }
    tt_in_count = tt_in_count + 1;
    return 1;
}

// ReadFrom(): non-blocking pop of the incoming queue. status: 0 packet,
// 1 empty. Source address is available via hydra_tt_last_addr().
export fn hydra_tt_read_from() -> const u8[:] {
    tt_out_buf.clear();
    tt_last_addr = 0;
    if tt_in_count == 0 {
        tt_status = TT_EMPTY;
        return "";
    }
    let slot = tt_in_head;
    let n = tt_in_len[slot] as i32;
    let base = slot * TT_MAX_PACKET;
    var k: i32 = 0;
    while k < n {
        tt_out_buf.push(tt_in_data[base + k]);
        k = k + 1;
    }
    tt_last_addr = tt_in_addr[slot];
    tt_in_head = (slot + 1) % TT_QUEUE_SIZE;
    tt_in_count = tt_in_count - 1;
    tt_status = TT_OK;
    return tt_out_buf[..];
}

export fn hydra_tt_last_addr() -> i64 {
    return tt_last_addr;
}

export fn hydra_tt_status() -> i32 {
    return tt_status;
}

fn main() {
    hydra_tt_reset();
    let a = hydra_tt_write_to(1, "hello");
    let b = hydra_tt_write_to(2, "world");
    print("write=", a, ",", b, " pop=", hydra_tt_outgoing_pop(1));
    print("pop2=", hydra_tt_outgoing_pop(2));
    let s = hydra_tt_stash(1, "st");
    let u = hydra_tt_unstash(1);
    print("stash=", s, " unstash=", u);
}
