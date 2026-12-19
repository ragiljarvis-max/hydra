// HYDRA smux frame codec, in Goose.
//
// Wire format from github.com/xtaci/smux (frame.go / session.go rawHeader):
//   version:u8 | cmd:u8 | length:u16 LE | streamID:u32 LE | data[length]
// cmds: 0=SYN, 1=FIN, 2=PSH, 3=NOP, 4=UPD. UPD payload is 8 bytes:
//   data consumed:u32 LE | window:u32 LE
//
// Reference: smux@v1.5.50 (the version dnstt's go.mod pins) — scripts/parity_smux.sh
// compares against frames captured from a live smux.Client session.
//
// License: AGPL-3.0 (inherited from upstream SlipNet/dnstt).

const SMX_HEADER: i32 = 8;
const SMX_UPD_SIZE: i32 = 8;

var smx_out: u8[>..];
var smx_payload: u8[>..];
var smx_ver: i32 = 0;
var smx_cmd: i32 = 0;
var smx_sid: u32 = 0;
var smx_len: i32 = 0;
var smx_upd_consumed: u32 = 0;
var smx_upd_window: u32 = 0;
var smx_status: i32 = 0;

export fn hydra_smux_frame_encode(ver: u8, cmd: u8, sid: u32,
                                  payload: const u8[:]) -> const u8[:] {
    smx_out.clear();
    smx_status = -1;
    let l = payload.len as i32;
    if l > 65535 {
        return "";
    }
    smx_out.push(ver);
    smx_out.push(cmd);
    smx_out.push((l & 255) as u8);
    smx_out.push(((l >> 8) & 255) as u8);
    smx_out.push((sid & 255) as u8);
    smx_out.push(((sid >> 8) & 255) as u8);
    smx_out.push(((sid >> 16) & 255) as u8);
    smx_out.push(((sid >> 24) & 255) as u8);
    var i: i32 = 0;
    while i < l {
        smx_out.push(payload[i]);
        i = i + 1;
    }
    smx_status = 0;
    return smx_out[..];
}

// Parses one frame from the head of buf. Returns total bytes consumed
// (header + payload), or -1 if buf is too short. Fields are left in the
// accessors below.
export fn hydra_smux_frame_parse(buf: const u8[:]) -> i32 {
    smx_status = -1;
    if buf.len as i32 < SMX_HEADER {
        return -1;
    }
    smx_ver = buf[0] as i32;
    smx_cmd = buf[1] as i32;
    let l: i32 = (buf[2] as i32) | ((buf[3] as i32) << 8);
    if SMX_HEADER + l > buf.len as i32 {
        return -1;
    }
    smx_sid = (buf[4] as u32) | ((buf[5] as u32) << 8) |
              ((buf[6] as u32) << 16) | ((buf[7] as u32) << 24);
    smx_len = l;
    smx_payload.clear();
    var i: i32 = 0;
    while i < l {
        smx_payload.push(buf[SMX_HEADER + i]);
        i = i + 1;
    }
    smx_status = 0;
    return SMX_HEADER + l;
}

export fn hydra_smux_frame_ver() -> i32 {
    return smx_ver;
}

export fn hydra_smux_frame_cmd() -> i32 {
    return smx_cmd;
}

export fn hydra_smux_frame_sid() -> u32 {
    return smx_sid;
}

export fn hydra_smux_frame_len() -> i32 {
    return smx_len;
}

export fn hydra_smux_frame_payload() -> const u8[:] {
    return smx_payload[..];
}

export fn hydra_smux_upd_encode(consumed: u32, window: u32) -> const u8[:] {
    smx_out.clear();
    smx_out.push((consumed & 255) as u8);
    smx_out.push(((consumed >> 8) & 255) as u8);
    smx_out.push(((consumed >> 16) & 255) as u8);
    smx_out.push(((consumed >> 24) & 255) as u8);
    smx_out.push((window & 255) as u8);
    smx_out.push(((window >> 8) & 255) as u8);
    smx_out.push(((window >> 16) & 255) as u8);
    smx_out.push(((window >> 24) & 255) as u8);
    smx_status = 0;
    return smx_out[..];
}

// Parses the 8-byte cmdUPD payload. Returns 0 or -1 if shorter than 8 bytes.
export fn hydra_smux_upd_parse(buf: const u8[:]) -> i32 {
    smx_status = -1;
    if buf.len as i32 < SMX_UPD_SIZE {
        return -1;
    }
    smx_upd_consumed = (buf[0] as u32) | ((buf[1] as u32) << 8) |
                       ((buf[2] as u32) << 16) | ((buf[3] as u32) << 24);
    smx_upd_window = (buf[4] as u32) | ((buf[5] as u32) << 8) |
                     ((buf[6] as u32) << 16) | ((buf[7] as u32) << 24);
    smx_status = 0;
    return 0;
}

export fn hydra_smux_upd_consumed() -> u32 {
    return smx_upd_consumed;
}

export fn hydra_smux_upd_window() -> u32 {
    return smx_upd_window;
}

export fn hydra_smux_status() -> i32 {
    return smx_status;
}

fn main() {
    let f = hydra_smux_frame_encode(1, 2, 0x01020304, "hi");
    print("frame len=", f.len as i32);
    let n = hydra_smux_frame_parse(f);
    print("parse=", n, " sid=", hydra_smux_frame_sid(), " payload=", hydra_smux_frame_payload());
}
