// HYDRA Noise NK handshake + transport cipher state, in Goose.
//
// Port of dnstt/noise/noise.go NewClient() on top of flynn/noise's
// Noise_NK_25519_ChaChaPoly_BLAKE2s with prologue "dnstt 2020-04-13":
//   <- s
//   -> e, es
//   <- e, ee
// Initiation writes 48 bytes (e || tag), reads a 48-byte response (tag
// authenticates an empty payload), then derives the two transport cipher keys
// (send = k1, recv = k2 per Split()) and runs transport AEAD records with the
// Noise nonce (4 zero bytes || LE64(n)).
//
// Depends on (whole-program concat, see scripts/parity_noise.sh):
//   goose/crypto/x25519.goose, aead.goose, blake2s.goose
//
// License: AGPL-3.0 (inherited from upstream SlipNet/dnstt).

const NS_ERR: i32 = -1;
const NS_OK: i32 = 0;

var ns_h: u8[32];
var ns_ck: u8[32];
var ns_k: u8[32];
var ns_has_k: i32 = 0;
var ns_handshake_n: u64 = 0;
var ns_eph_priv: u8[32];
var ns_rs: u8[32];
var ns_send_key: u8[32];
var ns_recv_key: u8[32];
var ns_send_n: u64 = 0;
var ns_recv_n: u64 = 0;
var ns_stage: i32 = 0;
var ns_status: i32 = NS_ERR;
var ns_nonce: u8[12];
var ns_out: u8[>..];
var ns_tmp: u8[>..];
var ns_ct: u8[>..];
var ns_view: u8[>..];

fn ns_make_nonce(n: u64) {
    ns_nonce[0] = 0;
    ns_nonce[1] = 0;
    ns_nonce[2] = 0;
    ns_nonce[3] = 0;
    var k: i32 = 0;
    while k < 8 {
        ns_nonce[4 + k] = ((n >> ((k * 8) as u64)) & (255 as u64)) as u8;
        k = k + 1;
    }
}

fn ns_mix_hash(data: const u8[:]) {
    ns_tmp.clear();
    var i: i32 = 0;
    while i < 32 {
        ns_tmp.push(ns_h[i]);
        i = i + 1;
    }
    i = 0;
    while i < data.len as i32 {
        ns_tmp.push(data[i]);
        i = i + 1;
    }
    let d = hydra_blake2s(ns_tmp);
    i = 0;
    while i < 32 {
        ns_h[i] = d[i];
        i = i + 1;
    }
}

fn ns_mix_key(dh: const u8[:]) {
    let out = hydra_noise_hkdf(ns_ck, dh, 2);
    if hydra_blake2s_status() < 0 {
        ns_status = NS_ERR;
        return;
    }
    var i: i32 = 0;
    while i < 32 {
        ns_ck[i] = out[i];
        ns_k[i] = out[32 + i];
        i = i + 1;
    }
    ns_handshake_n = 0;
    ns_has_k = 1;
}

export fn hydra_noise_hs1(server_pub: const u8[:],
                          eph_priv: const u8[:]) -> const u8[:] {
    ns_out.clear();
    ns_status = NS_ERR;
    ns_stage = 0;
    if server_pub.len as i32 != 32 || eph_priv.len as i32 != 32 {
        return "";
    }
    // InitializeSymmetric: protocol name is 33 bytes > hash size 32, so it is
    // hashed rather than copied.
    let h0 = hydra_blake2s("Noise_NK_25519_ChaChaPoly_BLAKE2s");
    if h0.len as i32 != 32 {
        return "";
    }
    var i: i32 = 0;
    while i < 32 {
        ns_h[i] = h0[i];
        ns_ck[i] = h0[i];
        i = i + 1;
    }
    ns_has_k = 0;
    ns_handshake_n = 0;

    ns_mix_hash("dnstt 2020-04-13");
    ns_mix_hash(server_pub);

    // e: generate ephemeral keypair from the supplied private key.
    let ep = hydra_x25519_base(eph_priv);
    if hydra_x25519_status() < 0 || ep.len as i32 != 32 {
        return "";
    }
    var eph_pub: u8[32] = [0; 32];
    i = 0;
    while i < 32 {
        eph_pub[i] = ep[i];
        ns_out.push(ep[i]);
        i = i + 1;
    }
    ns_mix_hash(eph_pub);

    // es: DH(initiator e, responder s)
    let dh = hydra_x25519(eph_priv, server_pub);
    if hydra_x25519_status() < 0 || dh.len as i32 != 32 {
        return "";
    }
    var dhb: u8[32] = [0; 32];
    i = 0;
    while i < 32 {
        dhb[i] = dh[i];
        i = i + 1;
    }
    ns_status = NS_OK;
    ns_mix_key(dhb);
    if ns_status < 0 {
        return "";
    }

    // EncryptAndHash(empty payload): 16-byte tag, then MixHash(tag).
    ns_make_nonce(ns_handshake_n);
    let tag = hydra_aead_seal(ns_k, ns_nonce, ns_h, "");
    if hydra_aead_status() < 0 || tag.len as i32 != 16 {
        return "";
    }
    var tagb: u8[16] = [0; 16];
    i = 0;
    while i < 16 {
        tagb[i] = tag[i];
        ns_out.push(tag[i]);
        i = i + 1;
    }
    ns_handshake_n = ns_handshake_n + 1;
    ns_mix_hash(tagb);

    i = 0;
    while i < 32 {
        ns_eph_priv[i] = eph_priv[i];
        ns_rs[i] = server_pub[i];
        i = i + 1;
    }
    ns_stage = 1;
    ns_status = NS_OK;
    return ns_out[..];
}

export fn hydra_noise_hs2(msg2: const u8[:]) -> i32 {
    ns_status = NS_ERR;
    if ns_stage != 1 {
        return NS_ERR;
    }
    if msg2.len as i32 < 48 {
        return NS_ERR;
    }
    // e: responder ephemeral
    var re: u8[32] = [0; 32];
    var i: i32 = 0;
    while i < 32 {
        re[i] = msg2[i];
        i = i + 1;
    }
    ns_mix_hash(re);

    // ee: DH(initiator e, responder e)
    let dh = hydra_x25519(ns_eph_priv, re);
    if hydra_x25519_status() < 0 || dh.len as i32 != 32 {
        return NS_ERR;
    }
    var dhb: u8[32] = [0; 32];
    i = 0;
    while i < 32 {
        dhb[i] = dh[i];
        i = i + 1;
    }
    ns_status = NS_OK;
    ns_mix_key(dhb);
    if ns_status < 0 {
        return NS_ERR;
    }

    // DecryptAndHash(rest): payload must be empty for dnstt.
    ns_ct.clear();
    i = 32;
    while i < msg2.len as i32 {
        ns_ct.push(msg2[i]);
        i = i + 1;
    }
    ns_make_nonce(ns_handshake_n);
    let pt = hydra_aead_open(ns_k, ns_nonce, ns_h, ns_ct);
    if hydra_aead_status() < 0 {
        return NS_ERR;
    }
    if pt.len as i32 != 0 {
        return NS_ERR;
    }
    ns_handshake_n = ns_handshake_n + 1;
    ns_mix_hash(ns_ct);

    // Split(): k1 = initiator send, k2 = responder send (initiator recv).
    let keys = hydra_noise_hkdf(ns_ck, "", 2);
    if hydra_blake2s_status() < 0 {
        return NS_ERR;
    }
    i = 0;
    while i < 32 {
        ns_send_key[i] = keys[i];
        ns_recv_key[i] = keys[32 + i];
        i = i + 1;
    }
    ns_send_n = 0;
    ns_recv_n = 0;
    ns_stage = 2;
    ns_status = NS_OK;
    return NS_OK;
}

export fn hydra_noise_encrypt(pt: const u8[:]) -> const u8[:] {
    ns_out.clear();
    ns_status = NS_ERR;
    if ns_stage != 2 || pt.len as i32 > 65519 {
        return "";
    }
    ns_make_nonce(ns_send_n);
    let ct = hydra_aead_seal(ns_send_key, ns_nonce, "", pt);
    if hydra_aead_status() < 0 {
        return "";
    }
    var i: i32 = 0;
    while i < ct.len as i32 {
        ns_out.push(ct[i]);
        i = i + 1;
    }
    ns_send_n = ns_send_n + 1;
    ns_status = NS_OK;
    return ns_out[..];
}

export fn hydra_noise_decrypt(ct: const u8[:]) -> const u8[:] {
    ns_out.clear();
    ns_status = NS_ERR;
    if ns_stage != 2 {
        return "";
    }
    ns_make_nonce(ns_recv_n);
    let pt = hydra_aead_open(ns_recv_key, ns_nonce, "", ct);
    if hydra_aead_status() < 0 {
        return "";
    }
    var i: i32 = 0;
    while i < pt.len as i32 {
        ns_out.push(pt[i]);
        i = i + 1;
    }
    ns_recv_n = ns_recv_n + 1;
    ns_status = NS_OK;
    return ns_out[..];
}

export fn hydra_noise_send_key() -> const u8[:] {
    ns_view.clear();
    var i: i32 = 0;
    while i < 32 {
        ns_view.push(ns_send_key[i]);
        i = i + 1;
    }
    return ns_view[..];
}

export fn hydra_noise_recv_key() -> const u8[:] {
    ns_view.clear();
    var i: i32 = 0;
    while i < 32 {
        ns_view.push(ns_recv_key[i]);
        i = i + 1;
    }
    return ns_view[..];
}

export fn hydra_noise_status() -> i32 {
    return ns_status;
}

export fn hydra_noise_stage() -> i32 {
    return ns_stage;
}

fn main() {
    print("noise module loaded, stage=", hydra_noise_stage());
}
