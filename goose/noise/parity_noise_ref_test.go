// Go reference vectors for the Goose Noise NK module.
// Uses flynn/noise (same library dnstt/noise wraps) with the dnstt config:
// NK pattern, prologue "dnstt 2020-04-13", ChaChaPoly, BLAKE2s.
// Copied into dnstt/dnstt-client/lib/ by scripts/parity_noise.sh, run, removed.
//
// Output:
//   VEC|h|<label>|<spub>|<ceph>|<seph>|<msg1>|<msg2>|<k1>|<k2>
//   VEC|e|<label>|<dir>|<inhex>|<outhex>
//   VEC|f|<label>|<spub>|<ceph>|<msg2>|<expect: OK|ERR>

package dnstt_client

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/flynn/noise"
	"golang.org/x/crypto/curve25519"
)

func gpNHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func gpNPattern(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(seed + byte(i)*7)
	}
	return b
}

type gpNoiseMsg struct {
	dir string
	pt  []byte
}

func gpNoiseSuite() noise.CipherSuite {
	return noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)
}

func gpNoiseScenario(t *testing.T, label string, serverPriv, clientEph, serverEph []byte, msgs []gpNoiseMsg) {
	serverPub, err := curve25519.X25519(serverPriv, curve25519.Basepoint)
	if err != nil {
		t.Fatalf("%s: server pub: %v", label, err)
	}
	cCfg := noise.Config{
		CipherSuite: gpNoiseSuite(),
		Pattern:     noise.HandshakeNK,
		Prologue:    []byte("dnstt 2020-04-13"),
		Initiator:   true,
		PeerStatic:  serverPub,
		Random:      bytes.NewReader(clientEph),
	}
	chs, err := noise.NewHandshakeState(cCfg)
	if err != nil {
		t.Fatalf("%s: client hs: %v", label, err)
	}
	sCfg := noise.Config{
		CipherSuite: gpNoiseSuite(),
		Pattern:     noise.HandshakeNK,
		Prologue:    []byte("dnstt 2020-04-13"),
		Initiator:   false,
		StaticKeypair: noise.DHKey{
			Private: serverPriv,
			Public:  serverPub,
		},
		Random: bytes.NewReader(serverEph),
	}
	shs, err := noise.NewHandshakeState(sCfg)
	if err != nil {
		t.Fatalf("%s: server hs: %v", label, err)
	}

	msg1, _, _, err := chs.WriteMessage(nil, nil)
	if err != nil {
		t.Fatalf("%s: client write1: %v", label, err)
	}
	if _, _, _, err := shs.ReadMessage(nil, msg1); err != nil {
		t.Fatalf("%s: server read1: %v", label, err)
	}
	msg2, sK1, sK2, err := shs.WriteMessage(nil, nil)
	if err != nil {
		t.Fatalf("%s: server write2: %v", label, err)
	}
	payload, cSend, cRecv, err := chs.ReadMessage(nil, msg2)
	if err != nil {
		t.Fatalf("%s: client read2: %v", label, err)
	}
	if len(payload) != 0 {
		t.Fatalf("%s: client got non-empty payload", label)
	}
	k1 := cSend.UnsafeKey()
	k2 := cRecv.UnsafeKey()

	fmt.Printf("VEC|h|%s|%s|%s|%s|%s|%s|%s|%s\n", label,
		hex.EncodeToString(serverPub), hex.EncodeToString(clientEph),
		hex.EncodeToString(serverEph), hex.EncodeToString(msg1),
		hex.EncodeToString(msg2), hex.EncodeToString(k1[:]), hex.EncodeToString(k2[:]))

	for _, m := range msgs {
		if m.dir == "c2s" {
			ct, err := cSend.Encrypt(nil, nil, m.pt)
			if err != nil {
				t.Fatalf("%s: client encrypt: %v", label, err)
			}
			pt2, err := sK1.Decrypt(nil, nil, ct)
			if err != nil || !bytes.Equal(pt2, m.pt) {
				t.Fatalf("%s: server decrypt mismatch: %v", label, err)
			}
			fmt.Printf("VEC|e|%s|c2s|%s|%s\n", label,
				hex.EncodeToString(m.pt), hex.EncodeToString(ct))
		} else {
			ct, err := sK2.Encrypt(nil, nil, m.pt)
			if err != nil {
				t.Fatalf("%s: server encrypt: %v", label, err)
			}
			pt2, err := cRecv.Decrypt(nil, nil, ct)
			if err != nil || !bytes.Equal(pt2, m.pt) {
				t.Fatalf("%s: client decrypt mismatch: %v", label, err)
			}
			fmt.Printf("VEC|e|%s|s2c|%s|%s\n", label,
				hex.EncodeToString(ct), hex.EncodeToString(m.pt))
		}
	}
}

// Builds the responder handshake and returns (serverPub, msg2) for a payload
// of withPayload (nil for the normal empty-payload case).
func gpNoiseServerMsg2(t *testing.T, serverPriv, clientEph, serverEph, withPayload []byte) ([]byte, []byte) {
	serverPub, err := curve25519.X25519(serverPriv, curve25519.Basepoint)
	if err != nil {
		panic(err)
	}
	cCfg := noise.Config{
		CipherSuite: gpNoiseSuite(),
		Pattern:     noise.HandshakeNK,
		Prologue:    []byte("dnstt 2020-04-13"),
		Initiator:   true,
		PeerStatic:  serverPub,
		Random:      bytes.NewReader(clientEph),
	}
	chs, err := noise.NewHandshakeState(cCfg)
	if err != nil {
		t.Fatalf("attr client hs: %v", err)
	}
	sCfg := noise.Config{
		CipherSuite:   gpNoiseSuite(),
		Pattern:       noise.HandshakeNK,
		Prologue:      []byte("dnstt 2020-04-13"),
		Initiator:     false,
		StaticKeypair: noise.DHKey{Private: serverPriv, Public: serverPub},
		Random:        bytes.NewReader(serverEph),
	}
	shs, err := noise.NewHandshakeState(sCfg)
	if err != nil {
		t.Fatalf("attr server hs: %v", err)
	}
	msg1, _, _, err := chs.WriteMessage(nil, nil)
	if err != nil {
		panic(err)
	}
	if _, _, _, err := shs.ReadMessage(nil, msg1); err != nil {
		panic(err)
	}
	msg2, _, _, err := shs.WriteMessage(nil, withPayload)
	if err != nil {
		panic(err)
	}
	return serverPub, msg2
}

func gpNoiseCheckFail(label string, serverPub, clientEph, msg2 []byte) {
	expect := "ERR"
	cCfg := noise.Config{
		CipherSuite: gpNoiseSuite(),
		Pattern:     noise.HandshakeNK,
		Prologue:    []byte("dnstt 2020-04-13"),
		Initiator:   true,
		PeerStatic:  serverPub,
		Random:      bytes.NewReader(clientEph),
	}
	chs, err := noise.NewHandshakeState(cCfg)
	if err == nil {
		if _, _, _, werr := chs.WriteMessage(nil, nil); werr == nil {
			payload, _, _, rerr := chs.ReadMessage(nil, msg2)
			if rerr == nil && len(payload) == 0 {
				expect = "OK"
			}
		}
	}
	fmt.Printf("VEC|f|%s|%s|%s|%s|%s\n", label,
		hex.EncodeToString(serverPub), hex.EncodeToString(clientEph),
		hex.EncodeToString(msg2), expect)
}

func TestGooseParityNoise(t *testing.T) {
	sp1 := gpNPattern(0x41, 32)
	ce1 := gpNPattern(0x51, 32)
	se1 := gpNPattern(0x61, 32)
	gpNoiseScenario(t, "s1", sp1, ce1, se1, []gpNoiseMsg{
		{"c2s", []byte("hello")},
		{"s2c", []byte("world")},
		{"c2s", []byte{}},
		{"s2c", []byte{}},
		{"c2s", gpNPattern(0x71, 300)},
		{"s2c", gpNPattern(0x72, 17)},
	})

	sp2 := gpNHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	ce2 := gpNHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	se2 := gpNPattern(0x81, 32)
	gpNoiseScenario(t, "s2", sp2, ce2, se2, []gpNoiseMsg{
		{"c2s", []byte{0x01}},
		{"s2c", []byte{0x02}},
		{"c2s", gpNPattern(0x91, 1000)},
		{"s2c", gpNPattern(0x92, 1000)},
	})

	sp3 := gpNPattern(0xa1, 32)
	ce3 := make([]byte, 32) // all-zero client ephemeral (clamping path)
	se3 := gpNPattern(0xb1, 32)
	gpNoiseScenario(t, "s3", sp3, ce3, se3, []gpNoiseMsg{
		{"c2s", []byte("zero-eph")},
		{"s2c", []byte("ok")},
	})

	// Failure vectors.
	serverPub, msg2 := gpNoiseServerMsg2(t, sp1, ce1, se1, nil)
	tampered := append([]byte{}, msg2...)
	tampered[len(tampered)-1] ^= 0x01
	gpNoiseCheckFail("f-tamper", serverPub, ce1, tampered)

	short := append([]byte{}, msg2[:len(msg2)-1]...)
	gpNoiseCheckFail("f-short", serverPub, ce1, short)

	withPayloadPub, payloadMsg2 := gpNoiseServerMsg2(t, sp1, ce1, se1, []byte("x"))
	_ = withPayloadPub
	gpNoiseCheckFail("f-payload", serverPub, ce1, payloadMsg2)

	otherPub, err := curve25519.X25519(gpNPattern(0x42, 32), curve25519.Basepoint)
	if err != nil {
		panic(err)
	}
	gpNoiseCheckFail("f-wrong-pub", otherPub, ce1, msg2)

	lowPub := make([]byte, 32)
	gpNoiseCheckFail("f-low-pub", lowPub, ce1, nil)
}
