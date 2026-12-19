// Go reference vectors for the Goose smux frame codec.
// Frame bytes are captured from a live smux.Client session (smux v1.5.50),
// plus manual layout vectors for edge values. Copied into
// dnstt/dnstt-client/lib/ by scripts/parity_smux.sh, run, removed.
//
// Output:
//   VEC|enc|<label>|<ver>|<cmd>|<sid>|<payloadhex>|<framehex>
//   VEC|dec|<label>|<framehex>|<ERR | OK|ver|cmd|sid|len|payloadhex>
//   VEC|uenc|<label>|<consumed>|<window>|<hex>
//   VEC|udec|<label>|<hex>|<ERR | consumed|window>

package dnstt_client

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/smux"
)

type gpSmxConn struct {
	mu       sync.Mutex
	data     []byte
	closedCh chan struct{}
	once     sync.Once
}

func (c *gpSmxConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.data = append(c.data, p...)
	c.mu.Unlock()
	return len(p), nil
}

func (c *gpSmxConn) Read(p []byte) (int, error) {
	<-c.closedCh
	return 0, io.EOF
}

func (c *gpSmxConn) Close() error {
	c.once.Do(func() { close(c.closedCh) })
	return nil
}

func gpSmxCapture(t *testing.T, wdata []byte) []byte {
	conn := &gpSmxConn{closedCh: make(chan struct{})}
	cfg := smux.DefaultConfig()
	cfg.KeepAliveDisabled = true
	sess, err := smux.Client(conn, cfg)
	if err != nil {
		t.Fatalf("smux.Client: %v", err)
	}
	stream, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if _, err := stream.Write(wdata); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	want := 8 + 8 + len(wdata) + 8 // SYN + PSH + FIN
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn.mu.Lock()
		n := len(conn.data)
		conn.mu.Unlock()
		if n >= want {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout: captured %d bytes, want >= %d", n, want)
		}
		time.Sleep(2 * time.Millisecond)
	}
	conn.mu.Lock()
	out := append([]byte{}, conn.data...)
	conn.mu.Unlock()
	_ = sess.Close()
	_ = conn.Close()
	return out
}

func gpSmxEncode(ver, cmd byte, sid uint32, payload []byte) []byte {
	out := make([]byte, 8+len(payload))
	out[0] = ver
	out[1] = cmd
	binary.LittleEndian.PutUint16(out[2:], uint16(len(payload)))
	binary.LittleEndian.PutUint32(out[4:], sid)
	copy(out[8:], payload)
	return out
}

func gpSmxParse(frame []byte) (ver, cmd byte, sid uint32, payload []byte, ok bool) {
	if len(frame) < 8 {
		return 0, 0, 0, nil, false
	}
	l := int(binary.LittleEndian.Uint16(frame[2:]))
	if 8+l > len(frame) {
		return 0, 0, 0, nil, false
	}
	return frame[0], frame[1], binary.LittleEndian.Uint32(frame[4:]), frame[8 : 8+l], true
}

func gpSmxUpdEncode(consumed, window uint32) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint32(b[0:], consumed)
	binary.LittleEndian.PutUint32(b[4:], window)
	return b
}

func gpSmxEmitEnc(label string, ver, cmd byte, sid uint32, payload []byte, frame []byte) {
	fmt.Printf("VEC|enc|%s|%d|%d|%d|%s|%s\n", label, ver, cmd, sid,
		hex.EncodeToString(payload), hex.EncodeToString(frame))
}

func gpSmxEmitDec(label string, frame []byte) {
	v, c, s, p, ok := gpSmxParse(frame)
	expect := "ERR"
	if ok {
		expect = fmt.Sprintf("OK|%d|%d|%d|%d|%s", v, c, s, len(p), hex.EncodeToString(p))
	}
	fmt.Printf("VEC|dec|%s|%s|%s\n", label, hex.EncodeToString(frame), expect)
}

func TestGooseParitySmux(t *testing.T) {
	// 1) Live smux capture: SYN, PSH, FIN.
	captured := gpSmxCapture(t, []byte("hello smux frame"))
	off, ci := 0, 0
	for off < len(captured) {
		if len(captured)-off < 8 {
			t.Fatalf("captured tail too short: %d", len(captured)-off)
		}
		l := int(binary.LittleEndian.Uint16(captured[off+2:]))
		total := 8 + l
		if off+total > len(captured) {
			t.Fatalf("captured frame exceeds buffer at %d", off)
		}
		frame := captured[off : off+total]
		v, c, s, p, ok := gpSmxParse(frame)
		if !ok {
			t.Fatalf("captured frame parse failed")
		}
		gpSmxEmitEnc(fmt.Sprintf("cap%d", ci), v, c, s, p, frame)
		off += total
		ci++
	}
	if ci < 3 {
		t.Fatalf("expected >=3 captured frames (SYN,PSH,FIN), got %d", ci)
	}

	// 2) Manual encode edge values.
	type encCase struct {
		label   string
		ver     byte
		cmd     byte
		sid     uint32
		payload []byte
	}
	cases := []encCase{
		{"e0", 1, 3, 0, nil},                                 // NOP empty
		{"e1", 1, 0, 0, nil},                                 // SYN
		{"e2", 1, 1, 1, nil},                                 // FIN
		{"e3", 1, 2, 1, []byte{0xab}},                        // PSH 1 byte
		{"e4", 2, 2, 0x01020304, []byte("data")},             // version 2
		{"e5", 1, 2, 0xffffffff, bytes.Repeat([]byte{0x5a}, 255)},
		{"e6", 1, 2, 256, bytes.Repeat([]byte{0x00}, 512)},
		{"e7", 1, 4, 7, gpSmxUpdEncode(0x11223344, 0x55667788)},
		{"e8", 1, 2, 66051, bytes.Repeat([]byte{0xff}, 3000)},
	}
	for _, tc := range cases {
		frame := gpSmxEncode(tc.ver, tc.cmd, tc.sid, tc.payload)
		gpSmxEmitEnc(tc.label, tc.ver, tc.cmd, tc.sid, tc.payload, frame)
	}

	// 3) Decode: valid + truncated + edge.
	f0 := gpSmxEncode(1, 2, 42, []byte("payload"))
	f1 := gpSmxEncode(2, 4, 0xdeadbeef, gpSmxUpdEncode(1, 2))
	gpSmxEmitDec("d0", f0)
	gpSmxEmitDec("d1", f1)
	gpSmxEmitDec("d2", f0[:8])
	gpSmxEmitDec("d3", f0[:len(f0)-1])
	gpSmxEmitDec("d4", f0[:7])
	gpSmxEmitDec("d5", nil)
	gpSmxEmitDec("d6", f0[:8])

	// 4) cmdUPD payload encode/decode.
	type updCase struct {
		consumed, window uint32
	}
	upds := []updCase{
		{0, 0}, {1, 1}, {0x11223344, 0x55667788},
		{0xffffffff, 0xffffffff}, {262144, 65536},
	}
	for i, u := range upds {
		h := gpSmxUpdEncode(u.consumed, u.window)
		fmt.Printf("VEC|uenc|u%d|%d|%d|%s\n", i, u.consumed, u.window, hex.EncodeToString(h))
	}
	fmt.Printf("VEC|udec|u0|%s|%d|%d\n", hex.EncodeToString(gpSmxUpdEncode(0x11223344, 0x55667788)), 0x11223344, 0x55667788)
	fmt.Printf("VEC|udec|u1|%s|%d|%d\n", hex.EncodeToString(gpSmxUpdEncode(0xffffffff, 0)), 0xffffffff, 0)
	fmt.Printf("VEC|udec|u2|%s|ERR\n", "0102030405")
	fmt.Printf("VEC|udec|u3|%s|ERR\n", "")
}
