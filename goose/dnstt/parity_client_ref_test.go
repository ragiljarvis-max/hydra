// Go reference vectors for the Goose port of the DNSTT client framing.
//
// This file is NOT part of the dnstt submodule. scripts/parity_client.sh
// copies it into dnstt/dnstt-client/lib/ as zz_goose_parity_test.go, runs
// `go test -run TestGooseParityClientFraming`, and removes the copy. Living
// here keeps the submodule untouched while the vectors stay generated from
// the real reference implementation (send / dnsResponsePayload).
//
// Output: one line per vector, pipe-delimited:
//   VEC|q|<label>|<cid_hex>|<payload_hex>|<domain_hex>|<edns>|<id>|<pad_hex>|<expect_hex|ERR>
//   VEC|r|<label>|<domain_hex>|<wire_hex>|<expect_hex|ERR>

package dnstt_client

import (
	"bytes"
	crand "crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

type gooseParityConn struct{ got []byte }

func (c *gooseParityConn) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, nil }
func (c *gooseParityConn) WriteTo(p []byte, a net.Addr) (int, error) {
	c.got = append(c.got, p...)
	return len(p), nil
}
func (c *gooseParityConn) Close() error                       { return nil }
func (c *gooseParityConn) LocalAddr() net.Addr                { return nil }
func (c *gooseParityConn) SetDeadline(t time.Time) error      { return nil }
func (c *gooseParityConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *gooseParityConn) SetWriteDeadline(t time.Time) error { return nil }

func gooseParityEmitQuery(label string, cid [8]byte, payload []byte,
	domain string, edns int, id uint16, padding []byte) {
	orig := crand.Reader
	defer func() { crand.Reader = orig }()
	result := "ERR"
	dom, err := dns.ParseName(domain)
	if err == nil {
		var stream []byte
		if len(payload) == 0 {
			stream = append(stream, padding...)
		}
		stream = append(stream, byte(id>>8), byte(id))
		crand.Reader = bytes.NewReader(stream)
		c := &DNSPacketConn{
			clientID:  turbotunnel.ClientID(cid),
			domain:    dom,
			edns0Size: edns,
		}
		tr := &gooseParityConn{}
		if err := c.send(tr, payload, nil); err == nil {
			result = hex.EncodeToString(tr.got)
		}
	}
	fmt.Printf("VEC|q|%s|%s|%s|%s|%d|%d|%s|%s\n", label,
		hex.EncodeToString(cid[:]), hex.EncodeToString(payload),
		hex.EncodeToString([]byte(domain)), edns, id,
		hex.EncodeToString(padding), result)
}

func gooseParityEmitResponse(label string, domain string, msg *dns.Message) {
	expect := "ERR"
	wire, err := msg.WireFormat()
	wireHex := ""
	if err != nil {
		wireHex = "WIREERR"
	} else {
		wireHex = hex.EncodeToString(wire)
		dom, derr := dns.ParseName(domain)
		if derr == nil {
			parsed, perr := dns.MessageFromWireFormat(wire)
			if perr == nil {
				payload := dnsResponsePayload(&parsed, dom)
				if payload != nil {
					expect = hex.EncodeToString(payload)
				}
			}
		}
	}
	fmt.Printf("VEC|r|%s|%s|%s|%s\n", label,
		hex.EncodeToString([]byte(domain)), wireHex, expect)
}

func gooseParityName(s string) dns.Name {
	n, err := dns.ParseName(s)
	if err != nil {
		panic(err)
	}
	return n
}

func gooseParityMsg(qname string, answers []dns.RR, flags uint16) *dns.Message {
	m := &dns.Message{ID: 0x2222, Flags: flags}
	if qname != "" {
		m.Question = []dns.Question{{
			Name:  gooseParityName(qname),
			Type:  dns.RRTypeTXT,
			Class: dns.ClassIN,
		}}
	}
	m.Answer = answers
	return m
}

func gooseParityTXT(name string, rdata []byte) dns.RR {
	return dns.RR{
		Name:  gooseParityName(name),
		Type:  dns.RRTypeTXT,
		Class: dns.ClassIN,
		TTL:   0,
		Data:  rdata,
	}
}

func gooseParityPackets(pkts ...[]byte) []byte {
	var b []byte
	for _, p := range pkts {
		b = append(b, byte(len(p)>>8), byte(len(p)))
		b = append(b, p...)
	}
	return b
}

func gooseParityEmitPackets(label string, stream []byte) {
	r := bytes.NewReader(stream)
	var pkts []string
	for {
		p, err := nextPacket(r)
		if err != nil {
			break
		}
		pkts = append(pkts, hex.EncodeToString(p))
	}
	fmt.Printf("VEC|p|%s|%s|%d|%s\n", label, hex.EncodeToString(stream),
		len(pkts), strings.Join(pkts, ","))
}

func TestGooseParityClientFraming(t *testing.T) {
	cidA := [8]byte{'C', 'L', 'I', 'E', 'N', 'T', 'I', 'D'}

	// --- query encoding: send() ---
	gooseParityEmitQuery("data-doc", cidA, []byte("supercalifragilisticexpialidocious"),
		"t.example.com", 0, 0x1234, nil)
	gooseParityEmitQuery("poll-basic", [8]byte{0, 1, 2, 3, 4, 5, 6, 7},
		nil, "example.com", 1232, 0xabcd, []byte("PADIN123"))
	gooseParityEmitQuery("data-1byte", [8]byte{'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'},
		[]byte{0xff}, "slowdns.fikystore.my.id", 4096, 7, nil)

	p100 := make([]byte, 100)
	for i := range p100 {
		p100[i] = byte(i*7 + 1)
	}
	gooseParityEmitQuery("data-100", [8]byte{9, 8, 7, 6, 5, 4, 3, 2},
		p100, "a.b.c", 512, 0xBEEF, nil)

	p223 := make([]byte, 223)
	for i := range p223 {
		p223[i] = byte(i)
	}
	gooseParityEmitQuery("data-223", [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		p223, "example.com", 4096, 0x1111, nil)

	p224 := make([]byte, 224)
	gooseParityEmitQuery("data-224", [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		p224, "example.com", 4096, 0x2222, nil)

	// 25-byte payload -> decoded 35 -> base32 56, one 63-char chunk exactly.
	p25 := make([]byte, 25)
	for i := range p25 {
		p25[i] = byte(31 + i)
	}
	gooseParityEmitQuery("data-25-chunk56", [8]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11},
		p25, "example.com", 0, 0x3333, nil)

	// 30-byte payload -> decoded 40 -> base32 64 -> 63+1 chunk split.
	p30 := make([]byte, 30)
	for i := range p30 {
		p30[i] = byte(200 - i)
	}
	gooseParityEmitQuery("data-30-chunks63-1", [8]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80},
		p30, "example.com", 1232, 0x4444, nil)

	// 32-byte payload -> decoded 42 -> base32 72 -> 63+9 chunk split.
	p32 := make([]byte, 32)
	for i := range p32 {
		p32[i] = byte(i * 3)
	}
	gooseParityEmitQuery("data-32-chunks63-9", [8]byte{0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88},
		p32, "example.com", 1232, 0x5555, nil)

	gooseParityEmitQuery("domain-trailing-dot", cidA, []byte("hi"),
		"example.com.", 1232, 0x6666, nil)
	gooseParityEmitQuery("domain-mixed-case", cidA, []byte("hi"),
		"ExAmPlE.CoM", 1232, 0x7777, nil)
	gooseParityEmitQuery("poll-default-edns", cidA, nil, "t.example.com", 0, 0x8888,
		[]byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04})
	gooseParityEmitQuery("data-empty-domain", cidA, []byte("hi"), "", 1232, 0x9999, nil)

	// --- response decoding: dnsResponsePayload() ---
	stream1 := gooseParityPackets([]byte("abc"), []byte{0xff, 0x10})
	data1 := dns.EncodeRDataTXT(stream1)

	gooseParityEmitResponse("valid-single", "example.com",
		gooseParityMsg("abc.example.com", []dns.RR{gooseParityTXT("abc.example.com", data1)}, 0x8180))
	gooseParityEmitResponse("valid-suffix-case", "example.com",
		gooseParityMsg("abc.EXAMPLE.com", []dns.RR{gooseParityTXT("abc.EXAMPLE.com", data1)}, 0x8180))
	gooseParityEmitResponse("valid-exact-domain", "example.com",
		gooseParityMsg("example.com", []dns.RR{gooseParityTXT("example.com", data1)}, 0x8180))
	gooseParityEmitResponse("valid-no-question", "example.com",
		gooseParityMsg("", []dns.RR{gooseParityTXT("abc.example.com", data1)}, 0x8180))
	gooseParityEmitResponse("valid-compressed-answer", "example.com",
		gooseParityMsg("abc.example.com", []dns.RR{gooseParityTXT("abc.example.com", data1)}, 0x8180))

	big := gooseParityPackets(make([]byte, 300))
	gooseParityEmitResponse("valid-multi-txt-string", "example.com",
		gooseParityMsg("abc.example.com", []dns.RR{gooseParityTXT("abc.example.com", dns.EncodeRDataTXT(big))}, 0x8180))

	gooseParityEmitResponse("bad-qr", "example.com",
		gooseParityMsg("abc.example.com", []dns.RR{gooseParityTXT("abc.example.com", data1)}, 0x0180))
	gooseParityEmitResponse("bad-rcode", "example.com",
		gooseParityMsg("abc.example.com", []dns.RR{gooseParityTXT("abc.example.com", data1)}, 0x8183))
	gooseParityEmitResponse("bad-no-answer", "example.com",
		gooseParityMsg("abc.example.com", nil, 0x8180))
	gooseParityEmitResponse("bad-two-answers", "example.com",
		gooseParityMsg("abc.example.com", []dns.RR{
			gooseParityTXT("abc.example.com", data1),
			gooseParityTXT("abc.example.com", data1),
		}, 0x8180))
	gooseParityEmitResponse("bad-other-domain", "example.com",
		gooseParityMsg("abc.other.com", []dns.RR{gooseParityTXT("abc.other.com", data1)}, 0x8180))
	gooseParityEmitResponse("bad-type-a", "example.com",
		gooseParityMsg("abc.example.com", []dns.RR{{
			Name:  gooseParityName("abc.example.com"),
			Type:  dns.RRTypeA,
			Class: dns.ClassIN,
			TTL:   0,
			Data:  []byte{1, 2, 3, 4},
		}}, 0x8180))
	gooseParityEmitResponse("bad-malformed-txt", "example.com",
		gooseParityMsg("abc.example.com", []dns.RR{gooseParityTXT("abc.example.com", []byte{5, 'a', 'b'})}, 0x8180))
	gooseParityEmitResponse("bad-empty-rdata", "example.com",
		gooseParityMsg("abc.example.com", []dns.RR{gooseParityTXT("abc.example.com", []byte{})}, 0x8180))
	gooseParityEmitResponse("bad-domain-shorter-than-suffix", "example.com",
		gooseParityMsg("com", []dns.RR{gooseParityTXT("com", data1)}, 0x8180))

	// --- payload stream unpacking: nextPacket() ---
	gooseParityEmitPackets("two-packets", stream1)
	trunc := append(gooseParityPackets([]byte("abc")), 0, 5, 'x')
	gooseParityEmitPackets("truncated-tail", trunc)
	gooseParityEmitPackets("zero-length-packet", []byte{0, 0})
	gooseParityEmitPackets("empty-stream", nil)
	gooseParityEmitPackets("two-then-truncated", []byte{0, 2, 1, 2, 0, 9, 9})
}
