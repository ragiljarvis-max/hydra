// Go reference vectors for the Goose DNS message parser.
// Copied into dnstt/dnstt-client/lib/ by scripts/parity_message.sh, run, removed.
//
// Output:
//   VEC|m|<label>|<msghex>|<id>|<flags>|<qd>|<an>|<ns>|<ar>
//   VEC|m|<label>|<msghex>|ERR
//   VEC|q|<label>|<idx>|<namehex>|<type>|<class>
//   VEC|r|<label>|<section>|<idx>|<namehex>|<type>|<class>|<ttl>|<rdatahex>

package dnstt_client

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func gpMsgName(s string) dns.Name {
	n, err := dns.ParseName(s)
	if err != nil {
		panic(err)
	}
	return n
}

func gpMsgWireName(s string) []byte {
	b := []byte{}
	for _, label := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0)
}

func gpMsgNameText(n dns.Name) string {
	parts := make([]string, len(n))
	for i := range n {
		parts[i] = string(n[i])
	}
	return strings.Join(parts, ".")
}

func gpMsgPackets(pkts ...[]byte) []byte {
	var b []byte
	for _, p := range pkts {
		b = append(b, byte(len(p)>>8), byte(len(p)))
		b = append(b, p...)
	}
	return b
}

func gpEmitMessage(label string, m *dns.Message) {
	wire, err := m.WireFormat()
	if err != nil {
		panic(err)
	}
	parsed, perr := dns.MessageFromWireFormat(wire)
	if perr != nil {
		fmt.Printf("VEC|m|%s|%s|ERR\n", label, hex.EncodeToString(wire))
		return
	}
	fmt.Printf("VEC|m|%s|%s|%d|%d|%d|%d|%d|%d\n", label, hex.EncodeToString(wire),
		parsed.ID, parsed.Flags, len(parsed.Question), len(parsed.Answer),
		len(parsed.Authority), len(parsed.Additional))
	for i, q := range parsed.Question {
		fmt.Printf("VEC|q|%s|%d|%s|%d|%d\n", label, i,
			hex.EncodeToString([]byte(gpMsgNameText(q.Name))), q.Type, q.Class)
	}
	for sec, rrs := range [][]dns.RR{parsed.Answer, parsed.Authority, parsed.Additional} {
		for i, rr := range rrs {
			fmt.Printf("VEC|r|%s|%d|%d|%s|%d|%d|%d|%s\n", label, sec+1, i,
				hex.EncodeToString([]byte(gpMsgNameText(rr.Name))), rr.Type,
				rr.Class, rr.TTL, hex.EncodeToString(rr.Data))
		}
	}
}

func gpEmitMalformed(t *testing.T, label, wireHex string) {
	wire, err := hex.DecodeString(wireHex)
	if err != nil {
		t.Fatalf("%s: bad hex: %v", label, err)
	}
	if _, perr := dns.MessageFromWireFormat(wire); perr == nil {
		t.Fatalf("%s: expected Go parser to reject", label)
	}
	fmt.Printf("VEC|m|%s|%s|ERR\n", label, wireHex)
}

func TestGooseParityMessage(t *testing.T) {
	// 1) Simple query.
	gpEmitMessage("query", &dns.Message{
		ID:    0x1234,
		Flags: 0x0100,
		Question: []dns.Question{{
			Name: gpMsgName("example.com"), Type: dns.RRTypeTXT, Class: dns.ClassIN,
		}},
	})

	// 2) Response with several record types and compressed names.
	gpEmitMessage("resp-mixed", &dns.Message{
		ID:    0x2222,
		Flags: 0x8180,
		Question: []dns.Question{{
			Name: gpMsgName("abc.example.com"), Type: dns.RRTypeTXT, Class: dns.ClassIN,
		}},
		Answer: []dns.RR{
			{Name: gpMsgName("abc.example.com"), Type: dns.RRTypeTXT, Class: dns.ClassIN, TTL: 60,
				Data: dns.EncodeRDataTXT(gpMsgPackets([]byte("abc"), []byte{0xff, 0x10}))},
			{Name: gpMsgName("abc.example.com"), Type: dns.RRTypeA, Class: dns.ClassIN, TTL: 60,
				Data: []byte{1, 2, 3, 4}},
			{Name: gpMsgName("alias.example.com"), Type: 5, Class: dns.ClassIN, TTL: 60,
				Data: gpMsgWireName("target.example.com")},
		},
		Authority: []dns.RR{
			{Name: gpMsgName("example.com"), Type: 2, Class: dns.ClassIN, TTL: 300,
				Data: gpMsgWireName("ns1.example.com")},
		},
		Additional: []dns.RR{
			{Name: gpMsgName(""), Type: dns.RRTypeOPT, Class: 4096, TTL: 0, Data: nil},
			{Name: gpMsgName("ns1.example.com"), Type: dns.RRTypeA, Class: dns.ClassIN, TTL: 300,
				Data: []byte{9, 9, 9, 9}},
		},
	})

	// 3) Two questions.
	gpEmitMessage("two-q", &dns.Message{
		ID:    7,
		Flags: 0,
		Question: []dns.Question{
			{Name: gpMsgName("a.example.com"), Type: dns.RRTypeA, Class: dns.ClassIN},
			{Name: gpMsgName("b.example.com"), Type: dns.RRTypeAAAA, Class: dns.ClassIN},
		},
	})

	// 4) No question, additional only.
	gpEmitMessage("no-q-additional", &dns.Message{
		ID:    8,
		Flags: 0x8180,
		Additional: []dns.RR{
			{Name: gpMsgName(""), Type: dns.RRTypeOPT, Class: 1232, TTL: 0, Data: []byte{}},
		},
	})

	// 5) Large TXT data (multiple character-strings).
	big := make([]byte, 300)
	for i := range big {
		big[i] = byte(i * 3)
	}
	gpEmitMessage("big-txt", &dns.Message{
		ID:    9,
		Flags: 0x8180,
		Question: []dns.Question{{
			Name: gpMsgName("big.example.com"), Type: dns.RRTypeTXT, Class: dns.ClassIN,
		}},
		Answer: []dns.RR{
			{Name: gpMsgName("big.example.com"), Type: dns.RRTypeTXT, Class: dns.ClassIN, TTL: 1,
				Data: dns.EncodeRDataTXT(big)},
		},
	})

	// 6) Long label and case preservation.
	longLabel := strings.Repeat("a", 63)
	gpEmitMessage("long-label", &dns.Message{
		ID:    10,
		Flags: 0x0100,
		Question: []dns.Question{{
			Name: gpMsgName(longLabel + ".Example.COM"), Type: dns.RRTypeTXT, Class: dns.ClassIN,
		}},
		Answer: []dns.RR{
			{Name: gpMsgName(longLabel + ".Example.COM"), Type: dns.RRTypeTXT, Class: dns.ClassIN, TTL: 0,
				Data: dns.EncodeRDataTXT([]byte("x"))},
		},
	})

	// 7) Header only, zero sections.
	gpEmitMessage("header-only", &dns.Message{})

	// 8) Compression pointer to a suffix in the question.
	gpEmitMessage("compressed-suffix", &dns.Message{
		ID:    11,
		Flags: 0x8180,
		Question: []dns.Question{{
			Name: gpMsgName("x.y.example.com"), Type: dns.RRTypeTXT, Class: dns.ClassIN,
		}},
		Answer: []dns.RR{
			{Name: gpMsgName("y.example.com"), Type: dns.RRTypeTXT, Class: dns.ClassIN, TTL: 5,
				Data: dns.EncodeRDataTXT([]byte("suffix"))},
		},
	})

	// 9: Class/TTL extremes + empty TXT character-string.
	gpEmitMessage("extremes", &dns.Message{
		ID:    0xffff,
		Flags: 0xffff,
		Question: []dns.Question{{
			Name: gpMsgName("e.example.com"), Type: 0xffff, Class: 0xffff,
		}},
		Answer: []dns.RR{
			{Name: gpMsgName("e.example.com"), Type: dns.RRTypeTXT, Class: 0xffff, TTL: 0xffffffff,
				Data: []byte{0}},
		},
	})

	// Malformed wire input (Go MessageFromWireFormat must reject each).
	hdr := func(qd, an int) string {
		return fmt.Sprintf("0000%04x%04x%04x00000000", 0, qd, an)
	}
	gpEmitMalformed(t, "trunc-header", "00000000")
	gpEmitMalformed(t, "qd-missing", hdr(1, 0))
	gpEmitMalformed(t, "qd-truncated-label", hdr(1, 0)+"036162")
	gpEmitMalformed(t, "trailing-byte", hdr(0, 0)+"00")
	gpEmitMalformed(t, "ptr-loop", hdr(1, 0)+"c00c"+"00010001")
	gpEmitMalformed(t, "ptr-range", hdr(1, 0)+"c0ff"+"00010001")
	gpEmitMalformed(t, "reserved-label", hdr(1, 0)+"40616263"+"00010001")
	gpEmitMalformed(t, "rr-rdlen-over", hdr(0, 1)+"00"+"00100001"+"00000000"+"0005"+"aabb")
	gpEmitMalformed(t, "rr-short-fields", hdr(0, 1)+"00"+"00100001")
	tooLong := hdr(1, 0)
	for i := 0; i < 4; i++ {
		tooLong += "3f" + strings.Repeat("61", 63)
	}
	tooLong += "00" + "00010001"
	gpEmitMalformed(t, "name-too-long", tooLong)
}
