// Go reference vectors for the Goose port of weightedlist.go + dnsNameCapacity.
//
// Copied into dnstt/dnstt-client/lib/ by scripts/parity_select.sh, run, and
// removed — the submodule is never modified.
//
// Output (pipe-delimited):
//   VEC|w|<label>|<spec_hex>|<ERR | labelhex=weight;...>
//   VEC|c|<label>|<domain_hex>|<capacity|ERR>
//   VEC|s|<label>|<weights_hex>|<rand_hex>|<index|ERR>

package dnstt_client

import (
	"bytes"
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func gooseParitySelectWeighted(label, spec string) {
	weights, labels, err := parseWeightedList(spec)
	expect := "ERR"
	if err == nil {
		var parts []string
		for i := range weights {
			parts = append(parts, hex.EncodeToString([]byte(labels[i]))+"="+fmt.Sprint(weights[i]))
		}
		expect = strings.Join(parts, ";")
	}
	fmt.Printf("VEC|w|%s|%s|%s\n", label, hex.EncodeToString([]byte(spec)), expect)
}

func gooseParitySelectCapacity(label, domain string) {
	n, err := dns.ParseName(domain)
	expect := "ERR"
	if err == nil {
		expect = fmt.Sprint(dnsNameCapacity(n))
	}
	fmt.Printf("VEC|c|%s|%s|%s\n", label, hex.EncodeToString([]byte(domain)), expect)
}

func gooseParitySelectSample(label string, weights []uint32, stream []byte) {
	orig := crand.Reader
	defer func() { crand.Reader = orig }()
	var wb bytes.Buffer
	for _, w := range weights {
		_ = binary.Write(&wb, binary.BigEndian, w)
	}
	expect := "ERR"
	func() {
		defer func() {
			if r := recover(); r != nil {
				expect = "ERR"
			}
		}()
		crand.Reader = bytes.NewReader(stream)
		expect = fmt.Sprint(sampleWeighted(weights))
	}()
	fmt.Printf("VEC|s|%s|%s|%s|%s\n", label, hex.EncodeToString(wb.Bytes()),
		hex.EncodeToString(stream), expect)
}

func gooseParityRand63(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

func TestGooseParitySelect(t *testing.T) {
	// --- parseWeightedList() ---
	good := []string{
		"a",
		"apple",
		"1*apple",
		"apple,2*carrot,1*apple",
		`\a`,
		`\*`,
		`\,`,
		`3\*apple\,car\rot,100*orange`,
		"3*Firefox,2*Chrome,1*iOS",
		"0*a,5*b",
		"0100*x,1*y",
		"4294967295*x,1*y",
	}
	bad := []string{
		"",
		"apple*1",
		",",
		",apple",
		"apple,",
		"apple,,carrot",
		"*",
		"**",
		"5*apple*5",
		"-5*apple",
		"5.5*apple",
		"5*",
		"5*a,",
		"+5*a",
		"4294967296*x",
	}
	wi := 0
	for _, spec := range append(append([]string{}, good...), bad...) {
		gooseParitySelectWeighted(fmt.Sprintf("w%d", wi), spec)
		wi++
	}

	// --- dnsNameCapacity() ---
	caps := []string{
		"",
		"com",
		"example.com",
		"t.example.com",
		"a.b.c.d.e.f",
		"slowdns.fikystore.my.id",
		"UPPER.Case.MiXeD.com",
		"example.com.",
		strings.Repeat("a", 63) + ".example.com",
		strings.Repeat("ab", 30) + ".example.com",
	}
	ci := 0
	for _, domain := range caps {
		gooseParitySelectCapacity(fmt.Sprintf("c%d", ci), domain)
		ci++
	}

	// --- sampleWeighted() ---
	zero8 := make([]byte, 8)
	val1 := gooseParityRand63(1)
	val5 := gooseParityRand63(5)
	val7 := gooseParityRand63(7)
	val9 := gooseParityRand63(9)
	valBig := gooseParityRand63(0x7fffffffffffffff)

	type sampleCase struct {
		weights []uint32
		stream  []byte
	}
	samples := []sampleCase{
		{[]uint32{1}, zero8},
		{[]uint32{1, 0, 0, 0, 1}, zero8},
		{[]uint32{1, 0, 0, 0, 1}, val1},
		{[]uint32{3, 5, 2}, zero8},
		{[]uint32{3, 5, 2}, gooseParityRand63(2)},
		{[]uint32{3, 5, 2}, gooseParityRand63(3)},
		{[]uint32{3, 5, 2}, gooseParityRand63(7)},
		{[]uint32{3, 5, 2}, gooseParityRand63(8)},
		{[]uint32{3, 5, 2}, val9},
		{[]uint32{3, 5, 2}, valBig},
		{[]uint32{4}, val7},
		{[]uint32{2, 2}, val5},
		{[]uint32{0xffffffff, 1}, zero8},
		{[]uint32{0xffffffff, 1}, valBig},
		{[]uint32{0xffffffff, 0xffffffff}, valBig},
		// sum=3: 2^63%3=2, max=2^63-3, so v=2^63-1 is rejected once then 5 is used.
		{[]uint32{1, 1, 1}, append(gooseParityRand63(0x7fffffffffffffff), val5...)},
		// rejected draw then RNG exhausted -> Go panics.
		{[]uint32{1, 1, 1}, gooseParityRand63(0x7fffffffffffffff)},
		// zero total weight -> Go panics.
		{[]uint32{}, zero8},
		{[]uint32{0}, zero8},
		{[]uint32{0, 0, 0}, zero8},
	}
	si := 0
	for _, sc := range samples {
		gooseParitySelectSample(fmt.Sprintf("s%d", si), sc.weights, sc.stream)
		si++
	}
}
