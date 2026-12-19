// Go reference vectors for the Goose BLAKE2s + HMAC-BLAKE2s + Noise HKDF module.
// Copied into dnstt/dnstt-client/lib/ by scripts/parity_blake2s.sh, run, removed.
//
// Output:
//   VEC|b|<label>|<datahex>|<digesthex>
//   VEC|m|<label>|<keyhex>|<msghex>|<machex>
//   VEC|h|<label>|<ckhex>|<ikmhex>|<n>|<outputshex|ERR>

package dnstt_client

import (
	"crypto/hmac"
	"encoding/hex"
	"fmt"
	"hash"
	"testing"

	"golang.org/x/crypto/blake2s"
)

func gpB2Hex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func gpB2Pattern(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(seed + byte(i)*7)
	}
	return b
}

func gpB2Sum(data []byte) []byte {
	s := blake2s.Sum256(data)
	return s[:]
}

func gpB2HMAC(key, msg []byte) []byte {
	h := hmac.New(func() hash.Hash {
		b, _ := blake2s.New256(nil)
		return b
	}, key)
	h.Write(msg)
	return h.Sum(nil)
}

func gpB2HKDF(ck, ikm []byte, n int) []byte {
	temp := gpB2HMAC(ck, ikm)
	var out []byte
	var prev []byte
	for i := 1; i <= n; i++ {
		m := append([]byte{}, prev...)
		m = append(m, byte(i))
		prev = gpB2HMAC(temp, m)
		out = append(out, prev...)
	}
	return out
}

func TestGooseParityBlake2s(t *testing.T) {
	// --- BLAKE2s-256: RFC 7693 "abc" plus block-boundary sizes ---
	bLabels := []string{"empty", "abc"}
	bData := [][]byte{{}, []byte("abc")}
	for _, n := range []int{1, 55, 56, 63, 64, 65, 127, 128, 129, 255, 256, 1000} {
		bLabels = append(bLabels, fmt.Sprintf("len-%d", n))
		bData = append(bData, gpB2Pattern(byte(n&0xff), n))
	}
	for i := range bData {
		fmt.Printf("VEC|b|%s|%s|%s\n", bLabels[i],
			hex.EncodeToString(bData[i]), hex.EncodeToString(gpB2Sum(bData[i])))
	}

	// --- HMAC-BLAKE2s ---
	type macCase struct {
		label   string
		key, msg []byte
	}
	macCases := []macCase{
		{"k0-m0", nil, nil},
		{"k0-m1", nil, []byte{0x42}},
		{"k1-m0", []byte{0x0b}, nil},
		{"rfc4231-1", gpB2Hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), []byte("Hi There")},
		{"rfc4231-2", []byte("Jefe"), []byte("what do ya want for nothing?")},
		{"k32-m64", gpB2Pattern(0x10, 32), gpB2Pattern(0x20, 64)},
		{"k63-m100", gpB2Pattern(0x11, 63), gpB2Pattern(0x21, 100)},
		{"k64-m100", gpB2Pattern(0x12, 64), gpB2Pattern(0x22, 100)},
		{"k65-m100", gpB2Pattern(0x13, 65), gpB2Pattern(0x23, 100)},
		{"k100-m0", gpB2Pattern(0x14, 100), nil},
	}
	for _, mc := range macCases {
		fmt.Printf("VEC|m|%s|%s|%s|%s\n", mc.label, hex.EncodeToString(mc.key),
			hex.EncodeToString(mc.msg), hex.EncodeToString(gpB2HMAC(mc.key, mc.msg)))
	}

	// --- Noise HKDF ---
	ck := gpB2Pattern(0x31, 32)
	ikm32 := gpB2Pattern(0x41, 32)
	ikm0 := []byte{}
	for _, tc := range []struct {
		label string
		ck    []byte
		ikm   []byte
		n     int
	}{
		{"n1", ck, ikm32, 1},
		{"n2", ck, ikm32, 2},
		{"n3", ck, ikm32, 3},
		{"n3-empty-ikm", ck, ikm0, 3},
		{"n2-other-ck", gpB2Pattern(0x77, 32), ikm32, 2},
		{"n3-zero-ck", make([]byte, 32), ikm32, 3},
	} {
		out := gpB2HKDF(tc.ck, tc.ikm, tc.n)
		fmt.Printf("VEC|h|%s|%s|%s|%d|%s\n", tc.label, hex.EncodeToString(tc.ck),
			hex.EncodeToString(tc.ikm), tc.n, hex.EncodeToString(out))
	}
	// Invalid output counts -> ERR expected.
	for _, n := range []int{0, 4} {
		fmt.Printf("VEC|h|bad-n%d|%s|%s|%d|ERR\n", n, hex.EncodeToString(ck),
			hex.EncodeToString(ikm32), n)
	}
}
