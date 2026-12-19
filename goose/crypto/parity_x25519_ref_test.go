// Go reference vectors for the Goose X25519 module.
// Copied into dnstt/dnstt-client/lib/ by scripts/parity_x25519.sh, run, removed.
//
// Output: VEC|x|<label>|<scalarhex>|<pointhex>|<outhex|ERR>

package dnstt_client

import (
	"encoding/hex"
	"fmt"
	"testing"

	"golang.org/x/crypto/curve25519"
)

func gpXHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func gpXPattern(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(seed + byte(i)*7)
	}
	return b
}

func gpEmitX(label string, scalar, point []byte) {
	expect := "ERR"
	out, err := curve25519.X25519(scalar, point)
	if err == nil {
		expect = hex.EncodeToString(out)
	}
	fmt.Printf("VEC|x|%s|%s|%s|%s\n", label, hex.EncodeToString(scalar),
		hex.EncodeToString(point), expect)
}

func TestGooseParityX25519(t *testing.T) {
	base := gpXHex("0900000000000000000000000000000000000000000000000000000000000000")

	// RFC 7748 section 5.2.
	gpEmitX("rfc7748-1",
		gpXHex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
		gpXHex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))
	gpEmitX("rfc7748-2",
		gpXHex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
		gpXHex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"))
	// RFC 7748 section 5.2 iteration step 1 (k = X25519(k, u)), k = u = 9.
	gpEmitX("rfc7748-iter1", base, base)

	// RFC 7748 section 6.1 Diffie-Hellman.
	alicePriv := gpXHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	bobPriv := gpXHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	alicePub, _ := curve25519.X25519(alicePriv, base)
	bobPub, _ := curve25519.X25519(bobPriv, base)
	gpEmitX("alice-pub", alicePriv, base)
	gpEmitX("bob-pub", bobPriv, base)
	gpEmitX("shared-ab", alicePriv, bobPub)
	gpEmitX("shared-ba", bobPriv, alicePub)

	// Deterministic random pairs.
	for i := 0; i < 12; i++ {
		scalar := gpXPattern(byte(i*13+1), 32)
		point := gpXPattern(byte(i*17+80), 32)
		gpEmitX(fmt.Sprintf("rnd-%d", i), scalar, point)
	}

	// Scalar edge values (clamping exercised).
	gpEmitX("scalar-zero", make([]byte, 32), base)
	gpEmitX("scalar-ff", gpXHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), base)
	gpEmitX("scalar-01", gpXHex("0100000000000000000000000000000000000000000000000000000000000000"), base)

	// Low-order points: Go returns an error (all-zero shared secret).
	gpEmitX("low-zero", alicePriv, make([]byte, 32))
	gpEmitX("low-one", alicePriv, gpXHex("0100000000000000000000000000000000000000000000000000000000000000"))
	gpEmitX("low-order2", alicePriv, gpXHex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"))
	gpEmitX("low-order3", alicePriv, gpXHex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"))
}
