// Go reference vectors for the Goose ChaCha20-Poly1305 / Poly1305 module.
// Copied into dnstt/dnstt-client/lib/ by scripts/parity_aead.sh, run, removed.
//
// Output:
//   VEC|c|<label>|<keyhex>|<counter>|<noncehex>|<blockhex>
//   VEC|p|<label>|<keyhex>|<msghex>|<taghex>
//   VEC|s|<label>|<keyhex>|<noncehex>|<aadhex>|<pthex>|<sealedhex>
//   VEC|o|<label>|<keyhex>|<noncehex>|<aadhex>|<sealedhex>|<pthex|ERR>

package dnstt_client

import (
	"encoding/hex"
	"fmt"
	"testing"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/poly1305"
)

func gpHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func gpPattern(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(seed + byte(i)*7)
	}
	return b
}

func gpEmitBlock(label string, key, nonce []byte, counter uint32) {
	c, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		panic(err)
	}
	c.SetCounter(counter)
	out := make([]byte, 64)
	c.XORKeyStream(out, out)
	fmt.Printf("VEC|c|%s|%s|%d|%s|%s\n", label, hex.EncodeToString(key), counter,
		hex.EncodeToString(nonce), hex.EncodeToString(out))
}

func gpEmitPoly(label string, key, msg []byte) {
	var tag [16]byte
	poly1305.Sum(&tag, msg, (*[32]byte)(key))
	fmt.Printf("VEC|p|%s|%s|%s|%s\n", label, hex.EncodeToString(key),
		hex.EncodeToString(msg), hex.EncodeToString(tag[:]))
}

func gpEmitSeal(label string, key, nonce, aad, pt []byte) []byte {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	sealed := aead.Seal(nil, nonce, pt, aad)
	fmt.Printf("VEC|s|%s|%s|%s|%s|%s|%s\n", label, hex.EncodeToString(key),
		hex.EncodeToString(nonce), hex.EncodeToString(aad),
		hex.EncodeToString(pt), hex.EncodeToString(sealed))
	return sealed
}

func gpEmitOpen(label string, key, nonce, aad, sealed []byte) {
	expect := "ERR"
	aead, err := chacha20poly1305.New(key)
	if err == nil {
		pt, oerr := aead.Open(nil, nonce, sealed, aad)
		if oerr == nil {
			expect = hex.EncodeToString(pt)
		}
	}
	fmt.Printf("VEC|o|%s|%s|%s|%s|%s|%s\n", label, hex.EncodeToString(key),
		hex.EncodeToString(nonce), hex.EncodeToString(aad),
		hex.EncodeToString(sealed), expect)
}

func TestGooseParityAead(t *testing.T) {
	// RFC 8439 section 2.3.2 ChaCha20 block, counter 1.
	rfcKey := gpHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	rfcNonce := gpHex("000000090000004a00000000")
	gpEmitBlock("rfc8439-2.3.2", rfcKey, rfcNonce, 1)
	gpEmitBlock("seed-block0", gpPattern(0x11, 32), gpPattern(0x22, 12), 0)
	gpEmitBlock("seed-block7", gpPattern(0x33, 32), gpPattern(0x44, 12), 7)
	gpEmitBlock("seed-bigctr", gpPattern(0x55, 32), gpPattern(0x66, 12), 0xfffffffe)

	// RFC 8439 section 2.5.2 Poly1305.
	gpEmitPoly("rfc8439-2.5.2",
		gpHex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"),
		[]byte("Cryptographic Forum Research Group"))
	gpEmitPoly("seed-poly-0", gpPattern(0x01, 32), nil)
	gpEmitPoly("seed-poly-15", gpPattern(0x02, 32), gpPattern(0x90, 15))
	gpEmitPoly("seed-poly-16", gpPattern(0x03, 32), gpPattern(0x91, 16))
	gpEmitPoly("seed-poly-17", gpPattern(0x04, 32), gpPattern(0x92, 17))
	gpEmitPoly("seed-poly-64", gpPattern(0x05, 32), gpPattern(0x93, 64))
	gpEmitPoly("seed-poly-100", gpPattern(0x06, 32), gpPattern(0x94, 100))
	gpEmitPoly("seed-poly-255", gpPattern(0x07, 32), gpPattern(0x95, 255))

	// RFC 8439 section 2.8.2 AEAD.
	aeadKey := gpHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	aeadNonce := gpHex("070000004041424344454647")
	aeadAad := gpHex("50515253c0c1c2c3c4c5c6c7")
	aeadPt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	rfcSealed := gpEmitSeal("rfc8439-2.8.2", aeadKey, aeadNonce, aeadAad, aeadPt)
	gpEmitOpen("rfc8439-open", aeadKey, aeadNonce, aeadAad, rfcSealed)

	// Sizes across block/tag boundaries, empty AAD and empty plaintext.
	sealedCases := []struct {
		label string
		aadN  int
		ptN   int
		seed  byte
	}{
		{"empty-all", 0, 0, 1},
		{"aad-only", 10, 0, 2},
		{"pt-1", 0, 1, 3},
		{"pt-15", 5, 15, 4},
		{"pt-16", 0, 16, 5},
		{"pt-17", 7, 17, 6},
		{"pt-63", 16, 63, 7},
		{"pt-64", 0, 64, 8},
		{"pt-65", 31, 65, 9},
		{"pt-255", 0, 255, 10},
		{"pt-256", 1, 256, 11},
		{"pt-300", 48, 300, 12},
		{"pt-1024", 33, 1024, 13},
	}
	var sealedByLabel = map[string][]byte{}
	keyByLabel := map[string][]byte{}
	nonceByLabel := map[string][]byte{}
	aadByLabel := map[string][]byte{}
	for _, sc := range sealedCases {
		key := gpPattern(sc.seed, 32)
		nonce := gpPattern(byte(sc.seed+0x40), 12)
		aad := gpPattern(byte(sc.seed+0x80), sc.aadN)
		pt := gpPattern(byte(sc.seed+0xc0), sc.ptN)
		sealedByLabel[sc.label] = gpEmitSeal(sc.label, key, nonce, aad, pt)
		keyByLabel[sc.label] = key
		nonceByLabel[sc.label] = nonce
		aadByLabel[sc.label] = aad
		gpEmitOpen(sc.label+"-open", key, nonce, aad, sealedByLabel[sc.label])
	}

	// Tamper and auth-failure vectors.
	base := sealedByLabel["pt-65"]
	bad := append([]byte{}, base...)
	bad[0] ^= 0x01
	gpEmitOpen("bad-ct-flip", keyByLabel["pt-65"], nonceByLabel["pt-65"], aadByLabel["pt-65"], bad)
	bad2 := append([]byte{}, base...)
	bad2[len(bad2)-1] ^= 0x80
	gpEmitOpen("bad-tag-flip", keyByLabel["pt-65"], nonceByLabel["pt-65"], aadByLabel["pt-65"], bad2)
	gpEmitOpen("bad-truncated", keyByLabel["pt-65"], nonceByLabel["pt-65"], aadByLabel["pt-65"], base[:15])
	wrongNonce := append([]byte{}, nonceByLabel["pt-65"]...)
	wrongNonce[0] ^= 0x01
	gpEmitOpen("bad-nonce", keyByLabel["pt-65"], wrongNonce, aadByLabel["pt-65"], base)
	wrongAad := append([]byte{}, aadByLabel["pt-65"]...)
	wrongAad[0] ^= 0x01
	gpEmitOpen("bad-aad", keyByLabel["pt-65"], nonceByLabel["pt-65"], wrongAad, base)
	wrongKey := append([]byte{}, keyByLabel["pt-65"]...)
	wrongKey[0] ^= 0x01
	gpEmitOpen("bad-key", wrongKey, nonceByLabel["pt-65"], aadByLabel["pt-65"], base)
	gpEmitOpen("bad-empty-sealed", keyByLabel["pt-65"], nonceByLabel["pt-65"], aadByLabel["pt-65"], nil)
}
