package bus

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Noise_NNpsk0_25519_AESGCM_SHA256 (Noise rev 34), hand-rolled because the standard library has no Noise
const protocolName = "Noise_NNpsk0_25519_AESGCM_SHA256"

var errDecrypt = errors.New("noise: decrypt failed")

type cipherState struct {
	aead cipher.AEAD
	n    uint64
}

func newCipherState(k []byte) *cipherState {
	b, err := aes.NewCipher(k)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return &cipherState{aead: g}
}

func (c *cipherState) nonce() []byte {
	var nb [12]byte
	binary.BigEndian.PutUint64(nb[4:], c.n)
	c.n++
	return nb[:]
}

func (c *cipherState) seal(dst, ad, pt []byte) []byte { return c.aead.Seal(dst, c.nonce(), pt, ad) }

func (c *cipherState) open(dst, ad, ct []byte) ([]byte, error) {
	pt, err := c.aead.Open(dst, c.nonce(), ct, ad)
	if err != nil {
		return nil, errDecrypt
	}
	return pt, nil
}

type symmetricState struct {
	ck, h []byte
	cs    *cipherState
}

func newSymmetricState(prologue []byte) *symmetricState {
	// The name is exactly HASHLEN bytes, so Noise uses it as h directly instead of hashing it
	s := &symmetricState{h: []byte(protocolName)}
	s.ck = s.h
	s.mixHash(prologue)
	return s
}

func hmacSHA256(key []byte, data ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

// Noise's HKDF, not RFC 5869's: outputs are chained from the HMAC of ck with no salt/info step
func noiseHKDF(ck, ikm []byte, n int) [][]byte {
	temp := hmacSHA256(ck, ikm)
	out := [][]byte{hmacSHA256(temp, []byte{1})}
	for i := 2; i <= n; i++ {
		out = append(out, hmacSHA256(temp, out[i-2], []byte{byte(i)}))
	}
	return out
}

func (s *symmetricState) mixHash(data []byte) {
	d := sha256.New()
	d.Write(s.h)
	d.Write(data)
	s.h = d.Sum(nil)
}

func (s *symmetricState) mixKey(ikm []byte) {
	o := noiseHKDF(s.ck, ikm, 2)
	s.ck, s.cs = o[0], newCipherState(o[1])
}

func (s *symmetricState) mixKeyAndHash(ikm []byte) {
	o := noiseHKDF(s.ck, ikm, 3)
	s.ck = o[0]
	s.mixHash(o[1])
	s.cs = newCipherState(o[2])
}

func (s *symmetricState) encryptAndHash(pt []byte) []byte {
	ct := pt
	if s.cs != nil {
		ct = s.cs.seal(nil, s.h, pt)
	}
	s.mixHash(ct)
	return ct
}

func (s *symmetricState) decryptAndHash(ct []byte) ([]byte, error) {
	pt := ct
	if s.cs != nil {
		var err error
		if pt, err = s.cs.open(nil, s.h, ct); err != nil {
			return nil, err
		}
	}
	s.mixHash(ct)
	return pt, nil
}

func (s *symmetricState) split() (*cipherState, *cipherState) {
	o := noiseHKDF(s.ck, nil, 2)
	return newCipherState(o[0]), newCipherState(o[1])
}
