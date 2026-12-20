package bus

import (
	"crypto/ecdh"
	"errors"
)

var errHandshake = errors.New("noise: handshake failed")

// NNpsk0: -> psk, e   <- e, ee
type handshake struct {
	ss  *symmetricState
	psk []byte
	e   *ecdh.PrivateKey
	re  *ecdh.PublicKey
}

func newHandshake(psk, prologue []byte, e *ecdh.PrivateKey) *handshake {
	return &handshake{ss: newSymmetricState(prologue), psk: psk, e: e}
}

// In psk handshakes Noise mixes each e into the key as well as the hash, so the payload after it is encrypted
func (hs *handshake) writeE() []byte {
	pub := hs.e.PublicKey().Bytes()
	hs.ss.mixHash(pub)
	hs.ss.mixKey(pub)
	return pub
}

func (hs *handshake) readE(m []byte) (err error) {
	if len(m) < 32+16 {
		return errHandshake
	}
	if hs.re, err = ecdh.X25519().NewPublicKey(m[:32]); err != nil {
		return errHandshake
	}
	hs.ss.mixHash(m[:32])
	hs.ss.mixKey(m[:32])
	return nil
}

func (hs *handshake) ee() error {
	dh, err := hs.e.ECDH(hs.re)
	if err != nil {
		return errHandshake
	}
	hs.ss.mixKey(dh)
	return nil
}

func (hs *handshake) writeM1(payload []byte) []byte {
	hs.ss.mixKeyAndHash(hs.psk)
	return append(hs.writeE(), hs.ss.encryptAndHash(payload)...)
}

func (hs *handshake) readM1(m []byte) ([]byte, error) {
	hs.ss.mixKeyAndHash(hs.psk)
	if err := hs.readE(m); err != nil {
		return nil, err
	}
	return hs.ss.decryptAndHash(m[32:])
}

func (hs *handshake) writeM2(payload []byte) ([]byte, error) {
	pub := hs.writeE()
	if err := hs.ee(); err != nil {
		return nil, err
	}
	return append(pub, hs.ss.encryptAndHash(payload)...), nil
}

func (hs *handshake) readM2(m []byte) ([]byte, error) {
	if err := hs.readE(m); err != nil {
		return nil, err
	}
	if err := hs.ee(); err != nil {
		return nil, err
	}
	return hs.ss.decryptAndHash(m[32:])
}
