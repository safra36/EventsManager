package bus

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"time"
)

const (
	pskLen           = 32
	maxHandshakeMsg  = 1024
	handshakeTimeout = 10 * time.Second
)

func ParsePSK(s string) ([]byte, error) {
	k, err := hex.DecodeString(s)
	if err != nil || len(k) != pskLen {
		return nil, errors.New("psk must be 64 hex characters (32 bytes)")
	}
	return k, nil
}

// Identity travels in the clear but is bound through the prologue, so tampering with it breaks the handshake
func prologue(hello []byte) []byte { return append([]byte("eventsmanager/1"), hello...) }

func withLen(m []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...)
}

func readMsg(r *bufio.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(l[:])
	if n > maxHandshakeMsg {
		return nil, errHandshake
	}
	m := make([]byte, n)
	_, err := io.ReadFull(r, m)
	return m, err
}

// Returns the initiator's (send, recv) ciphers
func clientHandshake(c net.Conn, r *bufio.Reader, psk []byte, identity string) (*cipherState, *cipherState, error) {
	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	hello := append([]byte{byte(len(identity))}, identity...)
	hs := newHandshake(psk, prologue(hello), e)
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	if _, err := c.Write(append(hello, withLen(hs.writeM1(nil))...)); err != nil {
		return nil, nil, err
	}
	m2, err := readMsg(r)
	if err != nil {
		return nil, nil, err
	}
	if _, err := hs.readM2(m2); err != nil {
		return nil, nil, err
	}
	c.SetDeadline(time.Time{})
	send, recv := hs.ss.split()
	return send, recv, nil
}

// keyFor returns nil to reject an identity
func serverHandshake(c net.Conn, r *bufio.Reader, keyFor func(string) []byte) (string, *cipherState, *cipherState, error) {
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	n, err := r.ReadByte()
	if err != nil {
		return "", nil, nil, err
	}
	hello := make([]byte, 1+int(n))
	hello[0] = n
	if _, err := io.ReadFull(r, hello[1:]); err != nil {
		return "", nil, nil, err
	}
	id := string(hello[1:])
	key := keyFor(id)
	if len(key) != pskLen {
		return "", nil, nil, errHandshake
	}
	m1, err := readMsg(r)
	if err != nil {
		return "", nil, nil, err
	}
	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, nil, err
	}
	hs := newHandshake(key, prologue(hello), e)
	if _, err := hs.readM1(m1); err != nil {
		return "", nil, nil, err
	}
	m2, err := hs.writeM2(nil)
	if err != nil {
		return "", nil, nil, err
	}
	if _, err := c.Write(withLen(m2)); err != nil {
		return "", nil, nil, err
	}
	c.SetDeadline(time.Time{})
	recv, send := hs.ss.split()
	return id, send, recv, nil
}
