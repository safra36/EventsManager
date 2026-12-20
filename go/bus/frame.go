package bus

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
)

// Wire format: [u32 len][u8 type][u32 rid][u8 topicLen][topic][body], len counts everything after itself
// PEER, LOAD: broker <-> broker. CLUSTER, REDIRECT: broker -> client. DRAIN: client -> broker.
const (
	SUB byte = 1 + iota
	UNSUB
	PUB
	REQ
	RES
	ERR
	PEER
	CLUSTER
	REDIRECT
	DRAIN
	LOAD
)

const (
	Head            = 10
	DefaultMaxFrame = 16 << 20
	// Set by a broker on a REQ it forwards a second time, so a request is rerouted at most once; never sent to clients
	REROUTED byte = 0x80
	// PUB bodies start with the publisher's 8-byte id; rid carries its sequence number, used for dedup
	pubIDLen = 8
)

var (
	errFrameLen = errors.New("bad frame length")
	errTopicLen = errors.New("bad topic length")
)

// The body may be given in parts, so a PUB's publisher id needs no separate concatenation
func Encode(typ byte, rid uint32, topic string, body ...[]byte) []byte {
	if len(topic) > 255 {
		panic("topic longer than 255 bytes")
	}
	n := Head + len(topic)
	for _, p := range body {
		n += len(p)
	}
	b := make([]byte, n)
	binary.BigEndian.PutUint32(b, uint32(len(b)-4))
	b[4] = typ
	binary.BigEndian.PutUint32(b[5:], rid)
	b[9] = byte(len(topic))
	at := Head + copy(b[Head:], topic)
	for _, p := range body {
		at += copy(b[at:], p)
	}
	return b
}

func ridOf(f []byte) uint32     { return binary.BigEndian.Uint32(f[5:]) }
func setRid(f []byte, r uint32) { binary.BigEndian.PutUint32(f[5:], r) }
func topicOf(f []byte) []byte   { return f[Head : Head+int(f[9])] }
func bodyOf(f []byte) []byte    { return f[Head+int(f[9]):] }

// Each frame gets its own buffer so the server can forward it and rewrite the rid without copying again
func readFrame(r *bufio.Reader, max int) ([]byte, error) {
	h, err := r.Peek(4)
	if err != nil {
		return nil, err
	}
	// Checked before allocating so a hostile length can't force a huge allocation
	n := int64(binary.BigEndian.Uint32(h)) + 4
	if n < Head || n > int64(max) {
		return nil, errFrameLen
	}
	f := make([]byte, n)
	if _, err := io.ReadFull(r, f); err != nil {
		return nil, err
	}
	if int(f[9]) > len(f)-Head {
		return nil, errTopicLen
	}
	return f, nil
}
