package bus

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"testing/iotest"
	"time"
)

func raw(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return c, bufio.NewReader(c)
}

func TestHandlerDisconnectMidCall(t *testing.T) {
	addr := start(t, ServerOptions{})
	h, hr := raw(t, addr)
	h.Write(Encode(SUB, 0, "work", nil))
	time.Sleep(settle)
	a := client(t, addr, Options{})
	done := make(chan error, 1)
	go func() { _, err := a.Call("work", []byte("[]")); done <- err }()
	if f, err := readFrame(hr, DefaultMaxFrame); err != nil || f[4] != REQ {
		t.Fatal("handler never got the request", err)
	}
	h.Close()
	if err := <-done; err == nil || err.Error() != "handler disconnected" {
		t.Fatalf("got %v", err)
	}
}

func TestReadFrameOneByteAtATime(t *testing.T) {
	var wire []byte
	frames := [][]byte{Encode(PUB, 0, "tick", []byte("[1]")), Encode(REQ, 7, "add", []byte("[1,2]")), Encode(RES, 7, "", nil)}
	for _, f := range frames {
		wire = append(wire, f...)
	}
	r := bufio.NewReaderSize(iotest.OneByteReader(bytes.NewReader(wire)), 16)
	for _, want := range frames {
		if got, err := readFrame(r, DefaultMaxFrame); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("got %q %v, want %q", got, err, want)
		}
	}
}

func TestServerOneByteAtATime(t *testing.T) {
	addr := start(t, ServerOptions{})
	got := make(chan string, 1)
	client(t, addr, Options{}).On("tick", func(b []byte) ([]byte, error) { got <- string(b); return nil, nil })
	time.Sleep(settle)
	c, _ := raw(t, addr)
	for _, b := range Encode(PUB, 1, "tick", []byte("pubid-01"), []byte("[42]")) {
		c.Write([]byte{b})
		time.Sleep(time.Millisecond)
	}
	select {
	case b := <-got:
		if b != "[42]" {
			t.Fatalf("got %q", b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("frame never delivered")
	}
}

func TestOversizedFrameClosesConn(t *testing.T) {
	addr := start(t, ServerOptions{MaxFrame: 1024})
	c, r := raw(t, addr)
	var h [Head]byte
	binary.BigEndian.PutUint32(h[:], 2000)
	h[4] = PUB
	c.Write(h[:])
	assertClosed(t, r)
}

func TestBadTopicLenClosesConn(t *testing.T) {
	addr := start(t, ServerOptions{})
	c, r := raw(t, addr)
	f := Encode(PUB, 0, "ab", nil)
	f[9] = 200
	c.Write(f)
	assertClosed(t, r)
}

// Windows may report a reset rather than EOF, so any non-timeout error counts as closed
func assertClosed(t *testing.T, r *bufio.Reader) {
	t.Helper()
	_, err := r.ReadByte()
	if ne, ok := err.(net.Error); err == nil || ok && ne.Timeout() {
		t.Fatal("connection stayed open", err)
	}
}
