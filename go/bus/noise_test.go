package bus

import (
	"bytes"
	"testing"
	"time"
)

var (
	testKey  = bytes.Repeat([]byte{7}, 32)
	otherKey = bytes.Repeat([]byte{8}, 32)
)

func TestNoiseHappyPath(t *testing.T) {
	addr := start(t, ServerOptions{PSK: testKey})
	got := make(chan string, 1)
	client(t, addr, Options{PSK: testKey}).
		On("echo", echo).
		On("tick", func(b []byte) ([]byte, error) { got <- string(b); return nil, nil })
	a := client(t, addr, Options{PSK: testKey})
	time.Sleep(settle)
	a.Emit("tick", []byte("[1]"))
	if r, err := a.Call("echo", []byte("[2]")); err != nil || string(r) != "[2]" {
		t.Fatal(r, err)
	}
	select {
	case b := <-got:
		if b != "[1]" {
			t.Fatalf("got %q", b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pub never delivered")
	}
}

func TestNoiseWrongKey(t *testing.T) {
	addr := start(t, ServerOptions{PSK: testKey})
	if c, err := Connect(addr, Options{PSK: otherKey}); err == nil {
		c.Close()
		t.Fatal("wrong key accepted")
	}
	// The server must still serve correctly keyed clients afterwards
	callErr(t, client(t, addr, Options{PSK: testKey}), "nobody", "no handler for nobody")
}

func TestNoiseUnknownIdentity(t *testing.T) {
	seen := make(chan string, 1)
	addr := start(t, ServerOptions{
		PSKLookup: func(id string) []byte {
			if id == "alice" {
				return testKey
			}
			return nil
		},
		Authorize: func(id, op, topic string) bool { seen <- id; return true },
	})
	if c, err := Connect(addr, Options{PSK: testKey, Identity: "bob"}); err == nil {
		c.Close()
		t.Fatal("unknown identity accepted")
	}
	a := client(t, addr, Options{PSK: testKey, Identity: "alice"})
	callErr(t, a, "nobody", "no handler for nobody")
	if id := <-seen; id != "alice" {
		t.Fatalf("authorize saw identity %q", id)
	}
}

func TestNoisePlainClientDropped(t *testing.T) {
	c, r := raw(t, start(t, ServerOptions{PSK: testKey}))
	c.Write(Encode(SUB, 0, "t", nil))
	assertClosed(t, r)
}

func TestNoiseTamperedRecord(t *testing.T) {
	c, r := raw(t, start(t, ServerOptions{PSK: testKey}))
	send, _, err := clientHandshake(c, r, testKey, "client")
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	ct := send.seal(nil, nil, Encode(SUB, 0, "t", nil))
	ct[3] ^= 1
	c.Write(withLen(ct))
	assertClosed(t, r)
}

func TestNoiseLargeFrame(t *testing.T) {
	addr := start(t, ServerOptions{PSK: testKey})
	client(t, addr, Options{PSK: testKey}).On("echo", echo)
	a := client(t, addr, Options{PSK: testKey})
	time.Sleep(settle)
	body := make([]byte, 1<<20)
	for i := range body {
		body[i] = byte('a' + i%26)
	}
	if r, err := a.Call("echo", body); err != nil || !bytes.Equal(r, body) {
		t.Fatalf("1MB echo failed: %v (got %d bytes)", err, len(r))
	}
}
