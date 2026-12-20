package bus

import (
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// SUB is fire-and-forget, so give the server a moment to register it before relying on it
const settle = 50 * time.Millisecond

func start(t *testing.T, o ServerOptions) string {
	t.Helper()
	s, err := Listen("127.0.0.1:0", o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s.Addr().String()
}

func client(t *testing.T, addr string, o Options) *Client {
	t.Helper()
	c, err := Connect(addr, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func echo(b []byte) ([]byte, error) { return b, nil }

func TestFanoutExcludesSender(t *testing.T) {
	addr := start(t, ServerOptions{})
	var got [3]atomic.Int32
	cs := make([]*Client, 3)
	for i := range cs {
		cs[i] = client(t, addr, Options{}).On("t", func([]byte) ([]byte, error) { got[i].Add(1); return nil, nil })
	}
	time.Sleep(settle)
	cs[0].Emit("t", []byte("[1]"))
	time.Sleep(settle)
	// The sender sees its own emit once via the local fast path, never echoed back by the server
	for i := range got {
		if n := got[i].Load(); n != 1 {
			t.Fatalf("client %d got %d", i, n)
		}
	}
}

func TestRoundRobin(t *testing.T) {
	addr := start(t, ServerOptions{})
	var hits [2]atomic.Int32
	for i := range hits {
		client(t, addr, Options{}).On("add", func([]byte) ([]byte, error) { hits[i].Add(1); return []byte("3"), nil })
	}
	a := client(t, addr, Options{})
	time.Sleep(settle)
	for range 4 {
		if r, err := a.Call("add", []byte("[1,2]")); err != nil || string(r) != "3" {
			t.Fatal(r, err)
		}
	}
	if hits[0].Load() != 2 || hits[1].Load() != 2 {
		t.Fatalf("uneven: %d %d", hits[0].Load(), hits[1].Load())
	}
}

func TestConcurrentCalls(t *testing.T) {
	addr := start(t, ServerOptions{})
	client(t, addr, Options{}).On("echo", echo)
	a := client(t, addr, Options{})
	time.Sleep(settle)
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := range 1000 {
		wg.Go(func() {
			want := "[" + strconv.Itoa(i) + "]"
			if r, err := a.Call("echo", []byte(want)); err != nil || string(r) != want {
				bad.Add(1)
			}
		})
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d calls got the wrong answer", bad.Load())
	}
}

func callErr(t *testing.T, a *Client, topic, want string) {
	t.Helper()
	if _, err := a.Call(topic, []byte("[]")); err == nil || err.Error() != want {
		t.Fatalf("want %q, got %v", want, err)
	}
}

func TestHandlerError(t *testing.T) {
	addr := start(t, ServerOptions{})
	client(t, addr, Options{}).On("boom", func([]byte) ([]byte, error) { return nil, errors.New("kaboom") })
	client(t, addr, Options{}).On("panic", func([]byte) ([]byte, error) { panic("oops") })
	a := client(t, addr, Options{})
	time.Sleep(settle)
	callErr(t, a, "boom", "kaboom")
	callErr(t, a, "panic", "oops")
}

func TestNoHandler(t *testing.T) {
	callErr(t, client(t, start(t, ServerOptions{}), Options{}), "nobody", "no handler for nobody")
}

func TestTimeout(t *testing.T) {
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	slow := func([]byte) ([]byte, error) { <-block; return nil, nil }
	ttl := start(t, ServerOptions{PendingTTL: 100 * time.Millisecond})
	plain := start(t, ServerOptions{})
	client(t, ttl, Options{}).On("slow", slow)
	client(t, plain, Options{}).On("slow", slow)
	time.Sleep(settle)
	callErr(t, client(t, ttl, Options{}), "slow", "timeout")
	callErr(t, client(t, plain, Options{Timeout: 100 * time.Millisecond}), "slow", "timeout")
}
