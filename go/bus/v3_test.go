package bus

import (
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func capBroker(t *testing.T, capacity float64, peers ...string) *Server {
	t.Helper()
	s, err := Listen("127.0.0.1:0", ServerOptions{Cluster: &ClusterOptions{Peers: peers, Interval: 200 * time.Millisecond, Capacity: capacity}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func trio(t *testing.T) (*Server, *Server, *Server) {
	A := capBroker(t, 1)
	B, C := capBroker(t, 1, addr(A)), capBroker(t, 1, addr(A))
	mesh(t, 2, A, B, C)
	return A, B, C
}

func on(c *Client, s *Server) bool { return strings.HasSuffix(c.Broker(), ":"+port(s)) }

// A publisher streams numbered messages while it and all its subscribers get redirected
func TestRedirectWindow(t *testing.T) {
	A, _, _ := trio(t)
	m := modes[0]
	pub := m.connect(t, A)
	time.Sleep(300 * time.Millisecond)
	const max = 200000
	counts := make([][]atomic.Int32, 20)
	subs := make([]*Client, 20)
	for i := range subs {
		counts[i] = make([]atomic.Int32, max)
		subs[i] = m.connect(t, A).On("seq", func(b []byte) ([]byte, error) {
			if n, err := strconv.Atoi(string(b[1 : len(b)-1])); err == nil && n < max {
				counts[i][n].Add(1)
			}
			return nil, nil
		})
	}
	time.Sleep(300 * time.Millisecond)
	n := 0
	start := time.Now()
	for d := time.Since(start); d < 6*time.Second && n < max; d = time.Since(start) {
		for ; n < min(int(d/time.Millisecond)*10, max); n++ {
			pub.Emit("seq", []byte("["+strconv.Itoa(n)+"]"))
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	missing, dup, moved := 0, 0, 0
	for i, s := range subs {
		if !on(s, A) {
			moved++
		}
		for k := range n {
			switch c := counts[i][k].Load(); {
			case c == 0:
				missing++
			case c > 1:
				dup += int(c) - 1
			}
		}
	}
	t.Logf("published %d x 20, %d subscribers moved, publisher moved %v: missing %d, duplicates %d", n, moved, !on(pub, A), missing, dup)
	if missing != 0 || dup != 0 || moved == 0 {
		t.Fatal("lost, repeated, or nothing moved")
	}
}

// Handlers get redirected off A while a caller on C keeps calling through the cluster
func TestHandoff(t *testing.T) {
	A, _, C := trio(t)
	m := modes[0]
	hs := make([]*Client, 5)
	for i := range hs {
		hs[i] = m.connect(t, A).On("svc", answer("4"))
	}
	for range 25 {
		m.connect(t, A)
	}
	caller := m.connect(t, C)
	time.Sleep(400 * time.Millisecond)
	var calls, failed atomic.Int32
	var errs sync.Map
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			for !stop.Load() {
				calls.Add(1)
				if r, err := caller.Call("svc", []byte("[2]")); err != nil || string(r) != "4" {
					failed.Add(1)
					errs.Store(err, true)
				}
			}
		})
	}
	time.Sleep(6 * time.Second)
	stop.Store(true)
	wg.Wait()
	moved := 0
	for _, h := range hs {
		if !on(h, A) {
			moved++
		}
	}
	t.Logf("handlers moved off A: %d/5, calls from C: %d, failed: %d", moved, calls.Load(), failed.Load())
	errs.Range(func(k, _ any) bool { t.Log(k); return true })
	// Handlers carrying the call traffic raise their new broker's load, so some get shed back to A; handoff.js
	// also only requires that some moved
	if failed.Load() != 0 || moved == 0 {
		t.Fatal("handoff failed")
	}
}

func TestCapacity(t *testing.T) {
	A := capBroker(t, 1)
	B := capBroker(t, 3, addr(A))
	mesh(t, 1, A, B)
	cs := make([]*Client, 40)
	for i := range cs {
		cs[i] = modes[0].connect(t, A)
	}
	time.Sleep(8 * time.Second)
	n := spread(cs)
	t.Logf("40 idle clients, A capacity 1: %d, B capacity 3: %d", n[port(A)], n[port(B)])
	if n[port(B)] < 2*n[port(A)] {
		t.Fatal("the faster broker did not take clearly more clients")
	}
}
