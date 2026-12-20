package bus

import (
	"bytes"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mode struct {
	name       string
	server     ServerOptions
	clusterPSK []byte
	client     Options
}

var (
	keyA  = bytes.Repeat([]byte{0xaa}, 32)
	keyB  = bytes.Repeat([]byte{0xbb}, 32)
	modes = []mode{{"plain", ServerOptions{}, nil, Options{}}, {"noise", ServerOptions{PSK: keyA}, keyB, Options{PSK: keyA}}}
)

func broker(t *testing.T, m mode, rebalance bool, peers ...string) *Server {
	t.Helper()
	o := m.server
	o.Cluster = &ClusterOptions{Peers: peers, PSK: m.clusterPSK, Interval: 200 * time.Millisecond, NoRebalance: !rebalance}
	s, err := Listen("127.0.0.1:0", o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func addr(s *Server) string { return s.Addr().String() }

func (m mode) connect(t *testing.T, s *Server) *Client {
	t.Helper()
	o := m.client
	o.Retry, o.Timeout, o.OnError = 100*time.Millisecond, 3*time.Second, func(error) {}
	return client(t, addr(s), o)
}

func until(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !f(); time.Sleep(25 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out: " + what)
		}
	}
}

func mesh(t *testing.T, n int, ss ...*Server) {
	t.Helper()
	until(t, "mesh", 5*time.Second, func() bool {
		for _, s := range ss {
			if len(s.Peers()) != n {
				return false
			}
		}
		return true
	})
}

func answer(s string) Handler { return func([]byte) ([]byte, error) { return []byte(s), nil } }

func TestCluster(t *testing.T) {
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			A := broker(t, m, false)
			B, C := broker(t, m, false, addr(A)), broker(t, m, false, addr(A))
			mesh(t, 2, A, B, C)

			var got [3]atomic.Int32
			for i, s := range []*Server{A, B, C} {
				m.connect(t, s).On("t", func([]byte) ([]byte, error) { got[i].Add(1); return nil, nil })
			}
			time.Sleep(300 * time.Millisecond)
			p := m.connect(t, B)
			for range 100 {
				p.Emit("t", []byte("[0]"))
			}
			until(t, "fanout", 3*time.Second, func() bool { return got[0].Load() == 100 && got[1].Load() == 100 && got[2].Load() == 100 })
			time.Sleep(200 * time.Millisecond)
			if got[0].Load() != 100 || got[1].Load() != 100 || got[2].Load() != 100 {
				t.Fatalf("pub not exactly once: %d %d %d", got[0].Load(), got[1].Load(), got[2].Load())
			}

			a, c := m.connect(t, A), m.connect(t, C)
			c.On("only-c", answer(`"c1"`)).On("who", answer(`"C"`))
			m.connect(t, A).On("who", answer(`"A"`))
			time.Sleep(300 * time.Millisecond)
			if r, err := a.Call("only-c", []byte("[1]")); err != nil || string(r) != `"c1"` {
				t.Fatal("remote rpc:", string(r), err)
			}
			var wg sync.WaitGroup
			for range 20 {
				wg.Go(func() {
					if r, err := a.Call("who", []byte("[]")); err != nil || string(r) != `"A"` {
						t.Error("local handler not preferred:", string(r), err)
					}
				})
			}
			wg.Wait()

			m.connect(t, B).On("svc", answer(`"ok"`))
			time.Sleep(300 * time.Millisecond)
			if r, err := a.Call("svc", []byte("[]")); err != nil || string(r) != `"ok"` {
				t.Fatal("svc before kill:", err)
			}
			B.Close()
			until(t, "failover", 5*time.Second, func() bool {
				r, err := a.Call("svc", []byte("[]"))
				return err == nil && string(r) == `"ok"`
			})
		})
	}
}

func TestClusterSecurity(t *testing.T) {
	m := modes[1]
	A := broker(t, m, false)
	if c, err := Connect(addr(A), Options{PSK: keyA, Identity: brokerIdentity}); err == nil {
		c.Close()
		t.Fatal("client key accepted as @broker")
	}
	wrong := m
	wrong.clusterPSK = bytes.Repeat([]byte{0xcc}, 32)
	E := broker(t, wrong, false, addr(A))
	time.Sleep(800 * time.Millisecond)
	if n := len(A.Peers()) + len(E.Peers()); n != 0 {
		t.Fatalf("broker with the wrong cluster key joined (%d links)", n)
	}
}
