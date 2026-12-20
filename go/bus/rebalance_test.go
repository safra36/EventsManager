package bus

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func spread(cs []*Client) map[string]int {
	n := map[string]int{}
	for _, c := range cs {
		if _, port, err := net.SplitHostPort(c.Broker()); err == nil {
			n[port]++
		}
	}
	return n
}

func port(s *Server) string {
	_, p, _ := net.SplitHostPort(addr(s))
	return p
}

// Everyone starts on A; B and C must take a share, with no failed calls during the moves
func TestRebalance(t *testing.T) {
	m := modes[1]
	A := broker(t, m, true)
	B, C := broker(t, m, true, addr(A)), broker(t, m, true, addr(A))
	mesh(t, 2, A, B, C)
	cs := make([]*Client, 30)
	for i := range cs {
		cs[i] = m.connect(t, A)
	}
	for _, c := range cs[:10] {
		c.On("work", answer("2"))
	}
	caller := cs[29]
	time.Sleep(300 * time.Millisecond)

	var calls, failed atomic.Int32
	var errs sync.Map
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			for !stop.Load() {
				calls.Add(1)
				if r, err := caller.Call("work", []byte("[1]")); err != nil || string(r) != "2" {
					failed.Add(1)
					errs.Store(err, true)
				}
			}
		})
	}
	until(t, "rebalance", 15*time.Second, func() bool {
		n := spread(cs)
		return len(n) == 3 && n[port(A)] >= 7 && n[port(B)] >= 7 && n[port(C)] >= 7
	})
	time.Sleep(500 * time.Millisecond)
	stop.Store(true)
	wg.Wait()
	t.Logf("distribution %v, calls %d failed %d", spread(cs), calls.Load(), failed.Load())
	if failed.Load() != 0 {
		errs.Range(func(k, _ any) bool { t.Log(k); return true })
		t.Fatal("calls failed during rebalance")
	}

	D := broker(t, m, true, addr(A))
	until(t, "new broker gets clients", 15*time.Second, func() bool { return spread(cs)[port(D)] >= 4 })
}
