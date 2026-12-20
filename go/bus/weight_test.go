package bus

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// One handler on A, four on B, caller on C: calls must split per handler, not per broker
func TestWeightedPeers(t *testing.T) {
	m := modes[0]
	A := broker(t, m, false)
	B, C := broker(t, m, false, addr(A)), broker(t, m, false, addr(A))
	mesh(t, 2, A, B, C)
	var n [5]atomic.Int32
	for i := range n {
		at := B
		if i == 0 {
			at = A
		}
		m.connect(t, at).On("svc", func([]byte) ([]byte, error) { n[i].Add(1); return nil, nil })
	}
	caller := m.connect(t, C)
	time.Sleep(400 * time.Millisecond)
	for range 100 {
		var wg sync.WaitGroup
		for range 50 {
			wg.Go(func() {
				if _, err := caller.Call("svc", []byte("[]")); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
	}
	got := make([]int32, 5)
	for i := range n {
		got[i] = n[i].Load()
	}
	t.Logf("calls per handler (A, B, B, B, B): %v", got)
	for _, c := range got {
		if c < 900 || c > 1100 {
			t.Fatal("not 20% ± 2% per handler")
		}
	}
}
