package bus

import (
	"math/rand/v2"
	"testing"
)

func TestDedup(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)
	id := []byte("publish1")
	expect := func(d *dedup, id []byte, seq uint32, want bool) {
		t.Helper()
		if got := d.seen(id, seq); got != want {
			t.Fatalf("seen(%s, %d) = %v, want %v", id, seq, got, want)
		}
	}

	d := newDedup(stop)
	expect(d, id, 10, false)
	expect(d, id, 10, true)
	expect(d, id, 12, false)
	expect(d, id, 11, false)
	expect(d, id, 11, true)
	expect(d, id, 12, true)
	expect(d, id, 12+dedupWindow-1, false)
	expect(d, id, 13, false) // still inside the window
	expect(d, id, 13, true)
	expect(d, id, 5, true) // older than the window counts as seen
	expect(d, []byte("other---"), 13, false)

	w := newDedup(stop)
	for _, s := range []uint32{0xfffffffe, 0xffffffff, 0, 1} {
		expect(w, id, s, false)
	}
	expect(w, id, 0xffffffff, true)
	expect(w, id, 0, true)

	r := newDedup(stop)
	order := rand.Perm(3000)
	for _, s := range order {
		expect(r, id, uint32(s), false)
	}
	for _, s := range order {
		expect(r, id, uint32(s), true)
	}
}
