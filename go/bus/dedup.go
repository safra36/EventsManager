package bus

import (
	"sync"
	"time"
)

// Per-publisher sliding window, as in IPsec anti-replay. During a redirect a subscriber can get the same
// message via two brokers, in any order; the window remembers the last dedupWindow sequence numbers it accepted.
const (
	dedupWindow = 4096
	dedupIdle   = 60 * time.Second
)

type pubWindow struct {
	top  uint32
	bits [dedupWindow / 64]uint64
	hit  bool
}

func (w *pubWindow) has(s uint32) bool { return w.bits[s%dedupWindow/64]&(1<<(s%64)) != 0 }
func (w *pubWindow) mark(s uint32)     { w.bits[s%dedupWindow/64] |= 1 << (s % 64) }
func (w *pubWindow) unmark(s uint32)   { w.bits[s%dedupWindow/64] &^= 1 << (s % 64) }

// Locked because the old and new connection of a move deliver from separate reader goroutines
type dedup struct {
	mu   sync.Mutex
	pubs map[string]*pubWindow
}

func newDedup(stop <-chan struct{}) *dedup {
	d := &dedup{pubs: map[string]*pubWindow{}}
	go d.sweep(stop)
	return d
}

// Publishers silent for a whole idle period are forgotten
func (d *dedup) sweep(stop <-chan struct{}) {
	t := time.NewTicker(dedupIdle)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			d.mu.Lock()
			for id, w := range d.pubs {
				if !w.hit {
					delete(d.pubs, id)
				}
				w.hit = false
			}
			d.mu.Unlock()
		}
	}
}

// Reports whether this (publisher, seq) was already delivered
func (d *dedup) seen(id []byte, seq uint32) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	w := d.pubs[string(id)]
	if w == nil {
		w = &pubWindow{top: seq, hit: true}
		w.mark(seq)
		d.pubs[string(id)] = w
		return false
	}
	w.hit = true
	// Signed 32-bit difference, so the sequence can wrap around
	diff := int32(seq - w.top)
	if diff > 0 {
		if diff >= dedupWindow {
			w.bits = [dedupWindow / 64]uint64{}
		} else {
			for i := uint32(1); i <= uint32(diff); i++ {
				w.unmark(w.top + i)
			}
		}
		w.top = seq
		w.mark(seq)
		return false
	}
	// Older than the window: its first copy can only have arrived long ago, so treat it as a repeat
	if diff == 0 || -int64(diff) >= dedupWindow || w.has(seq) {
		return true
	}
	w.mark(seq)
	return false
}
