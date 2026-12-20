package bus

import (
	"encoding/json"
	"slices"
	"time"
)

func (cl *cluster) ticker() {
	t := time.NewTicker(cl.o.Interval)
	defer t.Stop()
	for {
		select {
		case <-cl.s.stop:
			return
		case <-t.C:
			cl.tick()
		}
	}
}

// Load in units of one idle connection: the same formula for a client and for a whole broker
func units(frames, bytes int, sec float64) float64 {
	return float64(frames)/sec/1000 + float64(bytes)/sec/1e6
}

// Divided by this broker's declared capacity so brokers of different speed are compared fairly
func (cl *cluster) tick() {
	s := cl.s
	s.mu.Lock()
	defer s.mu.Unlock()
	sec := cl.o.Interval.Seconds()
	mine := (float64(len(s.clients)) + units(s.frames-cl.lastFrames, s.bytes-cl.lastBytes, sec)) / cl.o.Capacity
	cl.lastFrames, cl.lastBytes = s.frames, s.bytes
	// Each client's own load over the last tick, from the frames it sent and was sent
	for c := range s.clients {
		c.load = 1 + units(c.frames-c.last[0], c.bytes-c.last[1], sec)
		c.last = [2]int{c.frames, c.bytes}
	}
	b, _ := json.Marshal([]float64{mine, cl.o.Capacity})
	cl.toLinks(Encode(LOAD, 0, "", b))
	if !cl.o.NoRebalance {
		cl.shed(mine)
	}
}

// Redirects a few clients to the least loaded peer. A client only moves if, after the move, the
// target is still less loaded than this broker: moving a heavy client would just flip the imbalance
// and bounce it back next tick, so a lighter client goes instead (or nobody).
func (cl *cluster) shed(mine float64) {
	var target *peer
	for _, p := range cl.links {
		if p.hasLoad && (target == nil || p.load < target.load) {
			target = p
		}
	}
	if target == nil {
		return
	}
	// Newly arrived clients stay put for a while so measured loads can settle
	settled := time.Now().Add(-10 * cl.o.Interval)
	var pick []*peer
	for c := range cl.s.clients {
		if !c.draining && !c.moved && !c.since.After(settled) {
			pick = append(pick, c)
		}
	}
	slices.SortFunc(pick, func(a, b *peer) int { return a.order - b.order })
	n := max(1, len(cl.s.clients)/100)
	f := Encode(REDIRECT, 0, target.addr, nil)
	moved := 0
	for _, c := range pick {
		// Hysteresis: one idle client here is worth 1 / capacity, so a gap of one client never triggers a move
		if moved == n || mine <= target.load*1.2+1/cl.o.Capacity {
			break
		}
		after := mine - c.load/cl.o.Capacity
		there := target.load + c.load/target.capacity
		if there >= after {
			continue
		}
		c.moved = true
		c.send(f)
		// Counted as arrived until the target's next LOAD report, so one tick can't overshoot
		mine, target.load = after, there
		moved++
	}
}
