package bus

import "math"

func rankOf(c *peer) int {
	switch {
	case c.broker:
		return 1
	case c.draining:
		return 2
	}
	return 0
}

// Round-robin over the peers of one rank, skipping the sender
func scan(l *topicList, p *peer, rank int) *peer {
	if l == nil {
		return nil
	}
	for range l.peers {
		l.rr = (l.rr + 1) % len(l.peers)
		if c := l.peers[l.rr]; c != p && rankOf(c) == rank {
			return c
		}
	}
	return nil
}

var (
	clientRanks = []int{0, 1, 2}
	linkRanks   = []int{0}
)

// Preference: local handlers, then other brokers, then local handlers that are draining away.
// Requests from a peer never go back out to another broker here (see the reroute in route).
func (s *Server) pick(l *topicList, p *peer) *peer {
	ranks := clientRanks
	if p.broker {
		ranks = linkRanks
	}
	for _, r := range ranks {
		if c := s.rank(l, p, r); c != nil {
			return c
		}
	}
	return nil
}

func (s *Server) rank(l *topicList, p *peer, r int) *peer {
	if r == 1 {
		return weighted(l, p)
	}
	return scan(l, p, r)
}

// Smooth weighted round-robin (as in nginx) over peer brokers by their handler counts, so a broker with
// four handlers gets four times the calls of one with a single handler, evenly interleaved
func weighted(l *topicList, p *peer) *peer {
	if l == nil {
		return nil
	}
	var best *peer
	top, total := math.Inf(-1), 0.0
	for _, c := range l.peers {
		if c == p || !c.broker {
			continue
		}
		w := l.weight[c]
		if w == 0 {
			w = 1
		}
		cur := l.credit[c] + w
		l.credit[c] = cur
		total += w
		if cur > top {
			best, top = c, cur
		}
	}
	if best != nil {
		l.credit[best] = top - total
	}
	return best
}
