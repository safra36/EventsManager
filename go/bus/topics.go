package bus

import (
	"math"
	"slices"
	"strconv"
)

// Subscribers are clients and peer brokers. local counts this broker's client subscribers; it is what
// other brokers are told, and weight holds what each peer told us.
type topicList struct {
	peers  []*peer
	rr     int
	local  int
	weight map[*peer]float64
	credit map[*peer]float64
}

// weight is the handler count a peer broker reported with its SUB; it can be updated in place
func (s *Server) sub(p *peer, t string, weight float64) {
	l := s.subs[t]
	if l == nil {
		l = &topicList{weight: map[*peer]float64{}, credit: map[*peer]float64{}}
		s.subs[t] = l
	}
	if p.broker {
		l.weight[p] = weight
	}
	if slices.Contains(l.peers, p) {
		return
	}
	l.peers = append(l.peers, p)
	p.topics[t] = struct{}{}
	if !p.broker {
		l.local++
		s.interest(t, l.local)
	}
}

// A SUB body from a peer is its handler count; empty or invalid counts as 1, as Number(body) || 1 does in Node
func weightOf(body []byte) float64 {
	w, err := strconv.ParseFloat(string(body), 64)
	if err != nil || w == 0 || math.IsNaN(w) {
		return 1
	}
	return w
}

func (s *Server) unsub(p *peer, t string) {
	l := s.subs[t]
	if l == nil {
		return
	}
	i := slices.Index(l.peers, p)
	if i < 0 {
		return
	}
	l.peers = slices.Delete(l.peers, i, i+1)
	delete(l.weight, p)
	delete(l.credit, p)
	delete(p.topics, t)
	if !p.broker && !p.released {
		l.local--
		s.interest(t, l.local)
	}
	if len(l.peers) == 0 {
		delete(s.subs, t)
	}
}

// Withdraws a draining client's interest while it stays in the subscriber lists
func (s *Server) release(p *peer) {
	p.released = true
	for t := range p.topics {
		if l := s.subs[t]; l != nil {
			l.local--
			s.interest(t, l.local)
		}
	}
}

// SUB to peers carries how many local handlers we have, so they can weight their calls to us
func (s *Server) interest(t string, count int) {
	if s.cl == nil {
		return
	}
	if count > 0 {
		s.cl.toLinks(Encode(SUB, 0, t, []byte(strconv.Itoa(count))))
	} else {
		s.cl.toLinks(Encode(UNSUB, 0, t, nil))
	}
}
