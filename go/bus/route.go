package bus

import "time"

func (s *Server) allowed(p *peer, op, t string) bool {
	// The origin broker already checked its own client
	return p.broker || s.o.Authorize(p.identity, op, t)
}

// Returns false when the peer sent something that warrants dropping the connection
func (s *Server) route(p *peer, f []byte) bool {
	typ := f[4] &^ REROUTED
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frames++
	s.bytes += len(f)
	p.frames++
	p.bytes += len(f)
	switch typ {
	case RES, ERR:
		id := ridOf(f)
		q, ok := s.pending[id]
		// Only the peer the request was sent to may answer it
		if !ok || q.to != p {
			return true
		}
		delete(s.pending, id)
		setRid(f, q.rid)
		q.from.send(f)
		return true
	case DRAIN:
		if p.broker {
			return false
		}
		s.drain(p)
		return true
	case PEER, LOAD:
		return s.cl != nil && s.cl.frame(p, f)
	case CLUSTER, REDIRECT:
		// Without encryption a peer can't be told from a client until its PEER frame, so it may get client greetings
		return true
	}
	t := topicOf(f)
	switch typ {
	case SUB:
		if s.allowed(p, "on", string(t)) {
			s.sub(p, string(t), weightOf(bodyOf(f)))
		}
	case UNSUB:
		s.unsub(p, string(t))
	case PUB:
		l := s.subs[string(t)]
		if l != nil && s.allowed(p, "emit", string(t)) {
			// Messages from a peer are only delivered locally, so nothing crosses more than one broker hop
			for _, c := range l.peers {
				if c != p && !(p.broker && c.broker) {
					c.send(f)
				}
			}
		}
	case REQ:
		if !s.allowed(p, "call", string(t)) {
			fail(p, ridOf(f), "forbidden")
			return true
		}
		l := s.subs[string(t)]
		c := s.pick(l, p)
		// From a peer it never goes back out, except once when our handler has just left; a draining local
		// handler comes after that
		if c == nil && p.broker {
			if f[4]&REROUTED == 0 {
				if c = weighted(l, p); c != nil {
					f[4] |= REROUTED
				}
			}
			if c == nil {
				c = scan(l, p, 2)
			}
		}
		if c == nil {
			fail(p, ridOf(f), "no handler for "+string(t))
			return true
		}
		if !c.broker {
			f[4] &^= REROUTED
		}
		s.next++
		s.pending[s.next] = pend{from: p, rid: ridOf(f), to: c, at: time.Now()}
		setRid(f, s.next)
		c.send(f)
	default:
		return false
	}
	return true
}
