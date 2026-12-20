package bus

import "time"

// Called with s.mu held once a peer's connection is gone; a broker link is treated exactly like a client
func (s *Server) gone(p *peer) {
	delete(s.all, p)
	delete(s.clients, p)
	for t := range p.topics {
		s.unsub(p, t)
	}
	for id, q := range s.pending {
		if q.to == p {
			fail(q.from, q.rid, "handler disconnected")
		}
		if q.to == p || q.from == p {
			delete(s.pending, id)
		}
	}
	if p.broker && s.cl != nil {
		s.cl.closed(p)
	}
	if p.onClose != nil {
		p.onClose()
	}
}

// Handlers that never answer would otherwise leak pending entries
func (s *Server) sweep() {
	t := time.NewTicker(max(s.o.PendingTTL/4, 50*time.Millisecond))
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case now := <-t.C:
			old := now.Add(-s.o.PendingTTL)
			s.mu.Lock()
			for id, q := range s.pending {
				if !q.at.After(old) {
					delete(s.pending, id)
					fail(q.from, q.rid, "timeout")
				}
			}
			s.mu.Unlock()
		}
	}
}

func fail(p *peer, rid uint32, msg string) { p.send(Encode(ERR, rid, "", []byte(msg))) }
