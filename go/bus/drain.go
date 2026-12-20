package bus

import "time"

const (
	drainTimeout = 10 * time.Second
	drainLinger  = 250 * time.Millisecond
	drainPoll    = 25 * time.Millisecond
)

// A draining client keeps receiving messages, and stays a last-resort handler, until every topic it
// subscribes to is covered elsewhere (its new broker's interest or another local subscriber). After a
// linger that lets that interest reach the other brokers too, this broker withdraws its own interest,
// then closes the link once nothing is pending to or from the client. A move therefore neither loses
// messages nor leaves a gap with no handler; copies that arrive both ways are dropped by client dedup.
func (s *Server) drain(p *peer) {
	if p.draining {
		return
	}
	p.draining = true
	go func() {
		deadline := time.Now().Add(drainTimeout)
		// False once the client is gone or the deadline has passed, in which case it is closed
		wait := func(ready func(*peer) bool) bool {
			for {
				s.mu.Lock()
				_, live := s.all[p]
				ok := live && ready(p)
				s.mu.Unlock()
				switch {
				case !live:
					return false
				case time.Now().After(deadline):
					p.end()
					return false
				case ok:
					return true
				}
				time.Sleep(drainPoll)
			}
		}
		if !wait(s.covered) {
			return
		}
		time.Sleep(drainLinger)
		s.mu.Lock()
		_, live := s.all[p]
		if live {
			s.release(p)
		}
		s.mu.Unlock()
		if live && wait(s.idle) {
			p.end()
		}
	}()
}

func (s *Server) idle(p *peer) bool {
	for _, q := range s.pending {
		if q.to == p || q.from == p {
			return false
		}
	}
	return true
}

func (s *Server) covered(p *peer) bool {
	for t := range p.topics {
		ok := false
		if l := s.subs[t]; l != nil {
			for _, c := range l.peers {
				if c != p && (c.broker || !c.draining) {
					ok = true
					break
				}
			}
		}
		if !ok {
			return false
		}
	}
	return true
}
