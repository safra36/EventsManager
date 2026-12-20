package bus

import (
	"bufio"
	"net"
	"time"
)

// Stops the broker and drops every connection, clients and broker links alike
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	if s.cl != nil {
		s.cl.stopped = true
	}
	for p := range s.all {
		p.kill()
	}
	s.mu.Unlock()
	close(s.stop)
	return s.ln.Close()
}

func (s *Server) accept() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.serve(c)
	}
}

func (s *Server) serve(c net.Conn) {
	r, seal, identity, broker, err := s.secure(c)
	if err != nil {
		c.Close()
		return
	}
	p := s.newPeer(c, seal)
	p.identity, p.broker = identity, broker
	s.run(p, r)
}

func (s *Server) newPeer(c net.Conn, seal *cipherState) *peer {
	return &peer{conn: newConn(c, s.o.MaxBuffered, seal), topics: map[string]struct{}{}}
}

func (s *Server) run(p *peer, r *bufio.Reader) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		p.kill()
		return
	}
	s.all[p] = struct{}{}
	if !p.broker {
		s.conns++
		p.order, p.since = s.conns, time.Now()
		s.clients[p] = struct{}{}
		if s.cl != nil {
			p.send(s.cl.advert())
		}
	}
	s.mu.Unlock()
	for {
		f, err := readFrame(r, s.o.MaxFrame)
		if err != nil || !s.route(p, f) {
			break
		}
	}
	// Closing on EOF too: a Node client that called end() waits for our side to close
	p.kill()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gone(p)
}
