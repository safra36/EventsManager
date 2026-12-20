package bus

import (
	"bufio"
	"errors"
	"time"
)

// Makes the new connection current, so later emits and calls go there
func (c *Client) open(addr string) error {
	nc, r, seal, err := dialSecure(addr, c.o.PSK, c.o.Identity)
	if err != nil {
		return err
	}
	k := newConn(nc, 0, seal)
	c.mu.Lock()
	// A reconnect can complete after Close
	if c.closed {
		c.mu.Unlock()
		k.kill()
		return nil
	}
	c.cn = k
	c.mu.Unlock()
	// After publishing cn, so an On racing with this either sees cn or is in the snapshot
	c.hmu.RLock()
	for t := range c.handlers {
		k.send(Encode(SUB, 0, t, nil))
	}
	c.hmu.RUnlock()
	go c.read(k, r, addr)
	return nil
}

func (c *Client) read(k *conn, r *bufio.Reader, addr string) {
	for {
		f, err := readFrame(r, c.o.MaxFrame)
		if err != nil {
			break
		}
		c.onFrame(k, f)
	}
	k.kill()
	c.mu.Lock()
	c.failAll(k)
	if c.cn != k {
		c.mu.Unlock()
		return
	}
	c.cn = nil
	closed := c.closed
	c.mu.Unlock()
	if !closed {
		go c.reconnect(addr)
	}
}

func (c *Client) onFrame(k *conn, f []byte) {
	typ := f[4]
	if typ == RES || typ == ERR {
		id := ridOf(f)
		c.mu.Lock()
		p, ok := c.pending[id]
		delete(c.pending, id)
		c.mu.Unlock()
		if !ok {
			return
		}
		if typ == ERR {
			p.ch <- result{err: errors.New(string(bodyOf(f)))}
		} else {
			p.ch <- result{body: bodyOf(f)}
		}
		return
	}
	if typ == CLUSTER {
		c.mu.Lock()
		c.brokers.update(bodyOf(f))
		c.mu.Unlock()
		return
	}
	if typ == REDIRECT {
		c.redirect(k, string(topicOf(f)))
		return
	}
	fn := c.handler(string(topicOf(f)))
	if typ == REQ {
		if fn == nil {
			k.send(Encode(ERR, ridOf(f), "", []byte("no handler")))
			return
		}
		// Own goroutine because Node handlers are async: a handler that calls back into this client must not block the reader
		go reply(k, ridOf(f), fn, bodyOf(f))
		return
	}
	// PUB handlers stay on the reader goroutine to keep delivery order
	if typ != PUB {
		return
	}
	body := bodyOf(f)
	if fn == nil || len(body) < pubIDLen || c.dedup.seen(body[:pubIDLen], ridOf(f)) {
		return
	}
	if _, err := invoke(fn, body[pubIDLen:]); err != nil {
		c.o.OnError(err)
	}
}

// Called with c.mu held
func (c *Client) failAll(k *conn) {
	for id, p := range c.pending {
		if p.cn == k {
			p.ch <- result{err: errDisconnected}
			delete(c.pending, id)
		}
	}
}

func (c *Client) sweep() {
	t := time.NewTicker(max(c.o.Timeout/4, 50*time.Millisecond))
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case now := <-t.C:
			c.mu.Lock()
			for id, p := range c.pending {
				if !p.deadline.After(now) {
					p.ch <- result{err: errors.New("timeout")}
					delete(c.pending, id)
				}
			}
			c.mu.Unlock()
		}
	}
}
