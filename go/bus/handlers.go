package bus

import "fmt"

func (c *Client) On(topic string, fn Handler) *Client {
	c.hmu.Lock()
	_, had := c.handlers[topic]
	c.handlers[topic] = fn
	c.hmu.Unlock()
	if cn := c.conn(); !had && cn != nil {
		cn.send(Encode(SUB, 0, topic, nil))
	}
	return c
}

func (c *Client) Off(topic string) *Client {
	c.hmu.Lock()
	_, had := c.handlers[topic]
	delete(c.handlers, topic)
	c.hmu.Unlock()
	if cn := c.conn(); had && cn != nil {
		cn.send(Encode(UNSUB, 0, topic, nil))
	}
	return c
}

func (c *Client) handler(topic string) Handler {
	c.hmu.RLock()
	defer c.hmu.RUnlock()
	return c.handlers[topic]
}

func (c *Client) Emit(topic string, body []byte) {
	if fn := c.handler(topic); fn != nil {
		if _, err := invoke(fn, body); err != nil {
			c.o.OnError(err)
		}
	}
	seq := c.seq.Add(1)
	if cn := c.conn(); cn != nil {
		cn.send(Encode(PUB, seq, topic, c.pubID[:], body))
	}
}

func reply(k *conn, rid uint32, fn Handler, body []byte) {
	out, err := invoke(fn, body)
	if err != nil {
		k.send(Encode(ERR, rid, "", []byte(err.Error())))
		return
	}
	k.send(Encode(RES, rid, "", out))
}

// Not rethrown: a remote peer could otherwise crash every subscriber by sending args that make a handler panic
func invoke(fn Handler, body []byte) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	return fn(body)
}
