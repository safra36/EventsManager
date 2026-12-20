package bus

import (
	"encoding/json"
	"math/rand/v2"
	"slices"
	"time"
)

// The client's view of the cluster: configured seeds plus the brokers the current broker advertises.
// Guarded by Client.mu.
type brokers struct {
	seeds, advertised []string
}

func (b *brokers) shuffled() []string {
	l := slices.Clone(b.seeds)
	rand.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
	return l
}

func (b *brokers) update(body []byte) {
	var l []any
	if json.Unmarshal(body, &l) != nil {
		return
	}
	b.advertised = b.advertised[:0]
	for _, a := range l {
		if s, ok := a.(string); ok {
			b.advertised = append(b.advertised, s)
		}
	}
}

// Seeds stay in the pool so a fully restarted cluster can still be found
func (b *brokers) pick(avoid string) string {
	var all, ok []string
	for _, a := range append(slices.Clone(b.advertised), b.seeds...) {
		if !slices.Contains(all, a) {
			all = append(all, a)
			if a != avoid {
				ok = append(ok, a)
			}
		}
	}
	if len(ok) == 0 {
		ok = all
	}
	return ok[rand.IntN(len(ok))]
}

// Jittered so a dead broker's clients spread over the survivors instead of stampeding one
func (c *Client) reconnect(dead string) {
	for {
		select {
		case <-c.stop:
			return
		case <-time.After(time.Duration(float64(c.o.Retry) * (0.5 + rand.Float64()))):
		}
		c.mu.Lock()
		a, busy := c.brokers.pick(dead), c.cn != nil
		c.mu.Unlock()
		if busy || c.open(a) == nil {
			return
		}
		dead = a
	}
}

// Only follow redirects that arrive on the current connection and point at a broker ours vouched for
func (c *Client) redirect(k *conn, addr string) {
	c.mu.Lock()
	ok := k == c.cn && !c.moving && slices.Contains(c.brokers.advertised, addr)
	if ok {
		c.moving = true
	}
	c.mu.Unlock()
	if ok {
		go c.move(k, addr)
	}
}

// Make-before-break: subscribe on the new broker, then drain the old one. The old broker keeps
// delivering until our new subscriptions are visible to it, and closes the link once its in-flight
// calls are done; copies that arrive both ways meanwhile are dropped by dedup.
func (c *Client) move(old *conn, addr string) {
	err := c.open(addr)
	c.mu.Lock()
	c.moving = false
	c.mu.Unlock()
	if err != nil {
		return
	}
	old.send(Encode(DRAIN, 0, "", nil))
	time.AfterFunc(c.o.Timeout+time.Second, old.end)
}
