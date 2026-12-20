package bus

import (
	"crypto/rand"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

type Handler func(body []byte) ([]byte, error)

// Servers lists seed brokers (Connect's addr is a shortcut for one). PSK enables Noise; Identity is sent in
// the hello and only meaningful to servers with per-identity keys.
type Options struct {
	Servers  []string
	Timeout  time.Duration
	Retry    time.Duration
	MaxFrame int
	OnError  func(error)
	PSK      []byte
	Identity string
}

type result struct {
	body []byte
	err  error
}

// cn is the connection the call went out on, so a closing connection fails only its own calls
type call struct {
	ch       chan result
	deadline time.Time
	cn       *conn
}

type Client struct {
	o        Options
	hmu      sync.RWMutex
	handlers map[string]Handler
	mu       sync.Mutex
	pending  map[uint32]call
	next     uint32
	cn       *conn
	brokers  brokers
	moving   bool
	closed   bool
	stop     chan struct{}
	// Random per client and kept across reconnects and redirects, so subscribers can drop repeats
	pubID [pubIDLen]byte
	seq   atomic.Uint32
	dedup *dedup
}

var errDisconnected = errors.New("disconnected")

func Connect(addr string, o Options) (*Client, error) {
	if len(o.Servers) == 0 {
		o.Servers = []string{addr}
	}
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Second
	}
	if o.Retry == 0 {
		o.Retry = time.Second
	}
	if o.MaxFrame == 0 {
		o.MaxFrame = DefaultMaxFrame
	}
	if o.PSK != nil && len(o.PSK) != pskLen {
		return nil, errors.New("psk must be 32 bytes")
	}
	if o.Identity == "" {
		o.Identity = "client"
	}
	if len(o.Identity) > 255 {
		return nil, errors.New("identity longer than 255 bytes")
	}
	if o.OnError == nil {
		o.OnError = func(err error) { log.Println(err) }
	}
	c := &Client{o: o, handlers: map[string]Handler{}, pending: map[uint32]call{}, brokers: brokers{seeds: o.Servers}, stop: make(chan struct{})}
	rand.Read(c.pubID[:])
	c.dedup = newDedup(c.stop)
	var err error
	for _, a := range c.brokers.shuffled() {
		if err = c.open(a); err == nil {
			go c.sweep()
			return c, nil
		}
	}
	return nil, err
}

func (c *Client) conn() *conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cn
}

// The broker currently in use, as host:port, or "" while disconnected
func (c *Client) Broker() string {
	if cn := c.conn(); cn != nil {
		return cn.RemoteAddr().String()
	}
	return ""
}

func (c *Client) Call(topic string, body []byte) ([]byte, error) {
	if fn := c.handler(topic); fn != nil {
		return invoke(fn, body)
	}
	ch := make(chan result, 1)
	c.mu.Lock()
	if c.cn == nil {
		c.mu.Unlock()
		return nil, errDisconnected
	}
	c.next++
	id, cn := c.next, c.cn
	c.pending[id] = call{ch, time.Now().Add(c.o.Timeout), cn}
	c.mu.Unlock()
	cn.send(Encode(REQ, id, topic, body))
	r := <-ch
	return r.body, r.err
}

func (c *Client) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	cn := c.cn
	c.mu.Unlock()
	close(c.stop)
	if cn != nil {
		cn.end()
	}
}
