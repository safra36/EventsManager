package bus

import (
	"encoding/json"
	"slices"
	"time"
)

// Advertise defaults to 127.0.0.1:<listen port>; PSK is the cluster key, separate from the client key.
// Capacity (default 1) is this broker's relative speed; load is reported per unit of it.
type ClusterOptions struct {
	Advertise   string
	Peers       []string
	PSK         []byte
	Interval    time.Duration
	NoRebalance bool
	Capacity    float64
}

const (
	advertised = 3
	maxFails   = 10
)

type known struct {
	fails   int
	dialing bool
}

// Brokers form a full mesh: each knows every other, so any message is at most one broker hop away.
// Everything here is guarded by Server.mu.
type cluster struct {
	s          *Server
	o          ClusterOptions
	self       string
	known      map[string]*known
	links      map[string]*peer
	stopped    bool
	lastFrames int
	lastBytes  int
}

func newCluster(s *Server, o ClusterOptions, port string) *cluster {
	if o.Interval == 0 {
		o.Interval = time.Second
	}
	if o.Capacity <= 0 {
		o.Capacity = 1
	}
	if o.Advertise == "" {
		o.Advertise = "127.0.0.1:" + port
	}
	cl := &cluster{s: s, o: o, self: o.Advertise, known: map[string]*known{}, links: map[string]*peer{}}
	s.mu.Lock()
	for _, a := range o.Peers {
		cl.learn(a)
	}
	s.mu.Unlock()
	go cl.ticker()
	return cl
}

func (cl *cluster) Peers() []string {
	cl.s.mu.Lock()
	defer cl.s.mu.Unlock()
	out := make([]string, 0, len(cl.links))
	for a := range cl.links {
		out = append(out, a)
	}
	return out
}

func (cl *cluster) peerMsg() []byte {
	list := make([]string, 0, len(cl.known))
	for a := range cl.known {
		list = append(list, a)
	}
	b, _ := json.Marshal(list)
	return Encode(PEER, 0, cl.self, b)
}

func (cl *cluster) toLinks(f []byte) {
	for _, p := range cl.links {
		p.send(f)
	}
}

func (cl *cluster) learn(addr string) {
	if addr == cl.self || cl.known[addr] != nil {
		return
	}
	cl.known[addr] = &known{}
	cl.connect(addr)
}

func (cl *cluster) retry(addr string) {
	k := cl.known[addr]
	if cl.stopped || k == nil {
		return
	}
	if k.fails++; k.fails > maxFails && !slices.Contains(cl.o.Peers, addr) {
		delete(cl.known, addr)
		return
	}
	time.AfterFunc(cl.o.Interval, func() {
		cl.s.mu.Lock()
		defer cl.s.mu.Unlock()
		cl.connect(addr)
	})
}

func (cl *cluster) connect(addr string) {
	k := cl.known[addr]
	if cl.stopped || k == nil || k.dialing || cl.links[addr] != nil {
		return
	}
	k.dialing = true
	go cl.dial(addr, k)
}

// Dialing happens without the lock; only the bookkeeping afterwards needs it
func (cl *cluster) dial(addr string, k *known) {
	nc, r, seal, err := dialSecure(addr, cl.o.PSK, brokerIdentity)
	s := cl.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		k.dialing = false
		cl.retry(addr)
		return
	}
	p := s.newPeer(nc, seal)
	p.broker, p.dialed = true, addr
	p.onClose = func() {
		k.dialing = false
		if p.addr == "" && !p.dup {
			cl.retry(addr)
		}
	}
	p.send(cl.peerMsg())
	go s.run(p, r)
}

func (cl *cluster) closed(p *peer) {
	if p.addr == "" || cl.links[p.addr] != p {
		return
	}
	delete(cl.links, p.addr)
	cl.changed()
	cl.retry(p.addr)
}
