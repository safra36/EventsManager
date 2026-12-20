package bus

import (
	"errors"
	"net"
	"strconv"
	"sync"
	"time"
)

// PSK (one shared key) or PSKLookup (per-identity key, nil rejects) enables Noise; neither means plain TCP
type ServerOptions struct {
	MaxFrame    int
	MaxBuffered int
	PendingTTL  time.Duration
	Authorize   func(identity, op, topic string) bool
	PSK         []byte
	PSKLookup   func(identity string) []byte
	Cluster     *ClusterOptions
}

// Peers flagged broker are links to other brokers in the cluster; everything else is a client.
// All fields besides conn are guarded by Server.mu.
type peer struct {
	*conn
	identity string
	topics   map[string]struct{}
	broker   bool
	dialed   string // set when we dialed this link
	addr     string // the broker's advertise addr once registered
	dup      bool
	load     float64 // a link's reported load per unit of its capacity, or a client's own load
	capacity float64
	hasLoad  bool
	draining bool
	released bool // a draining client whose interest was already withdrawn
	moved    bool
	frames   int // frames and bytes sent by and to this peer, for its own load
	bytes    int
	last     [2]int
	order    int // connection order, so shedding moves the oldest clients first as Node does
	since    time.Time
	onClose  func()
}

// Every server write goes through here, under s.mu, so a client's load includes what it is sent
func (p *peer) send(f []byte) {
	p.frames++
	p.bytes += len(f)
	p.conn.send(f)
}

type pend struct {
	from, to *peer
	rid      uint32
	at       time.Time
}

// The server only reads headers and forwards the original bytes; payloads are never decoded
type Server struct {
	o       ServerOptions
	ln      net.Listener
	mu      sync.Mutex
	subs    map[string]*topicList
	pending map[uint32]pend
	next    uint32
	clients map[*peer]struct{}
	all     map[*peer]struct{}
	conns   int
	frames  int
	bytes   int
	cl      *cluster
	closed  bool
	stop    chan struct{}
}

func Listen(addr string, o ServerOptions) (*Server, error) {
	if o.MaxFrame == 0 {
		o.MaxFrame = DefaultMaxFrame
	}
	if o.MaxBuffered == 0 {
		o.MaxBuffered = 64 << 20
	}
	if o.PendingTTL == 0 {
		o.PendingTTL = 60 * time.Second
	}
	if o.PSK != nil && len(o.PSK) != pskLen || o.Cluster != nil && o.Cluster.PSK != nil && len(o.Cluster.PSK) != pskLen {
		return nil, errors.New("psk must be 32 bytes")
	}
	if o.Authorize == nil {
		o.Authorize = func(string, string, string) bool { return true }
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{o: o, ln: ln, subs: map[string]*topicList{}, pending: map[uint32]pend{},
		clients: map[*peer]struct{}{}, all: map[*peer]struct{}{}, stop: make(chan struct{})}
	if o.Cluster != nil {
		s.cl = newCluster(s, *o.Cluster, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
	}
	go s.accept()
	go s.sweep()
	return s, nil
}

func (s *Server) Addr() net.Addr { return s.ln.Addr() }
