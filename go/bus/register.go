package bus

import (
	"cmp"
	"encoding/json"
	"math/rand/v2"
	"slices"
	"strconv"
)

// Addrs of the brokers this one is linked to; empty outside cluster mode
func (s *Server) Peers() []string {
	if s.cl == nil {
		return nil
	}
	return s.cl.Peers()
}

// Returns false to drop the connection
func (cl *cluster) frame(p *peer, f []byte) bool {
	if !p.broker {
		// Without encryption there is no key to prove broker membership, so any socket may join
		if cl.s.noise() || f[4] != PEER {
			return false
		}
		p.broker = true
		delete(cl.s.clients, p)
	}
	if f[4] == LOAD {
		p.load, p.capacity = loadOf(bodyOf(f))
		p.hasLoad = true
		return true
	}
	if p.dialed == "" {
		p.send(cl.peerMsg())
	}
	return cl.register(p, string(topicOf(f)), addrList(bodyOf(f)))
}

// LOAD body: [load per unit of capacity, capacity]; a bad or missing capacity counts as 1
func loadOf(body []byte) (float64, float64) {
	var l []any
	json.Unmarshal(body, &l)
	num := func(i int) float64 {
		if i < len(l) {
			if v, ok := l[i].(float64); ok {
				return v
			}
		}
		return 0
	}
	load, capacity := num(0), num(1)
	if capacity <= 0 {
		capacity = 1
	}
	return load, capacity
}

func addrList(body []byte) []string {
	var l []any
	json.Unmarshal(body, &l)
	var out []string
	for _, a := range l {
		if s, ok := a.(string); ok && len(s) < 256 {
			out = append(out, s)
		}
	}
	return out
}

func (cl *cluster) register(p *peer, addr string, list []string) bool {
	if addr == cl.self {
		return false
	}
	if cur := cl.links[addr]; cur != nil && cur != p {
		// Both sides dialed at once: keep the link dialed by the smaller address so both ends agree
		winner := min(cl.self, addr)
		dialer := func(x *peer) string {
			if x.dialed != "" {
				return cl.self
			}
			return addr
		}
		loser := cur
		if dialer(cur) == winner && dialer(p) != winner {
			loser = p
		}
		loser.dup, loser.addr = true, ""
		if loser == p {
			return false
		}
		cur.kill()
	}
	p.addr = addr
	cl.links[addr] = p
	k := cl.known[addr]
	if k == nil {
		k = &known{}
		cl.known[addr] = k
	}
	k.fails, k.dialing = 0, false
	for t, l := range cl.s.subs {
		if l.local > 0 {
			p.send(Encode(SUB, 0, t, []byte(strconv.Itoa(l.local))))
		}
	}
	for _, a := range list {
		cl.learn(a)
	}
	cl.changed()
	return true
}

// The least loaded peers, so clients that fail over or get redirected spread toward spare capacity
func (cl *cluster) advert() []byte {
	links := make([]*peer, 0, len(cl.links))
	for _, p := range cl.links {
		links = append(links, p)
	}
	rand.Shuffle(len(links), func(i, j int) { links[i], links[j] = links[j], links[i] })
	slices.SortStableFunc(links, func(a, b *peer) int { return cmp.Compare(a.load, b.load) })
	addrs := []string{}
	for _, p := range links[:min(advertised, len(links))] {
		addrs = append(addrs, p.addr)
	}
	b, _ := json.Marshal(addrs)
	return Encode(CLUSTER, 0, "", b)
}

func (cl *cluster) changed() {
	f := cl.advert()
	for c := range cl.s.clients {
		c.send(f)
	}
}
