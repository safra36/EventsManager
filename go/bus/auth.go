package bus

import (
	"bufio"
	"net"
)

// Brokers authenticate with the separate cluster key, so a client holding only the client key can't pose as one
const brokerIdentity = "@broker"

func (s *Server) noise() bool { return s.o.PSK != nil || s.o.PSKLookup != nil }

// Returns the frame reader, the sealing cipher (nil for plain TCP), the identity Authorize may trust, and whether
// the peer proved it is a broker
func (s *Server) secure(c net.Conn) (*bufio.Reader, *cipherState, string, bool, error) {
	r := bufio.NewReaderSize(c, 256<<10)
	if !s.noise() {
		return r, nil, "", false, nil
	}
	id, send, recv, err := serverHandshake(c, r, func(id string) []byte {
		if id == brokerIdentity {
			if s.o.Cluster == nil {
				return nil
			}
			return s.o.Cluster.PSK
		}
		if s.o.PSKLookup != nil {
			return s.o.PSKLookup(id)
		}
		return s.o.PSK
	})
	if err != nil {
		return nil, nil, "", false, err
	}
	broker := id == brokerIdentity
	// With one shared key the identity is whatever the client picked, so it proves nothing
	if broker || s.o.PSKLookup == nil {
		id = ""
	}
	return bufio.NewReaderSize(newRecordReader(r, recv), 256<<10), send, id, broker, nil
}

// psk nil means plain TCP
func dialSecure(addr string, psk []byte, identity string) (net.Conn, *bufio.Reader, *cipherState, error) {
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, nil, nil, err
	}
	r := bufio.NewReaderSize(nc, 256<<10)
	if psk == nil {
		return nc, r, nil, nil
	}
	send, recv, err := clientHandshake(nc, r, psk, identity)
	if err != nil {
		nc.Close()
		return nil, nil, nil, err
	}
	return nc, bufio.NewReaderSize(newRecordReader(r, recv), 256<<10), send, nil
}
