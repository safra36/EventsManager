package bus

import (
	"bufio"
	"io"
	"net"
	"sync"
)

// A mutex-guarded slice instead of a bounded channel: senders must never block (a stuck peer would stall
// whoever routes to it), yet a channel sized in frames can't express the byte limit for slow consumers.
type conn struct {
	net.Conn
	maxQueued int
	seal      *cipherState
	mu        sync.Mutex
	q, spare  [][]byte
	queued    int
	ending    bool
	wake      chan struct{}
	done      chan struct{}
	once      sync.Once
}

const sendBuffer = 4 << 20

// seal is nil for plain TCP
func newConn(c net.Conn, maxQueued int, seal *cipherState) *conn {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
		// With Windows' default send buffer, a writer flushing a backlog to a slower reader sat blocked in
		// Write with nothing reaching the peer for 200-550 ms at a time; a larger kernel buffer removed those
		// stalls (Rust client pub/sub against this server: 0.6-1.1M -> 1.2-2.1M msg/s)
		tc.SetWriteBuffer(sendBuffer)
	}
	k := &conn{Conn: c, maxQueued: maxQueued, seal: seal, wake: make(chan struct{}, 1), done: make(chan struct{})}
	go k.writer()
	return k
}

func (k *conn) send(f []byte) {
	k.mu.Lock()
	if k.ending {
		k.mu.Unlock()
		return
	}
	// Only the frame that finds the queue empty has to wake the writer; it drains until empty before sleeping
	idle := len(k.q) == 0
	k.q = append(k.q, f)
	k.queued += len(f)
	over := k.maxQueued > 0 && k.queued > k.maxQueued
	k.mu.Unlock()
	if over {
		// A peer that can't keep up is dropped rather than buffered without bound
		k.kill()
		return
	}
	if !idle {
		return
	}
	select {
	case k.wake <- struct{}{}:
	default:
	}
}

// Flushes whatever is queued, then closes, like socket.end()
func (k *conn) end() {
	k.mu.Lock()
	k.ending = true
	k.mu.Unlock()
	select {
	case k.wake <- struct{}{}:
	default:
	}
}

func (k *conn) kill() {
	k.once.Do(func() {
		close(k.done)
		k.Conn.Close()
	})
}

// Writes made while a batch is in flight pile up and go out in the next flush, like Node's cork-per-tick
func (k *conn) writer() {
	w := bufio.NewWriterSize(k.Conn, 64<<10)
	var out io.Writer = w
	var rw *recordWriter
	if k.seal != nil {
		rw = newRecordWriter(w, k.seal)
		out = rw
	}
	for {
		select {
		case <-k.wake:
		case <-k.done:
			return
		}
		for {
			k.mu.Lock()
			batch, ending := k.q, k.ending
			k.q, k.spare = k.spare[:0], nil
			k.mu.Unlock()
			if len(batch) == 0 {
				if rw != nil && rw.seal() != nil || w.Flush() != nil || ending {
					k.kill()
					return
				}
				break
			}
			n := 0
			for i, f := range batch {
				n += len(f)
				batch[i] = nil
				if _, err := out.Write(f); err != nil {
					k.kill()
					return
				}
			}
			// Bytes stay counted until written, so a writer stuck in Write still trips the slow-consumer limit
			k.mu.Lock()
			k.queued -= n
			k.spare = batch[:0]
			k.mu.Unlock()
		}
	}
}
