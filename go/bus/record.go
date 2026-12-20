package bus

import (
	"bufio"
	"encoding/binary"
	"io"
)

// 65535 max record minus the 16-byte GCM tag
const maxRecordPlain = 65535 - 16

// Buffers plaintext across a whole flush so it is sealed into as few records as possible, never per frame
type recordWriter struct {
	w       *bufio.Writer
	cs      *cipherState
	pt, rec []byte
}

func newRecordWriter(w *bufio.Writer, cs *cipherState) *recordWriter {
	return &recordWriter{w: w, cs: cs, pt: make([]byte, 0, maxRecordPlain), rec: make([]byte, 2, 2+65535)}
}

func (rw *recordWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		c := copy(rw.pt[len(rw.pt):maxRecordPlain], p)
		rw.pt, p = rw.pt[:len(rw.pt)+c], p[c:]
		if len(rw.pt) == maxRecordPlain {
			if err := rw.seal(); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

func (rw *recordWriter) seal() error {
	if len(rw.pt) == 0 {
		return nil
	}
	rw.rec = rw.cs.seal(rw.rec[:2], nil, rw.pt)
	binary.BigEndian.PutUint16(rw.rec, uint16(len(rw.rec)-2))
	rw.pt = rw.pt[:0]
	_, err := rw.w.Write(rw.rec)
	return err
}

// Decrypts records in order and exposes the plaintext as a plain byte stream for the frame parser
type recordReader struct {
	r      *bufio.Reader
	cs     *cipherState
	ct, pt []byte
}

func newRecordReader(r *bufio.Reader, cs *cipherState) *recordReader {
	return &recordReader{r: r, cs: cs, ct: make([]byte, 65535)}
}

func (rr *recordReader) Read(p []byte) (int, error) {
	for len(rr.pt) == 0 {
		var l [2]byte
		if _, err := io.ReadFull(rr.r, l[:]); err != nil {
			return 0, err
		}
		ct := rr.ct[:binary.BigEndian.Uint16(l[:])]
		if _, err := io.ReadFull(rr.r, ct); err != nil {
			return 0, err
		}
		pt, err := rr.cs.open(ct[:0], nil, ct)
		if err != nil {
			return 0, err
		}
		rr.pt = pt
	}
	n := copy(p, rr.pt)
	rr.pt = rr.pt[n:]
	return n, nil
}
