package sniffer

import (
	"io"
	"net"
)

// PeekConn replays pre-read (sniffed) bytes before delegating directly to the
// underlying net.Conn with zero extra buffering overhead.
type PeekConn struct {
	net.Conn
	pre []byte
}

// NewPeekConn wraps conn with already-read bytes pre.
func NewPeekConn(conn net.Conn, pre []byte) *PeekConn {
	return &PeekConn{
		Conn: conn,
		pre:  pre,
	}
}

func (c *PeekConn) Read(p []byte) (int, error) {
	if len(c.pre) > 0 {
		n := copy(p, c.pre)
		c.pre = c.pre[n:]
		if len(c.pre) == 0 {
			c.pre = nil
		}
		return n, nil
	}
	return c.Conn.Read(p)
}

// WriteTo implements io.WriterTo for zero-copy streaming once pre bytes are flushed.
func (c *PeekConn) WriteTo(w io.Writer) (int64, error) {
	var total int64
	if len(c.pre) > 0 {
		n, err := w.Write(c.pre)
		total += int64(n)
		c.pre = c.pre[n:]
		if err != nil {
			return total, err
		}
		c.pre = nil
	}
	n, err := io.Copy(w, c.Conn)
	return total + n, err
}
