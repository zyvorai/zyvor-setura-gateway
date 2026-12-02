package gateway

import (
	"bytes"
	"net"
	"time"
)

// Go's HTTP server, with cleartext HTTP/2 (h2c) enabled, waits for 14 bytes
// ("PRI * HTTP/2.0") before it reads the request line, and the HTTP/1 parser
// only answers 400 once it has a full line. So a short garbage line, or a TLS
// ClientHello sent to a plain port, got no answer until the header timeout
// closed the connection. sniffListener looks at the first bytes of every
// connection of a plain HTTP port, answers 400 and closes for the two cases
// that can never become a request, and hands everything else to net/http
// unchanged.

const (
	h2cPrefaceLen  = 14 // len("PRI * HTTP/2.0")
	sniffBadReqMsg = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: 16\r\n\r\n400 Bad Request\n"
)

type sniffListener struct{ net.Listener }

func (l *sniffListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &sniffConn{Conn: c}, nil
}

// sniffConn decides on its first Read, on the connection's own goroutine, so
// Accept never waits.
type sniffConn struct {
	net.Conn
	done bool
	buf  []byte // bytes read while sniffing, not yet handed out
	err  error  // read error met while sniffing, returned once buf is empty
}

// NetConn lets callers that need the TCP connection see through the wrapper.
func (c *sniffConn) NetConn() net.Conn { return c.Conn }

// httpTokenByte reports whether b can start an HTTP method.
func httpTokenByte(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_' || b == '.'
}

func (c *sniffConn) reject() {
	c.Conn.SetWriteDeadline(time.Now().Add(time.Second))
	c.Conn.Write([]byte(sniffBadReqMsg))
	c.Conn.Close()
}

func (c *sniffConn) Read(p []byte) (int, error) {
	if !c.done {
		c.done = true
		tmp := make([]byte, 512)
		for {
			n, err := c.Conn.Read(tmp)
			c.buf = append(c.buf, tmp[:n]...)
			if len(c.buf) > 0 && !httpTokenByte(c.buf[0]) {
				c.reject() // TLS handshake or other binary
				return 0, net.ErrClosed
			}
			if i := bytes.IndexByte(c.buf, '\n'); i >= 0 && i < h2cPrefaceLen {
				c.reject() // a request line shorter than any valid one
				return 0, net.ErrClosed
			}
			if err != nil {
				c.err = err
				break
			}
			if len(c.buf) >= h2cPrefaceLen || bytes.IndexByte(c.buf, '\n') >= 0 {
				break
			}
		}
	}
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Read(p)
}
