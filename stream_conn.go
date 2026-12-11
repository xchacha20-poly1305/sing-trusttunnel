package trusttunnel

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/baderror"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type http2StreamConn struct {
	writer      net.Conn
	requestBody net.Conn
	created     chan struct{}
	reader      io.ReadCloser
	err         error
	cancel      context.CancelFunc
	onClose     func()
	access      sync.Mutex
	closed      atomic.Bool
}

func (c *http2StreamConn) setup(reader io.ReadCloser, err error) {
	c.access.Lock()
	closed := c.closed.Load()
	if closed {
		c.err = net.ErrClosed
	} else {
		c.reader = reader
		c.err = err
	}
	close(c.created)
	c.access.Unlock()
	if closed && reader != nil {
		_ = reader.Close()
	}
}

func (c *http2StreamConn) Read(p []byte) (int, error) {
	<-c.created
	if c.err != nil {
		return 0, c.wrapError(c.err)
	}
	n, err := c.reader.Read(p)
	return n, c.wrapError(err)
}

func (c *http2StreamConn) Write(p []byte) (int, error) {
	n, err := c.writer.Write(p)
	return n, c.wrapError(err)
}

func (c *http2StreamConn) wrapError(err error) error {
	if err == nil {
		return nil
	}
	if c.closed.Load() || strings.Contains(err.Error(), "client connection force closed") {
		return net.ErrClosed
	}
	select {
	case <-c.created:
		if c.err != nil {
			err = c.err
		}
	default:
	}
	return baderror.WrapH2(err)
}

func (c *http2StreamConn) CloseWrite() error {
	return c.writer.Close()
}

func (c *http2StreamConn) Close() error {
	c.access.Lock()
	if c.closed.Swap(true) {
		c.access.Unlock()
		return nil
	}
	reader := c.reader
	c.access.Unlock()
	_ = c.writer.Close()
	_ = c.requestBody.Close()
	if reader != nil {
		_ = reader.Close()
	}
	c.cancel()
	c.onClose()
	return nil
}

func (c *http2StreamConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *http2StreamConn) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *http2StreamConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *http2StreamConn) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *http2StreamConn) SetWriteDeadline(t time.Time) error {
	return c.writer.SetWriteDeadline(t)
}

func (c *http2StreamConn) NeedAdditionalReadDeadline() bool {
	return true
}

var (
	_ net.Conn      = (*http2StreamConn)(nil)
	_ N.WriteCloser = (*http2StreamConn)(nil)
)
