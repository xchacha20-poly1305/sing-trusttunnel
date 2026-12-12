package trusttunnel

import (
	"context"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/baderror"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/pipe"
)

type dialOffer struct {
	done chan struct{}
	err  error
}

type http2Client struct {
	transport *http.Transport
	server    string
	access    sync.Mutex
	sessions  []*http2Session
	dialing   *dialOffer
	closeIdle atomic.Bool
}

type http2Session struct {
	client     *http2Client
	clientConn *http.ClientConn
	streams    int
}

func newHTTP2Client(server string, dial func(ctx context.Context) (net.Conn, error)) *http2Client {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	return &http2Client{
		transport: &http.Transport{
			Protocols:          protocols,
			DisableCompression: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dial(ctx)
			},
		},
		server: server,
	}
}

func (c *http2Client) acquire(ctx context.Context) (*http2Session, error) {
	for {
		c.access.Lock()
		var reserved *http2Session
		c.sessions = slices.DeleteFunc(c.sessions, func(session *http2Session) bool {
			if reserved != nil {
				return false
			}
			if session.clientConn.Reserve() == nil {
				reserved = session
				return false
			}
			if session.streams > 0 {
				return false
			}
			_ = session.clientConn.Close()
			return true
		})
		if reserved != nil {
			reserved.streams++
			c.access.Unlock()
			return reserved, nil
		}
		offer := c.dialing
		if offer == nil {
			offer = &dialOffer{done: make(chan struct{})}
			c.dialing = offer
			c.access.Unlock()
			return c.dialSession(ctx, offer)
		}
		c.access.Unlock()
		select {
		case <-offer.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if offer.err != nil {
			return nil, offer.err
		}
	}
}

func (c *http2Client) dialSession(ctx context.Context, offer *dialOffer) (*http2Session, error) {
	clientConn, err := c.transport.NewClientConn(ctx, "http", c.server)
	c.access.Lock()
	defer c.access.Unlock()
	defer close(offer.done)
	current := c.dialing == offer
	if current {
		c.dialing = nil
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		offer.err = err
		return nil, err
	}
	if !current {
		_ = clientConn.Close()
		return nil, net.ErrClosed
	}
	_ = clientConn.Reserve()
	session := &http2Session{client: c, clientConn: clientConn, streams: 1}
	c.sessions = append(c.sessions, session)
	return session, nil
}

func (c *http2Client) release(session *http2Session, keepSession bool) {
	c.access.Lock()
	defer c.access.Unlock()
	session.streams--
	if session.streams == 0 && !keepSession && c.closeIdle.Load() {
		_ = session.clientConn.Close()
	}
}

func (c *http2Client) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *http2Client) CloseIdleConnections() {
	c.access.Lock()
	defer c.access.Unlock()
	for _, session := range c.sessions {
		if session.streams == 0 {
			_ = session.clientConn.Close()
		}
	}
}

func (c *http2Client) ResetConnections() {
	c.access.Lock()
	defer c.access.Unlock()
	for _, session := range c.sessions {
		_ = session.clientConn.Close()
	}
	c.sessions = nil
	c.dialing = nil
}

func (c *http2Client) Close() error {
	c.ResetConnections()
	return nil
}

func (c *http2Client) activeStreams() int {
	c.access.Lock()
	defer c.access.Unlock()
	total := 0
	for _, session := range c.sessions {
		total += session.streams
	}
	return total
}

func (c *http2Client) OpenStream(ctx context.Context, request *http.Request, onResponse func()) (net.Conn, error) {
	session, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	keepSession := keepSessionFromContext(ctx)
	requestBody, writer := pipe.Pipe()
	streamCtx, cancel := context.WithCancel(context.Background())
	request.Body = requestBody
	stream := &http2StreamConn{
		writer:      writer,
		requestBody: requestBody,
		created:     make(chan struct{}),
		cancel:      cancel,
		onClose:     func() { c.release(session, keepSession) },
	}
	go func() {
		response, err := session.clientConn.RoundTrip(request.WithContext(streamCtx))
		if err == nil && response.StatusCode != http.StatusOK {
			_ = response.Body.Close()
			err = E.New("unexpected status code: ", response.StatusCode)
		}
		if err != nil {
			stream.setup(nil, err)
			_ = stream.writer.Close()
			_ = stream.requestBody.Close()
			return
		}
		if onResponse != nil {
			onResponse()
		}
		stream.setup(response.Body, nil)
	}()
	return stream, nil
}

func (c *http2Client) RoundTrip(ctx context.Context, request *http.Request) (*http.Response, error) {
	session, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	keepSession := keepSessionFromContext(ctx)
	defer c.release(session, keepSession)
	response, err := session.clientConn.RoundTrip(request.WithContext(ctx))
	if err != nil {
		return nil, baderror.WrapH2(err)
	}
	return response, nil
}
