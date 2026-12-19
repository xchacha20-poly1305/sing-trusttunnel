// Package http2client implements a minimal HTTP/2 tunnel client.
package http2client

import (
	"context"
	"net"
	"slices"
	"sync"
	"sync/atomic"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/http/httpguts"
)

type DialFunc func(ctx context.Context) (net.Conn, error)

type Client struct {
	dial      DialFunc
	access    sync.Mutex
	conns     []*clientConn
	dialing   *dialOffer
	closeIdle atomic.Bool
}

type dialOffer struct {
	done   chan struct{}
	cancel context.CancelFunc
	err    error
}

func NewClient(dial DialFunc) *Client {
	return &Client{dial: dial}
}

func (c *Client) Open(ctx context.Context, request Request, keepSession bool) (*StreamConn, error) {
	authority, err := httpguts.PunycodeHostPort(request.Authority)
	if err != nil {
		return nil, E.Cause(err, "encode HTTP/2 authority")
	}
	request.Authority = authority
	var dialed *clientConn
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.access.Lock()
		stream, pending, err := c.tryOpen(request, keepSession)
		if stream != nil || err != nil {
			c.access.Unlock()
			return stream, err
		}
		if pending != nil {
			c.access.Unlock()
			if err := pending.waitSettings(ctx); err != nil {
				return nil, err
			}
			continue
		}
		if dialed != nil && dialed.isClosed() {
			c.access.Unlock()
			return nil, dialed.err
		}
		offer := c.dialing
		if offer == nil {
			dialCtx, cancel := context.WithCancel(ctx)
			offer = &dialOffer{done: make(chan struct{}), cancel: cancel}
			c.dialing = offer
			c.access.Unlock()
			dialed, err = c.dialConn(dialCtx, offer)
			cancel()
			if err != nil {
				return nil, err
			}
			continue
		}
		c.access.Unlock()
		select {
		case <-offer.done:
			if offer.err != nil {
				return nil, offer.err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (c *Client) tryOpen(request Request, keepSession bool) (*StreamConn, *clientConn, error) {
	c.conns = slices.DeleteFunc(c.conns, (*clientConn).isClosed)
	var pending *clientConn
	for _, cc := range c.conns {
		cc.access.Lock()
		switch cc.state() {
		case connWaitSettings:
			pending = cc
		case connReady:
			stream, err := cc.openStream(request, keepSession)
			cc.access.Unlock()
			return stream, nil, err
		}
		cc.access.Unlock()
	}
	return nil, pending, nil
}

func (c *Client) dialConn(ctx context.Context, offer *dialOffer) (*clientConn, error) {
	conn, err := c.dial(ctx)
	c.access.Lock()
	defer close(offer.done)
	if c.dialing != offer {
		c.access.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		offer.err = net.ErrClosed
		return nil, offer.err
	}
	defer c.access.Unlock()
	c.dialing = nil
	if err != nil {
		if ctx.Err() == nil {
			offer.err = err
		}
		return nil, err
	}
	cc := newClientConn(conn, &c.closeIdle)
	c.conns = append(c.conns, cc)
	return cc, nil
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *Client) CloseIdleConnections() {
	c.access.Lock()
	defer c.access.Unlock()
	c.conns = slices.DeleteFunc(c.conns, (*clientConn).closeIfIdle)
}

func (c *Client) ResetConnections() {
	c.access.Lock()
	conns := c.conns
	c.conns = nil
	offer := c.dialing
	c.dialing = nil
	c.access.Unlock()
	if offer != nil {
		offer.cancel()
	}
	for _, conn := range conns {
		conn.close(net.ErrClosed)
	}
}

func (c *Client) Close() error {
	c.ResetConnections()
	return nil
}

func (c *Client) ActiveStreams() int {
	c.access.Lock()
	defer c.access.Unlock()
	total := 0
	for _, cc := range c.conns {
		cc.access.Lock()
		total += len(cc.streams)
		cc.access.Unlock()
	}
	return total
}
