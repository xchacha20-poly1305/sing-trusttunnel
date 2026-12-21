//go:build with_quic

package trusttunnel

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-quic"
	congestion_meta1 "github.com/sagernet/sing-quic/congestion_meta1"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/tls"
)

func (c *Client) newHTTP3Client(tlsConfig tls.Config, congestionControlName string) (transportClient, error) {
	tlsConfig = tlsConfig.Clone()
	quicConfig := &quic.Config{
		Versions:                   []quic.Version{quic.Version1},
		MaxIdleTimeout:             DefaultQuicMaxIdleTimeout,
		InitialStreamReceiveWindow: DefaultQuicStreamReceiveWindow,
		DisablePathMTUDiscovery:    !(runtime.GOOS == "windows" || runtime.GOOS == "linux" || runtime.GOOS == "android" || runtime.GOOS == "darwin"),
		Allow0RTT:                  false,
	}
	return &http3Client{
		detour:     c.detour,
		server:     c.server,
		auth:       c.auth,
		userAgents: c.userAgents,
		tlsConfig:  tlsConfig,
		quicConfig: quicConfig,
		transport: &http3.Transport{
			DisableCompression: true,
		},
		timeFunc:          c.timeFunc,
		congestionControl: congestionControlName,
	}, nil
}

type dialOffer struct {
	done   chan struct{}
	cancel context.CancelFunc
	err    error
}

type http3Client struct {
	detour            N.Dialer
	server            M.Socksaddr
	auth              string
	userAgents        ClientUserAgents
	tlsConfig         tls.Config
	quicConfig        *quic.Config
	transport         *http3.Transport
	timeFunc          func() time.Time
	congestionControl string
	closeIdle         atomic.Bool
	access            sync.Mutex
	conn              *http3Conn
	dialing           *dialOffer
}

type http3Conn struct {
	*http3.ClientConn
	streams int
}

func (c *http3Client) acquire(ctx context.Context) (*http3Conn, error) {
	for {
		c.access.Lock()
		if c.conn != nil && c.conn.Context().Err() == nil {
			conn := c.conn
			conn.streams++
			c.access.Unlock()
			return conn, nil
		}
		offer := c.dialing
		if offer == nil {
			dialCtx, cancel := context.WithCancel(ctx)
			offer = &dialOffer{done: make(chan struct{}), cancel: cancel}
			c.dialing = offer
			c.access.Unlock()
			conn, err := c.dialConn(dialCtx, offer)
			cancel()
			return conn, err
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

func (c *http3Client) dialConn(ctx context.Context, offer *dialOffer) (*http3Conn, error) {
	var quicConn *quic.Conn
	rawConn, err := c.detour.DialContext(ctx, N.NetworkUDP, c.server)
	if err == nil {
		// What http3 do for tls config: set SNI and set ALPN.
		// We have already done.
		quicConn, err = qtls.DialEarly(ctx, rawConn, c.tlsConfig, c.quicConfig, nil)
		if err != nil {
			_ = rawConn.Close()
		} else {
			setCongestionControl(c.timeFunc, quicConn, c.congestionControl)
			// quic-go never closes a net.Conn it did not create itself, so the socket
			// has to be closed when the QUIC connection ends.
			context.AfterFunc(quicConn.Context(), func() {
				_ = rawConn.Close()
			})
		}
	}
	c.access.Lock()
	defer close(offer.done)
	if c.dialing != offer {
		c.access.Unlock()
		if quicConn != nil {
			_ = quicConn.CloseWithError(0, "")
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
	c.conn = &http3Conn{ClientConn: c.transport.NewClientConn(quicConn), streams: 1}
	return c.conn, nil
}

func (c *http3Client) release(conn *http3Conn, keepSession bool) {
	c.access.Lock()
	defer c.access.Unlock()
	conn.streams--
	if conn.streams == 0 && !keepSession && c.closeIdle.Load() {
		_ = conn.CloseWithError(0, "")
		if c.conn == conn {
			c.conn = nil
		}
	}
}

func (c *http3Client) openRequestStream(ctx context.Context, keepSession bool) (*http3Conn, *http3.RequestStream, error) {
	for retry := true; ; retry = false {
		conn, err := c.acquire(ctx)
		if err != nil {
			return nil, nil, err
		}
		stream, err := conn.OpenRequestStream(ctx)
		if err == nil {
			return conn, stream, nil
		}
		if retry && errors.Is(err, http3.ErrNoMoreStreams) {
			c.access.Lock()
			if c.conn == conn {
				c.conn = nil
			}
			c.access.Unlock()
			c.release(conn, keepSession)
			continue
		}
		c.release(conn, keepSession)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, qtls.WrapError(err)
	}
}

func (c *http3Client) buildRequest(host, userAgent string) *http.Request {
	header := make(http.Header, 2)
	header.Add("User-Agent", userAgent)
	header.Add("Proxy-Authorization", c.auth)
	return &http.Request{
		Method: http.MethodConnect,
		URL: &url.URL{
			Scheme: "https",
			Host:   c.server.String(),
		},
		Header: header,
		Host:   host,
	}
}

func (c *http3Client) OpenStream(ctx context.Context, kind streamKind, authority string, onResponse func()) (net.Conn, error) {
	var userAgent string
	switch kind {
	case streamKindTCP:
		userAgent = c.userAgents.TCPUserAgent
	case streamKindUDP:
		userAgent = c.userAgents.UDPUserAgent
	case streamKindICMP:
		userAgent = c.userAgents.ICMPUserAgent
	}
	request := c.buildRequest(authority, userAgent)
	keepSession := keepSessionFromContext(ctx)
	conn, reqStream, err := c.openRequestStream(ctx, keepSession)
	if err != nil {
		return nil, err
	}
	if err = reqStream.SendRequestHeader(request); err != nil {
		reqStream.CancelRead(0)
		_ = reqStream.Close()
		c.release(conn, keepSession)
		return nil, qtls.WrapError(err)
	}
	stream := &http3StreamConn{
		stream:  reqStream,
		created: make(chan struct{}),
		onClose: func() { c.release(conn, keepSession) },
	}
	go func() {
		response, err := reqStream.ReadResponse()
		if err == nil && response.StatusCode != http.StatusOK {
			err = E.New("unexpected status code: ", response.StatusCode)
		}
		if err != nil {
			stream.setup(err)
			_ = reqStream.SetWriteDeadline(time.Now())
			stream.writeAccess.Lock()
			if !stream.closed.Load() {
				reqStream.CancelRead(0)
				_ = reqStream.Close()
			}
			stream.writeAccess.Unlock()
			return
		}
		if onResponse != nil {
			onResponse()
		}
		stream.setup(nil)
	}()
	return stream, nil
}

func (c *http3Client) HealthCheck(ctx context.Context) error {
	keepSession := keepSessionFromContext(ctx)
	conn, reqStream, err := c.openRequestStream(ctx, keepSession)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() {
		reqStream.CancelRead(0)
		reqStream.CancelWrite(0)
	})
	request := c.buildRequest(HealthCheckMagicAddress, c.userAgents.HealthCheckUserAgent)
	err = reqStream.SendRequestHeader(request)
	var response *http.Response
	if err == nil {
		response, err = reqStream.ReadResponse()
	}
	if !stop() {
		if err == nil {
			_ = response.Body.Close()
		}
		err = ctx.Err()
	}
	if err != nil {
		reqStream.CancelRead(0)
		_ = reqStream.Close()
		c.release(conn, keepSession)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return qtls.WrapError(err)
	}
	_ = response.Body.Close()
	_ = reqStream.Close()
	c.release(conn, keepSession)
	if response.StatusCode != http.StatusOK {
		return E.New("unexpected status code: ", response.StatusCode)
	}
	return nil
}

func (c *http3Client) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *http3Client) CloseIdleConnections() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.conn != nil && c.conn.streams == 0 {
		_ = c.conn.CloseWithError(0, "")
		c.conn = nil
	}
}

func (c *http3Client) ResetConnections() {
	c.access.Lock()
	offer := c.dialing
	c.dialing = nil
	conn := c.conn
	c.conn = nil
	c.access.Unlock()
	if offer != nil {
		offer.cancel()
	}
	if conn != nil {
		_ = conn.CloseWithError(0, "")
	}
}

func (c *http3Client) Close() error {
	c.ResetConnections()
	return c.transport.Close()
}

func (c *http3Client) activeStreams() int {
	c.access.Lock()
	defer c.access.Unlock()
	if c.conn == nil {
		return 0
	}
	return c.conn.streams
}

type http3StreamConn struct {
	stream      *http3.RequestStream
	created     chan struct{}
	err         error
	onClose     func()
	writeAccess sync.Mutex
	closed      atomic.Bool
}

func (c *http3StreamConn) setup(err error) {
	c.err = err
	close(c.created)
}

func (c *http3StreamConn) Read(p []byte) (int, error) {
	<-c.created
	if c.err != nil {
		return 0, c.wrapError(c.err)
	}
	n, err := c.stream.Read(p)
	return n, c.wrapError(err)
}

func (c *http3StreamConn) Write(p []byte) (int, error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	n, err := c.stream.Write(p)
	return n, c.wrapError(err)
}

func (c *http3StreamConn) wrapError(err error) error {
	if err == nil {
		return nil
	}
	if c.closed.Load() {
		return net.ErrClosed
	}
	select {
	case <-c.created:
		if c.err != nil {
			err = c.err
		}
	default:
	}
	return qtls.WrapError(err)
}

func (c *http3StreamConn) CloseWrite() error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	return c.stream.Close()
}

func (c *http3StreamConn) NotifyClose(callback func()) {
	context.AfterFunc(c.stream.Context(), callback)
}

func (c *http3StreamConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	_ = c.stream.SetWriteDeadline(time.Now())
	c.writeAccess.Lock()
	_ = c.stream.Close()
	c.stream.CancelRead(0)
	c.writeAccess.Unlock()
	c.onClose()
	return nil
}

func (c *http3StreamConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *http3StreamConn) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *http3StreamConn) SetDeadline(t time.Time) error {
	return c.stream.SetDeadline(t)
}

func (c *http3StreamConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *http3StreamConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}

func (c *http3StreamConn) NeedAdditionalReadDeadline() bool {
	return true
}

var (
	_ net.Conn      = (*http3StreamConn)(nil)
	_ N.WriteCloser = (*http3StreamConn)(nil)
)

func (s *Service) configHTTP3Server(tlsConfig tls.ServerConfig, packetConn net.PacketConn) error {
	tlsConfig = tlsConfig.Clone().(tls.ServerConfig)
	err := qtls.ConfigureHTTP3(tlsConfig)
	if err != nil {
		return err
	}
	// https://github.com/SagerNet/sing-quic/blob/2afc335e0cddca3346d22ac42b26098faa783975/quic.go#L125
	// qtls.ConfigureHTTP3 never work because http3.ConfigureTLSConfig modified and returns a copy.
	// https://github.com/quic-go/quic-go/blob/c56e8c79d1627cc1ed6005b421b4b0adadd83665/http3/server.go#L47-L63
	tlsConfig.SetNextProtos([]string{http3.NextProtoH3})
	quicListener, err := qtls.ListenEarly(packetConn, tlsConfig, &quic.Config{
		Versions:           []quic.Version{quic.Version1},
		MaxIdleTimeout:     DefaultQuicMaxIdleTimeout,
		MaxIncomingStreams: 1 << 60,
		Allow0RTT:          true,
	}, qtls.ListenOptions{})
	if err != nil {
		return err
	}
	h3Server := &http3.Server{
		Handler:     s,
		IdleTimeout: DefaultSessionTimeout,
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			setCongestionControl(s.timeFunc, conn, s.quicCongestionControl)
			ctx = contextWithWrapError(ctx, qtls.WrapError)
			return ctx
		},
	}
	s.h3Server = h3Server
	s.quicListener = quicListener
	s.packetConn = packetConn
	go func() {
		sErr := h3Server.ServeListener(quicListener)
		if sErr != nil && !E.IsClosedOrCanceled(sErr) {
			s.logger.ErrorContext(s.ctx, "HTTP3 server close: ", sErr)
		}
	}()
	return nil
}

func setCongestionControl(timeFunc func() time.Time, conn *quic.Conn, name string) {
	var congestionControl congestion.CongestionControl
	initialPacketSize := conn.InitialPacketSize()
	switch name {
	case "cubic":
		congestionControl = congestion_meta1.NewCubicSender(
			congestion_meta1.DefaultClock{TimeFunc: timeFunc},
			initialPacketSize,
			false,
		)
	case "reno":
		congestionControl = congestion_meta1.NewCubicSender(
			congestion_meta1.DefaultClock{TimeFunc: timeFunc},
			initialPacketSize,
			true,
		)
	case "", "bbr":
		fallthrough
	default:
		congestionControl = congestion_meta2.NewBbrSenderWithProfile(initialPacketSize, congestion_meta2.ProfileStandard)
	}
	conn.SetCongestionControl(congestionControl)
}
