package trusttunnel

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"time"

	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/common/tls"

	"golang.org/x/net/http2"
)

type transportClient interface {
	OpenStream(ctx context.Context, request *http.Request, onResponse func()) (net.Conn, error)
	RoundTrip(ctx context.Context, request *http.Request) (*http.Response, error)
	SetKeepIdleConnections(keep bool)
	CloseIdleConnections()
	ResetConnections()
	Close() error
}

type keepSessionKey struct{}

func ContextWithKeepSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, (*keepSessionKey)(nil), true)
}

func keepSessionFromContext(ctx context.Context) bool {
	keep, _ := ctx.Value((*keepSessionKey)(nil)).(bool)
	return keep
}

type ClientOptions struct {
	Ctx                   context.Context
	Detour                N.Dialer
	Server                M.Socksaddr
	Auth                  auth.User
	TLSConfig             tls.Config
	QUIC                  bool
	QUICCongestionControl string
	HealthCheck           bool
	// UserAgents is a collection of the user agent you want to show.
	// Due to they may be used for discriminatory use, we are consider not to upload it.
	UserAgents ClientUserAgents
	// ResolveFunc is the function to resolve FQDN for packet conn.
	// If not set, the packet conn will reject FQDN when writing.
	ResolveFunc func(fqdn string) (netip.Addr, error)
}

type ClientUserAgents struct {
	AppName              string
	TCPUserAgent         string
	UDPUserAgent         string
	ICMPUserAgent        string
	HealthCheckUserAgent string
}

func NewUserAgentFromAppName(name string) ClientUserAgents {
	name = truncateAppName(name)
	return ClientUserAgents{
		AppName:              name,
		TCPUserAgent:         runtime.GOOS + " " + name + "/" + Version,
		UDPUserAgent:         runtime.GOOS + " " + UDPMagicAddress,
		ICMPUserAgent:        runtime.GOOS + " " + ICMPMagicAddress,
		HealthCheckUserAgent: runtime.GOOS,
	}
}

type Client struct {
	ctx         context.Context
	detour      N.Dialer
	server      M.Socksaddr
	auth        string
	transport   transportClient
	healthCheck *healthCheckScheduler
	userAgents  ClientUserAgents
	timeFunc    func() time.Time
	resolveFunc func(fqdn string) (netip.Addr, error)
	cancel      context.CancelFunc
}

func NewClient(options ClientOptions) (client *Client, err error) {
	options.UserAgents.AppName = truncateAppName(options.UserAgents.AppName)
	client = &Client{
		detour:      options.Detour,
		server:      options.Server,
		auth:        buildAuth(options.Auth),
		userAgents:  options.UserAgents,
		resolveFunc: options.ResolveFunc,
	}
	client.ctx, client.cancel = context.WithCancel(options.Ctx)
	nextProtos := options.TLSConfig.NextProtos()
	if options.QUIC {
		if len(nextProtos) == 0 {
			nextProtos = []string{"h3"}
			options.TLSConfig.SetNextProtos(nextProtos)
		} else if !slices.Contains(nextProtos, "h3") {
			return nil, E.New("require alpn h3")
		}
		client.timeFunc = ntp.TimeFuncFromContext(options.Ctx)
		if client.timeFunc == nil {
			client.timeFunc = time.Now
		}
		client.transport, err = client.newHTTP3Client(options.TLSConfig, options.QUICCongestionControl)
		if err != nil {
			return nil, err
		}
	} else {
		if len(nextProtos) == 0 {
			nextProtos = []string{http2.NextProtoTLS}
			options.TLSConfig.SetNextProtos(nextProtos)
		} else if !slices.Contains(nextProtos, http2.NextProtoTLS) {
			return nil, E.New("require alpn h2")
		}
		client.transport = newHTTP2Client(func(ctx context.Context) (net.Conn, error) {
			return client.dialTLS(ctx, options.TLSConfig)
		})
	}
	client.healthCheck = newHealthCheckScheduler(client, options.HealthCheck)
	client.healthCheck.Start()
	return client, nil
}

func (c *Client) dialTLS(ctx context.Context, tlsConfig tls.Config) (net.Conn, error) {
	conn, err := c.detour.DialContext(ctx, N.NetworkTCP, c.server)
	if err != nil {
		return nil, err
	}
	tlsConn, err := tls.ClientHandshake(ctx, conn, tlsConfig)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if alpn := tlsConn.ConnectionState().NegotiatedProtocol; alpn != http2.NextProtoTLS {
		_ = tlsConn.Close()
		return nil, E.New("unexpected negotiated protocol: ", alpn)
	}
	return tlsConn, nil
}

func (c *Client) buildRequest(host, userAgent string) *http.Request {
	header := make(http.Header)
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

func (c *Client) Dial(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	request := c.buildRequest(destination.String(), c.userAgents.TCPUserAgent)
	return c.transport.OpenStream(ctx, request, c.healthCheck.Postpone)
}

func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	request := c.buildRequest(UDPMagicAddress, c.userAgents.UDPUserAgent)
	stream, err := c.transport.OpenStream(ctx, request, c.healthCheck.Postpone)
	if err != nil {
		return nil, err
	}
	return &clientUDPConn{
		udpConn: udpConn{
			Conn:        stream,
			resolveFunc: c.resolveFunc,
		},
		appName: c.userAgents.AppName,
	}, nil
}

func (c *Client) ListenICMP(ctx context.Context) (*IcmpConn, error) {
	request := c.buildRequest(ICMPMagicAddress, c.userAgents.ICMPUserAgent)
	stream, err := c.transport.OpenStream(ctx, request, c.healthCheck.Postpone)
	if err != nil {
		return nil, err
	}
	return &IcmpConn{conn: stream}, nil
}

func (c *Client) Close() error {
	c.cancel()
	c.healthCheck.Stop()
	return c.transport.Close()
}

func (c *Client) ResetConnections() {
	c.transport.ResetConnections()
	c.healthCheck.Postpone()
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.transport.SetKeepIdleConnections(keep)
	if keep {
		c.healthCheck.Start()
		return
	}
	c.healthCheck.Stop()
}

func (c *Client) CloseIdleConnections() {
	c.transport.CloseIdleConnections()
}

func (c *Client) HealthCheck(ctx context.Context) error {
	defer c.healthCheck.Postpone()
	request := c.buildRequest(HealthCheckMagicAddress, c.userAgents.HealthCheckUserAgent)
	response, err := c.transport.RoundTrip(ctx, request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return E.New("unexpected status code: ", response.StatusCode)
	}
	return nil
}
