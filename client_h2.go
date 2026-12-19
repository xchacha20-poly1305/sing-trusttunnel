package trusttunnel

import (
	"context"
	"net"
	"net/http"

	"github.com/xchacha20-poly1305/sing-trusttunnel/internal/http2client"
)

type http2Client struct {
	*http2client.Client
	headers           [3]http2client.Header
	healthCheckHeader http2client.Header
}

func newHTTP2Client(auth string, userAgents ClientUserAgents, dial http2client.DialFunc) (*http2Client, error) {
	tcpHeader, err := newHTTP2Header(auth, userAgents.TCPUserAgent)
	if err != nil {
		return nil, err
	}
	udpHeader, err := newHTTP2Header(auth, userAgents.UDPUserAgent)
	if err != nil {
		return nil, err
	}
	icmpHeader, err := newHTTP2Header(auth, userAgents.ICMPUserAgent)
	if err != nil {
		return nil, err
	}
	healthCheckHeader, err := newHTTP2Header(auth, userAgents.HealthCheckUserAgent)
	if err != nil {
		return nil, err
	}
	return &http2Client{
		Client: http2client.NewClient(dial),
		headers: [3]http2client.Header{
			streamKindTCP:  tcpHeader,
			streamKindUDP:  udpHeader,
			streamKindICMP: icmpHeader,
		},
		healthCheckHeader: healthCheckHeader,
	}, nil
}

func newHTTP2Header(auth, userAgent string) (http2client.Header, error) {
	header := make(http.Header, 2)
	header.Add("User-Agent", userAgent)
	header.Add("Proxy-Authorization", auth)
	return http2client.NewHeader(header)
}

func (c *http2Client) activeStreams() int {
	return c.ActiveStreams()
}

func (c *http2Client) OpenStream(ctx context.Context, kind streamKind, authority string, onResponse func()) (net.Conn, error) {
	stream, err := c.Open(ctx, http2client.Request{
		Method:     http.MethodConnect,
		Authority:  authority,
		Header:     c.headers[kind],
		OnResponse: onResponse,
	}, keepSessionFromContext(ctx))
	if err != nil {
		return nil, err
	}
	return stream, nil
}

func (c *http2Client) HealthCheck(ctx context.Context) error {
	stream, err := c.Open(ctx, http2client.Request{
		Method:    http.MethodConnect,
		Authority: HealthCheckMagicAddress,
		Header:    c.healthCheckHeader,
		EndStream: true,
	}, keepSessionFromContext(ctx))
	if err != nil {
		return err
	}
	defer stream.Close()
	return stream.WaitResponse(ctx)
}
