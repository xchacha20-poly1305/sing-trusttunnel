//go:build go1.27 && !http2legacy && badlinkname

package trusttunnel

import (
	"net"
	"net/http"
	_ "unsafe"

	"golang.org/x/net/http2"
)

// Same method set as net/http.genericClientConn, the interface returned by
// (*net/http.Transport).http2NewClientConn.
type genericClientConn interface {
	Available() int
	Close() error
	Err() error
	InFlight() int
	Release()
	Reserve() error
	RoundTrip(request *http.Request) (*http.Response, error)
}

type http2ClientConn struct {
	genericClientConn
}

//nolint:staticcheck // Required by golang.org/x/net/http2.(*Transport).init linkname.
//goland:noinspection GoDeprecation
func newHTTP2ClientConn(transport *http2.Transport, conn net.Conn) (*http2ClientConn, error) {
	h1Transport := http2TransportInit(transport)
	transportFromH1Transport(h1Transport)
	genericConn, err := transportHTTP2NewClientConn(h1Transport, conn, nil)
	if err != nil {
		return nil, err
	}
	return &http2ClientConn{genericConn}, nil
}

func (c *http2ClientConn) reserveNewRequest() bool {
	return c.Reserve() == nil
}

func (c *http2ClientConn) roundTrip(request *http.Request) (*http.Response, error) {
	return c.RoundTrip(request)
}

//nolint:staticcheck // Required by golang.org/x/net/http2.(*Transport).init linkname.
//go:linkname http2TransportInit golang.org/x/net/http2.(*Transport).init
//goland:noinspection GoDeprecation
func http2TransportInit(transport *http2.Transport) *http.Transport

//go:linkname transportFromH1Transport net/http/internal/http2_test.transportFromH1Transport
func transportFromH1Transport(transport *http.Transport) any

//go:linkname transportHTTP2NewClientConn net/http.(*Transport).http2NewClientConn
func transportHTTP2NewClientConn(transport *http.Transport, conn net.Conn, internalStateHook func()) (genericClientConn, error)
