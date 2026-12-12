// Package trusttunnel implements the TrustTunnel protocol.
package trusttunnel

import (
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	Version                 = "v0.4.0-beta.3"
	UDPMagicAddress         = "_udp2"
	ICMPMagicAddress        = "_icmp"
	HealthCheckMagicAddress = "_check"

	AppName = "sing-trusttunnel"

	DefaultQuicStreamReceiveWindow = 131072 // Chrome's default
	DefaultHealthCheckTimeout      = 7 * time.Second
	DefaultSessionTimeout          = 30 * time.Second
	DefaultQuicMaxIdleTimeout      = 2 * (DefaultSessionTimeout + DefaultHealthCheckTimeout)
)

var ErrQUICNotIncluded = E.New("QUIC is not included")

func buildAuth(user auth.User) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user.Username+":"+user.Password))
}

func parse16BytesIP(buffer [16]byte) netip.Addr {
	var zeroPrefix [12]byte
	isIPv4 := bytes.HasPrefix(buffer[:], zeroPrefix[:])
	// Special: check ::1
	isIPv4 = isIPv4 && !(buffer[12] == 0 && buffer[13] == 0 && buffer[14] == 0 && buffer[15] == 1)
	if isIPv4 {
		return netip.AddrFrom4([4]byte(buffer[12:16]))
	}
	return netip.AddrFrom16(buffer)
}

func buildPaddingIP(addr netip.Addr) (buffer [16]byte) {
	if addr.Is6() {
		return addr.As16()
	}
	ipv4 := addr.As4()
	copy(buffer[12:16], ipv4[:])
	return buffer
}

var _ net.Conn = (*httpConn)(nil)

type httpConn struct {
	writer    io.Writer
	flusher   http.Flusher
	body      io.ReadCloser
	wrapError func(error) error
}

func (h *httpConn) Read(b []byte) (n int, err error) {
	n, err = h.body.Read(b)
	return n, h.wrapError(err)
}

func (h *httpConn) Write(b []byte) (n int, err error) {
	n, err = h.writer.Write(b)
	if h.flusher != nil {
		h.flusher.Flush()
	}
	return n, h.wrapError(err)
}

func (h *httpConn) Close() error {
	return common.Close(
		h.writer,
		h.body,
	)
}

func (h *httpConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (h *httpConn) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}

func (h *httpConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (h *httpConn) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (h *httpConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}
