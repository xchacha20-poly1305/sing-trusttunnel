//go:build !with_quic

package trusttunnel

import (
	"net"

	"github.com/sagernet/sing/common/tls"
)

func (c *Client) newHTTP3Client(tlsConfig tls.Config, congestionControlName string) (transportClient, error) {
	return nil, ErrQUICNotIncluded
}

func (s *Service) configHTTP3Server(tlsConfig tls.ServerConfig, packetConn net.PacketConn) error {
	return ErrQUICNotIncluded
}
