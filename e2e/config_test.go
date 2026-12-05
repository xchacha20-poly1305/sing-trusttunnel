//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

type protocolSpec struct {
	name             string
	quic             bool
	upstreamProtocol string
}

var testProtocols = []protocolSpec{
	{name: "HTTP2", quic: false, upstreamProtocol: "http2"},
	{name: "HTTP3", quic: true, upstreamProtocol: "http3"},
}

type singAuthUser struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type singClientConfig struct {
	Server        string `json:"Server"`
	ServerPort    uint16 `json:"ServerPort"`
	Username      string `json:"Username"`
	Password      string `json:"Password"`
	ServerName    string `json:"ServerName,omitempty"`
	AllowInsecure bool   `json:"AllowInsecure,omitempty"`
	HealthCheck   bool   `json:"HealthCheck,omitempty"`
	QUIC          bool   `json:"QUIC,omitempty"`
	Listen        string `json:"Listen,omitempty"`
	ListenPort    uint16 `json:"ListenPort,omitempty"`
}

type singServerConfig struct {
	Listen     string         `json:"Listen"`
	ListenPort uint16         `json:"ListenPort"`
	Cert       string         `json:"Cert"`
	Key        string         `json:"Key"`
	ServerName string         `json:"ServerName"`
	Users      []singAuthUser `json:"Users"`
	ListenQUIC bool           `json:"ListenQUIC"`
}

func writeJSONConfig(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	require.NoError(t, err)
	writeFile0644(t, path, data)
}

func writeOfficialEndpointConfigs(
	t *testing.T,
	dir string,
	listenAddr string,
	hostname string,
	username string,
	password string,
) (vpnPath string, hostsPath string) {
	t.Helper()

	_ = generateSelfSignedCert(t, dir, hostname)

	credsTOML := fmt.Sprintf(
		"[[client]]\nusername = %q\npassword = %q\n",
		username,
		password,
	)
	writeFile0644(t, filepath.Join(dir, "credentials.toml"), []byte(credsTOML))

	vpnTOML := fmt.Sprintf(`listen_address = %q
ipv6_available = false
allow_private_network_connections = true
credentials_file = "/work/credentials.toml"

[listen_protocols.http1]
[listen_protocols.http2]
[listen_protocols.quic]
`, listenAddr)
	vpnPath = filepath.Join(dir, "vpn.toml")
	writeFile0644(t, vpnPath, []byte(vpnTOML))

	hostsTOML := fmt.Sprintf(`[[main_hosts]]
hostname = %q
cert_chain_path = "/work/cert.pem"
private_key_path = "/work/key.pem"
`, hostname)
	hostsPath = filepath.Join(dir, "hosts.toml")
	writeFile0644(t, hostsPath, []byte(hostsTOML))

	return vpnPath, hostsPath
}

func writeOfficialClientConfig(
	t *testing.T,
	dir string,
	filename string,
	hostname string,
	endpointAddr string,
	username string,
	password string,
	upstreamProtocol string,
	socksAddr string,
) string {
	t.Helper()

	var socksSection string
	if socksAddr != "" {
		socksSection = fmt.Sprintf("\n[listener.socks]\naddress = %q\n", socksAddr)
	}

	clientTOML := fmt.Sprintf(`loglevel = "debug"
vpn_mode = "general"
killswitch_enabled = false

[endpoint]
hostname = %q
addresses = [%q]
username = %q
password = %q
skip_verification = true
upstream_protocol = %q
%s`, hostname, endpointAddr, username, password, upstreamProtocol, socksSection)

	path := filepath.Join(dir, filename)
	writeFile0644(t, path, []byte(clientTOML))
	return path
}
