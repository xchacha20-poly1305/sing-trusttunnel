//go:build e2e

package e2e_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeeplinkSingConfigToURL_ParsedByOfficialClient(t *testing.T) {
	t.Parallel()

	for _, proto := range testProtocols {
		t.Run(proto.name, func(t *testing.T) {
			t.Parallel()

			workDir := makeWorkDir(t)
			cfgPath := filepath.Join(workDir, "sing-client.json")
			writeJSONConfig(t, cfgPath, singClientConfig{
				Server:        "vpn.test.local",
				ServerPort:    8443,
				Username:      "u1",
				Password:      "p1",
				ServerName:    "sni.test.local",
				AllowInsecure: true,
				QUIC:          proto.quic,
			})

			stdout, stderr, err := runSingCLIOnce(t, "-c", cfgPath, "config-to-url")
			require.NoError(t, err, "config-to-url stderr: %s", stderr)

			uri := extractDeepLinkLine(stdout)
			require.NotEmpty(t, uri, "expected tt:// URI in output: %q", stdout)

			_, wizStderr, err := dockerRunOnce(
				t,
				clientImage,
				[]volumeMount{{hostPath: workDir, containerPath: "/work"}},
				"--setup-wizard",
				"--mode", "non-interactive",
				"--deeplink", uri,
				"--settings", "/work/out.toml",
			)
			require.NoError(t, err, "trusttunnel_client --setup-wizard failed: %s", wizStderr)

			outTOML := readTOMLEndpointSection(t, filepath.Join(workDir, "out.toml"))
			assert.Equal(t, `"vpn.test.local"`, outTOML["hostname"])
			assert.Contains(t, outTOML["addresses"], `"vpn.test.local:8443"`)
			assert.Equal(t, `"u1"`, outTOML["username"])
			assert.Equal(t, `"p1"`, outTOML["password"])
			assert.Equal(t, `"`+proto.upstreamProtocol+`"`, outTOML["upstream_protocol"])
			assert.Equal(t, "true", outTOML["skip_verification"])
			assert.Equal(t, `"sni.test.local"`, outTOML["custom_sni"])
		})
	}
}

func TestDeeplinkOfficialClientExport_ParsedBySingCLI(t *testing.T) {
	t.Parallel()

	for _, proto := range testProtocols {
		t.Run(proto.name, func(t *testing.T) {
			t.Parallel()

			workDir := makeWorkDir(t)
			writeOfficialClientConfig(
				t,
				workDir,
				"client.toml",
				"vpn.test.local",
				"127.0.0.1:8443",
				"u1",
				"p1",
				proto.upstreamProtocol,
				"",
			)

			stdout, stderr, err := dockerRunOnce(
				t,
				clientImage,
				[]volumeMount{{hostPath: workDir, containerPath: "/work", readOnly: true}},
				"--export-deeplink",
				"--config", "/work/client.toml",
			)
			require.NoError(t, err, "trusttunnel_client --export-deeplink stderr: %s", stderr)

			uri := extractDeepLinkLine(stdout)
			require.NotEmpty(t, uri, "expected tt:// URI in output: %q", stdout)

			cfgOut, cfgErr, err := runSingCLIOnce(t, "url-to-config", "client", uri)
			require.NoError(t, err, "url-to-config stderr: %s", cfgErr)

			var parsed singClientConfig
			require.NoError(t, json.Unmarshal([]byte(cfgOut), &parsed))
			assert.Equal(t, "vpn.test.local", parsed.Server)
			assert.Equal(t, uint16(8443), parsed.ServerPort)
			assert.Equal(t, "u1", parsed.Username)
			assert.Equal(t, "p1", parsed.Password)
			assert.Equal(t, proto.quic, parsed.QUIC)
			assert.True(t, parsed.AllowInsecure)
		})
	}
}

func TestDeeplinkOfficialEndpointExport_ParsedBySingCLI(t *testing.T) {
	t.Parallel()

	workDir := makeWorkDir(t)
	writeOfficialEndpointConfigs(t, workDir, "127.0.0.1:8443", "vpn.test.local", "e2euser", "e2epass")

	stdout, stderr, err := dockerRunOnce(
		t,
		endpointImage,
		[]volumeMount{{hostPath: workDir, containerPath: "/work", readOnly: true}},
		"/work/vpn.toml",
		"/work/hosts.toml",
		"-c", "e2euser",
		"-a", "127.0.0.1:8443",
	)
	require.NoError(t, err, "trusttunnel_endpoint -c stderr: %s", stderr)

	uri := extractDeepLinkLine(stdout)
	require.NotEmpty(t, uri, "expected tt:// URI in endpoint output: %q", stdout)

	cfgOut, cfgErr, err := runSingCLIOnce(t, "url-to-config", "client", uri)
	require.NoError(t, err, "url-to-config stderr: %s", cfgErr)

	var parsed singClientConfig
	require.NoError(t, json.Unmarshal([]byte(cfgOut), &parsed))
	assert.Equal(t, "vpn.test.local", parsed.Server)
	assert.Equal(t, uint16(8443), parsed.ServerPort)
	assert.Equal(t, "e2euser", parsed.Username)
	assert.Equal(t, "e2epass", parsed.Password)
}

func readTOMLEndpointSection(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)

	fields := make(map[string]string)
	inEndpoint := false
	for line := range strings.SplitSeq(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			inEndpoint = trimmed == "[endpoint]"
			continue
		}
		if !inEndpoint {
			continue
		}
		key, val, cut := strings.Cut(trimmed, "=")
		if !cut {
			continue
		}
		fields[strings.TrimSpace(key)] = strings.TrimSpace(val)
	}
	return fields
}
