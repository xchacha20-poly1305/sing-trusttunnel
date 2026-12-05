//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSingClientToOfficialEndpoint(t *testing.T) {
	t.Parallel()

	for _, proto := range testProtocols {
		t.Run(proto.name, func(t *testing.T) {
			t.Parallel()

			workDir := makeWorkDir(t)
			tcpEchoAddr := startTCPEchoServer(t, "127.0.0.1")
			udpEchoAddr := startUDPEchoServer(t, "127.0.0.1")

			epPort := freeTCPUDPPort(t)
			socksPort := freeTCPPort(t)
			epAddr := F.ToString("127.0.0.1:", epPort)
			socksAddr := F.ToString("127.0.0.1:", socksPort)

			const (
				hostname = "vpn.test.local"
				username = "e2euser"
				password = "e2epassword"
			)

			writeOfficialEndpointConfigs(t, workDir, epAddr, hostname, username, password)
			dockerRun(
				t,
				endpointImage,
				[]volumeMount{{hostPath: workDir, containerPath: "/work", readOnly: true}},
				"-l", "debug", "/work/vpn.toml", "/work/hosts.toml",
			)
			waitTCPReady(t, epAddr, 15*time.Second)

			clientCfgPath := filepath.Join(workDir, "sing-client.json")
			writeJSONConfig(t, clientCfgPath, singClientConfig{
				Server:        "127.0.0.1",
				ServerPort:    epPort,
				Username:      username,
				Password:      password,
				ServerName:    hostname,
				AllowInsecure: true,
				HealthCheck:   true,
				QUIC:          proto.quic,
				Listen:        "127.0.0.1",
				ListenPort:    socksPort,
			})
			startSingCLI(t, "-c", clientCfgPath, "client")
			waitTCPReady(t, socksAddr, 10*time.Second)

			t.Run("TCP_Echo", func(t *testing.T) {
				t.Parallel()
				assertTCPEcho(t, socksAddr, tcpEchoAddr)
			})

			t.Run("TCP_LargePayload", func(t *testing.T) {
				t.Parallel()
				assertTCPLargePayload(t, socksAddr, tcpEchoAddr, 2*1024*1024)
			})

			t.Run("TCP_Concurrent", func(t *testing.T) {
				t.Parallel()
				assertTCPConcurrent(t, socksAddr, tcpEchoAddr, 16)
			})

			t.Run("UDP_Echo", func(t *testing.T) {
				if proto.quic {
					// Upstream TrustTunnel endpoint DroppingSink::write does not flush/check
					// pending_response headers after StreamBlocked, causing quiche FrameUnexpected
					// under concurrent HTTP/3 load.
					// See https://github.com/TrustTunnel/TrustTunnel/issues/164
					t.Skip("skipped due to upstream TrustTunnel HTTP/3 DroppingSink bug: https://github.com/TrustTunnel/TrustTunnel/issues/164")
				}
				t.Parallel()
				assertUDPEcho(t, socksAddr, udpEchoAddr)
			})

			t.Run("AuthFailure", func(t *testing.T) {
				t.Parallel()

				badSocksPort := freeTCPPort(t)
				badSocksAddr := F.ToString("127.0.0.1:", badSocksPort)
				badCfgPath := filepath.Join(workDir, "sing-client-bad-auth.json")
				writeJSONConfig(t, badCfgPath, singClientConfig{
					Server:        "127.0.0.1",
					ServerPort:    epPort,
					Username:      username,
					Password:      "wrong-password",
					ServerName:    hostname,
					AllowInsecure: true,
					HealthCheck:   true,
					QUIC:          proto.quic,
					Listen:        "127.0.0.1",
					ListenPort:    badSocksPort,
				})
				startSingCLI(t, "-c", badCfgPath, "client")
				waitTCPReady(t, badSocksAddr, 10*time.Second)

				assertSOCKSEchoFails(t, badSocksAddr, tcpEchoAddr)
			})
		})
	}
}

func TestOfficialClientToSingServer(t *testing.T) {
	t.Parallel()

	for _, proto := range testProtocols {
		t.Run(proto.name, func(t *testing.T) {
			t.Parallel()

			workDir := makeWorkDir(t)
			echoIP := nonLoopbackIPv4(t)
			tcpEchoAddr := startTCPEchoServer(t, echoIP)
			udpEchoAddr := startUDPEchoServer(t, echoIP)

			srvPort := freeTCPUDPPort(t)
			socksPort := freeTCPPort(t)
			srvAddr := F.ToString("127.0.0.1:", srvPort)
			socksAddr := F.ToString("127.0.0.1:", socksPort)

			const (
				hostname = "vpn.test.local"
				username = "e2euser"
				password = "e2epassword"
			)

			cert := generateSelfSignedCert(t, workDir, hostname)
			serverCfgPath := filepath.Join(workDir, "sing-server.json")
			writeJSONConfig(t, serverCfgPath, singServerConfig{
				Listen:     "127.0.0.1",
				ListenPort: srvPort,
				Cert:       cert.certPath,
				Key:        cert.keyPath,
				ServerName: hostname,
				Users:      []singAuthUser{{Username: username, Password: password}},
				ListenQUIC: true,
			})
			startSingCLI(t, "-c", serverCfgPath, "server")
			waitTCPReady(t, srvAddr, 10*time.Second)

			writeOfficialClientConfig(
				t,
				workDir,
				"client.toml",
				hostname,
				srvAddr,
				username,
				password,
				proto.upstreamProtocol,
				socksAddr,
			)
			dockerRun(
				t,
				clientImage,
				[]volumeMount{{hostPath: workDir, containerPath: "/work", readOnly: true}},
				"--config", "/work/client.toml",
			)
			waitTCPReady(t, socksAddr, 15*time.Second)
			waitSOCKSTunnelReady(t, socksAddr, tcpEchoAddr, 15*time.Second)

			t.Run("TCP_Echo", func(t *testing.T) {
				t.Parallel()
				assertTCPEcho(t, socksAddr, tcpEchoAddr)
			})

			t.Run("TCP_LargePayload", func(t *testing.T) {
				t.Parallel()
				assertTCPLargePayload(t, socksAddr, tcpEchoAddr, 2*1024*1024)
			})

			t.Run("TCP_Concurrent", func(t *testing.T) {
				t.Parallel()
				assertTCPConcurrent(t, socksAddr, tcpEchoAddr, 16)
			})

			t.Run("UDP_Echo", func(t *testing.T) {
				t.Parallel()
				assertUDPEcho(t, socksAddr, udpEchoAddr)
			})

			t.Run("AuthFailure", func(t *testing.T) {
				t.Parallel()

				badSocksPort := freeTCPPort(t)
				badSocksAddr := F.ToString("127.0.0.1:", badSocksPort)
				writeOfficialClientConfig(
					t,
					workDir,
					"client-bad-auth.toml",
					hostname,
					srvAddr,
					username,
					"wrong-password",
					proto.upstreamProtocol,
					badSocksAddr,
				)
				dockerRun(
					t,
					clientImage,
					[]volumeMount{{hostPath: workDir, containerPath: "/work", readOnly: true}},
					"--config", "/work/client-bad-auth.toml",
				)
				waitTCPReady(t, badSocksAddr, 15*time.Second)

				assertSOCKSEchoFails(t, badSocksAddr, tcpEchoAddr)
			})
		})
	}
}

func waitSOCKSTunnelReady(t *testing.T, socksAddr, targetAddr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	probe := []byte("ready-probe")
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		conn, err := socks5DialTCP(ctx, socksAddr, targetAddr)
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			_, wErr := conn.Write(probe)
			if wErr == nil {
				got := make([]byte, len(probe))
				_, rErr := io.ReadFull(conn, got)
				_ = conn.Close()
				cancel()
				if rErr == nil && bytes.Equal(got, probe) {
					return
				}
				lastErr = rErr
			} else {
				_ = conn.Close()
				cancel()
				lastErr = wErr
			}
		} else {
			cancel()
			lastErr = err
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("SOCKS tunnel %s -> %s did not become ready within %s: %v", socksAddr, targetAddr, timeout, lastErr)
}

func assertTCPEcho(t *testing.T, socksAddr, targetAddr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	conn, err := socks5DialTCP(ctx, socksAddr, targetAddr)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(15*time.Second)))

	payload := []byte("hello trusttunnel tcp echo!")
	_, err = conn.Write(payload)
	require.NoError(t, err)

	got := make([]byte, len(payload))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	assert.Equal(t, payload, got)
}

func assertTCPLargePayload(t *testing.T, socksAddr, targetAddr string, size int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	payload := make([]byte, size)
	_, err := rand.Read(payload)
	require.NoError(t, err)
	wantHash := sha256.Sum256(payload)

	conn, err := socks5DialTCP(ctx, socksAddr, targetAddr)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(45*time.Second)))

	writeErrCh := make(chan error, 1)
	go func() {
		_, wErr := conn.Write(payload)
		writeErrCh <- wErr
	}()

	got := make([]byte, size)
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.NoError(t, <-writeErrCh)

	gotHash := sha256.Sum256(got)
	assert.Equal(t, wantHash, gotHash)
}

func assertTCPConcurrent(t *testing.T, socksAddr, targetAddr string, workers int) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := range workers {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()

			conn, err := socks5DialTCP(ctx, socksAddr, targetAddr)
			if err != nil {
				errs <- E.Cause(err, "worker ", i, " dial")
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

			payload := fmt.Appendf(nil, "concurrent-worker-%02d-payload", i)
			if _, err := conn.Write(payload); err != nil {
				errs <- E.Cause(err, "worker ", i, " write")
				return
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				errs <- E.Cause(err, "worker ", i, " read")
				return
			}
			if !bytes.Equal(got, payload) {
				errs <- E.Cause(err, "worker ", i, " mismatch: got ", got, " want ", payload)
			}
		})
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}
}

func assertUDPEcho(t *testing.T, socksAddr, targetAddr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	pc, err := socks5ListenPacket(ctx, socksAddr, targetAddr)
	require.NoError(t, err)
	defer pc.Close()
	require.NoError(t, pc.SetDeadline(time.Now().Add(15*time.Second)))

	udpDst, err := net.ResolveUDPAddr("udp4", targetAddr)
	require.NoError(t, err)
	if ip4 := udpDst.IP.To4(); ip4 != nil {
		udpDst.IP = ip4
	}

	buf := make([]byte, 4096)
	for i := range 3 {
		payload := fmt.Appendf(nil, "hello trusttunnel udp datagram #%d", i)
		_, err = pc.WriteTo(payload, udpDst)
		require.NoError(t, err)

		n, _, err := pc.ReadFrom(buf)
		require.NoError(t, err)
		assert.Equal(t, payload, buf[:n])
	}
}

func assertSOCKSEchoFails(t *testing.T, socksAddr, targetAddr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	conn, err := socks5DialTCP(ctx, socksAddr, targetAddr)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	payload := []byte("should-not-pass-auth")
	if _, err := conn.Write(payload); err != nil {
		return
	}
	got := make([]byte, len(payload))
	_, err = io.ReadFull(conn, got)
	require.Error(t, err, "expected SOCKS5 round-trip to fail with wrong credentials")
}
