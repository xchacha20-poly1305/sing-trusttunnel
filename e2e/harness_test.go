//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

const (
	defaultEndpointVersion = "1.3.1"
	defaultClientVersion   = "1.3.0"
	maxLogBytes            = 256 * 1024
)

var (
	singBinaryPath string
	endpointImage  string
	clientImage    string
	containerSeq   atomic.Uint64
)

func TestMain(m *testing.M) {
	if _, err := exec.LookPath("docker"); err != nil {
		fmt.Fprintf(os.Stderr, "docker CLI is required for e2e tests: %v\n", err)
		os.Exit(1)
	}
	if out, err := exec.Command("docker", "info").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "docker daemon is not reachable: %v\n%s\n", err, string(out))
		os.Exit(1)
	}

	repoRoot, err := filepath.Abs("..")
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve repo root: %v\n", err)
		os.Exit(1)
	}

	buildDir, err := os.MkdirTemp("", "sing-trusttunnel-e2e-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create temp build dir: %v\n", err)
		os.Exit(1)
	}

	singBinaryPath = filepath.Join(buildDir, "sing-trusttunnel")
	buildCmd := exec.Command("go", "build", "-tags", "with_quic", "-o", singBinaryPath, "./cmd/sing-trusttunnel")
	buildCmd.Dir = repoRoot
	buildCmd.Stdout = os.Stdout
	buildCmd.Stderr = os.Stderr
	if err := buildCmd.Run(); err != nil {
		_ = os.RemoveAll(buildDir)
		fmt.Fprintf(os.Stderr, "build sing-trusttunnel: %v\n", err)
		os.Exit(1)
	}

	epVersion := envOrDefault("TRUSTTUNNEL_VERSION", defaultEndpointVersion)
	cliVersion := envOrDefault("TRUSTTUNNEL_CLIENT_VERSION", defaultClientVersion)
	endpointImage = "sing-trusttunnel-e2e-endpoint:v" + epVersion
	clientImage = "sing-trusttunnel-e2e-client:v" + cliVersion

	if os.Getenv("E2E_SKIP_DOCKER_BUILD") != "1" {
		dockerDir := filepath.Join(repoRoot, "e2e", "docker")
		if err := buildDockerImage(endpointImage, filepath.Join(dockerDir, "endpoint.Dockerfile"), dockerDir, "TT_VERSION="+epVersion); err != nil {
			_ = os.RemoveAll(buildDir)
			fmt.Fprintf(os.Stderr, "build endpoint image: %v\n", err)
			os.Exit(1)
		}
		if err := buildDockerImage(clientImage, filepath.Join(dockerDir, "client.Dockerfile"), dockerDir, "TTC_VERSION="+cliVersion); err != nil {
			_ = os.RemoveAll(buildDir)
			fmt.Fprintf(os.Stderr, "build client image: %v\n", err)
			os.Exit(1)
		}
	}

	code := m.Run()
	_ = os.RemoveAll(buildDir)
	os.Exit(code)
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func buildDockerImage(tag, dockerfile, contextDir, buildArg string) error {
	cmd := exec.Command(
		"docker", "build",
		"-t", tag,
		"-f", dockerfile,
		"--build-arg", buildArg,
		contextDir,
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// ringBuffer is a bounded, concurrency-safe buffer for capturing process logs.
type ringBuffer struct {
	access sync.Mutex
	buffer []byte
}

func (r *ringBuffer) Write(p []byte) (int, error) {
	r.access.Lock()
	defer r.access.Unlock()
	r.buffer = append(r.buffer, p...)
	if len(r.buffer) > maxLogBytes {
		excess := len(r.buffer) - maxLogBytes
		r.buffer = bytes.Clone(r.buffer[excess:])
	}
	return len(p), nil
}

func (r *ringBuffer) String() string {
	r.access.Lock()
	defer r.access.Unlock()
	return string(r.buffer)
}

type volumeMount struct {
	hostPath      string
	containerPath string
	readOnly      bool
}

func (m volumeMount) flagValue() string {
	val := m.hostPath + ":" + m.containerPath
	if m.readOnly {
		val += ":ro"
	}
	return val
}

func dockerRun(t *testing.T, image string, mounts []volumeMount, args ...string) {
	t.Helper()

	name := fmt.Sprintf("sing-trusttunnel-e2e-%d-%d", os.Getpid(), containerSeq.Add(1))
	dockerArgs := make([]string, 0, 6+len(mounts)*2+len(args))
	dockerArgs = append(dockerArgs, "run", "--rm", "--name", name, "--network", "host")
	for _, m := range mounts {
		dockerArgs = append(dockerArgs, "-v", m.flagValue())
	}
	dockerArgs = append(dockerArgs, image)
	dockerArgs = append(dockerArgs, args...)

	logs := &ringBuffer{}
	cmd := exec.Command("docker", dockerArgs...)
	cmd.Stdout = logs
	cmd.Stderr = logs

	require.NoError(t, cmd.Start(), "start docker container %s", image)

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = exec.CommandContext(stopCtx, "docker", "stop", "-t", "2", name).Run()
		_ = exec.CommandContext(stopCtx, "docker", "rm", "-f", name).Run()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-done
		}
		if t.Failed() {
			t.Logf("=== Container logs (%s / %s) ===\n%s", image, name, logs.String())
		}
	})
}

func dockerRunOnce(t *testing.T, image string, mounts []volumeMount, args ...string) (string, string, error) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	dockerArgs := make([]string, 0, 4+len(mounts)*2+len(args))
	dockerArgs = append(dockerArgs, "run", "--rm", "--network", "host")
	for _, m := range mounts {
		dockerArgs = append(dockerArgs, "-v", m.flagValue())
	}
	dockerArgs = append(dockerArgs, image)
	dockerArgs = append(dockerArgs, args...)

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", dockerArgs...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func startSingCLI(t *testing.T, args ...string) {
	t.Helper()

	logs := &ringBuffer{}
	cmd := exec.Command(singBinaryPath, args...)
	cmd.Stdout = logs
	cmd.Stderr = logs

	require.NoError(t, cmd.Start(), "start sing-trusttunnel %v", args)

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(os.Interrupt)
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-done
		}
		if t.Failed() {
			t.Logf("=== sing-trusttunnel logs (%v) ===\n%s", args, logs.String())
		}
	})
}

func runSingCLIOnce(t *testing.T, args ...string) (string, string, error) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, singBinaryPath, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

type testCert struct {
	certPath string
	keyPath  string
	certDER  []byte
}

func generateSelfSignedCert(t *testing.T, dir string, hostname string) testCert {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	require.NoError(t, err)

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: hostname,
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{hostname},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	keyBytes, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeFile0644(t, certPath, certPEM)
	writeFile0644(t, keyPath, keyPEM)

	return testCert{
		certPath: certPath,
		keyPath:  keyPath,
		certDER:  der,
	}
}

func makeWorkDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o777))
	return dir
}

func writeFile0644(t *testing.T, path string, data []byte) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, data, 0o644))
	require.NoError(t, os.Chmod(path, 0o644))
}

func freeTCPPort(t *testing.T) uint16 {
	t.Helper()
	listen, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
	require.NoError(t, err)
	defer listen.Close()
	return uint16(listen.Addr().(*net.TCPAddr).Port)
}

func freeTCPUDPPort(t *testing.T) uint16 {
	t.Helper()
	for range 16 {
		listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := uint16(listener.Addr().(*net.TCPAddr).Port)
		packetConn, err := net.ListenPacket(N.NetworkUDP, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
		if err != nil {
			_ = listener.Close()
			continue
		}
		_ = packetConn.Close()
		_ = listener.Close()
		return port
	}
	t.Fatal("failed to allocate free dual-stack TCP/UDP port on 127.0.0.1")
	return 0
}

// nonLoopbackIPv4 returns an active non-loopback IPv4 address on the host.
// Official trusttunnel_client forcibly bypasses loopback addresses (127.0.0.0/8),
// so tests routing through trusttunnel_client target a non-loopback local IP.
func nonLoopbackIPv4(t *testing.T) string {
	t.Helper()
	netInterfaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range netInterfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			ip4 := ip.To4()
			if ip4 != nil && !ip4.IsLoopback() && !ip4.IsUnspecified() {
				return ip4.String()
			}
		}
	}
	t.Fatal("no active non-loopback IPv4 interface found")
	return ""
}

func waitTCPReady(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout(N.NetworkTCP, addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("TCP endpoint %s did not become ready within %s: %v", addr, timeout, lastErr)
}

func startTCPEchoServer(t *testing.T, listenIP string) string {
	t.Helper()
	ln, err := net.Listen(N.NetworkTCP, net.JoinHostPort(listenIP, "0"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	return ln.Addr().String()
}

func startUDPEchoServer(t *testing.T, listenIP string) string {
	t.Helper()
	packetConn, err := net.ListenPacket(N.NetworkUDP, net.JoinHostPort(listenIP, "0"))
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = packetConn.Close()
	})

	go func() {
		buffer := make([]byte, 64*1024)
		for {
			n, addr, err := packetConn.ReadFrom(buffer)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			_, _ = packetConn.WriteTo(buffer[:n], addr)
		}
	}()

	return packetConn.LocalAddr().String()
}

func socks5DialTCP(ctx context.Context, socksAddr, targetAddr string) (net.Conn, error) {
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddr(socksAddr), socks.Version5, "", "")
	return client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(targetAddr))
}

func socks5ListenPacket(ctx context.Context, socksAddr, targetAddr string) (net.PacketConn, error) {
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddr(socksAddr), socks.Version5, "", "")
	return client.ListenPacket(ctx, M.ParseSocksaddr(targetAddr))
}

func extractDeepLinkLine(output string) string {
	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "tt://") {
			return trimmed
		}
	}
	return ""
}
