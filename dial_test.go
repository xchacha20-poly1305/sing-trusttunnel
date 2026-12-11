package trusttunnel

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/tls"

	"github.com/stretchr/testify/require"
)

type failingDialer struct {
	err error
}

func (d *failingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return nil, d.err
}

func (d *failingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, d.err
}

type blockingDialer struct {
	dialCtx chan context.Context
}

func newBlockingDialer() *blockingDialer {
	return &blockingDialer{dialCtx: make(chan context.Context, 1)}
}

func (d *blockingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	select {
	case d.dialCtx <- ctx:
	default:
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (d *blockingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, ctx.Err()
}

type streamCounter interface {
	activeStreams() int
}

func streamCount(client *Client) int {
	if counter, isStreamCounter := client.transport.(streamCounter); isStreamCounter {
		return counter.activeStreams()
	}
	return 0
}

func TestDialReportsDialFailure(t *testing.T) {
	t.Parallel()

	dialErr := E.New("dial refused")
	for name, dial := range map[string]func(ctx context.Context, client *Client) error{
		"TCP": func(ctx context.Context, client *Client) error {
			_, err := client.Dial(ctx, M.ParseSocksaddr("example.com:80"))
			return err
		},
		"UDP": func(ctx context.Context, client *Client) error {
			_, err := client.ListenPacket(ctx)
			return err
		},
		"ICMP": func(ctx context.Context, client *Client) error {
			_, err := client.ListenICMP(ctx)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			serverStd, clientStd := generateTestTLSPair(t)
			s := newTestSetupWith(t, &testServerTLSConfig{config: serverStd}, &testClientTLSConfig{config: clientStd}, &failingDialer{err: dialErr})
			err := dial(t.Context(), s.client)
			require.ErrorIs(t, err, dialErr)
			require.Equal(t, 0, streamCount(s.client))
		})
	}
}

func TestDialRespectsContext(t *testing.T) {
	t.Parallel()

	dialer := newBlockingDialer()
	serverStd, clientStd := generateTestTLSPair(t)
	s := newTestSetupWith(t, &testServerTLSConfig{config: serverStd}, &testClientTLSConfig{config: clientStd}, dialer)

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := s.client.Dial(ctx, M.ParseSocksaddr("example.com:80"))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, 0, streamCount(s.client))

	select {
	case <-dialer.dialCtx:
	default:
		t.Fatal("detour was never dialed")
	}
}

// pipeDialer hands out connections nothing ever reads from, enough for a fake
// TLS handshake that performs no I/O.
type pipeDialer struct {
	access sync.Mutex
	remote []net.Conn
}

func (d *pipeDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	local, remote := net.Pipe()
	d.access.Lock()
	d.remote = append(d.remote, remote)
	d.access.Unlock()
	return local, nil
}

func (d *pipeDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

func (d *pipeDialer) Close() error {
	d.access.Lock()
	defer d.access.Unlock()
	return common.Close(common.Map(d.remote, func(it net.Conn) any { return it })...)
}

// TestDialRejectsUnexpectedALPN covers the check dialTLS has to make itself:
// an HTTP/2 client requires ALPN "h2".
func TestDialRejectsUnexpectedALPN(t *testing.T) {
	t.Parallel()

	dialer := new(pipeDialer)
	t.Cleanup(func() { _ = dialer.Close() })
	client, err := NewClient(ClientOptions{
		Ctx:       t.Context(),
		Detour:    dialer,
		Server:    M.ParseSocksaddr("127.0.0.1:443"),
		TLSConfig: &fakeTLSConfig{negotiatedProtocol: "http/1.1"},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	_, err = client.Dial(t.Context(), M.ParseSocksaddr("example.com:80"))
	require.ErrorContains(t, err, "unexpected negotiated protocol: http/1.1")
}

type gatedDialer struct {
	inner     *trackingDialer
	dialCount atomic.Int32
	started   chan struct{}
	release   chan struct{}
}

func newGatedDialer() *gatedDialer {
	return &gatedDialer{
		inner:   newTrackingDialer(),
		started: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
}

func (d *gatedDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if d.dialCount.Add(1) == 1 {
		select {
		case d.started <- struct{}{}:
		default:
		}
		select {
		case <-d.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return d.inner.DialContext(ctx, network, destination)
}

func (d *gatedDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.inner.ListenPacket(ctx, destination)
}

func newHTTP2LifecycleTestSetup(t *testing.T, detour N.Dialer) *testSetup {
	t.Helper()
	serverStd, clientStd := generateTestTLSPair(t)
	listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
	require.NoError(t, err)

	serviceCtx, cancelService := context.WithCancel(context.Background())
	service := NewService(ServiceOptions{
		Ctx:     serviceCtx,
		Logger:  logger.NOP(),
		Handler: &echoHandler{},
	})
	service.UpdateUsers([]auth.User{{Username: "test", Password: "test"}})
	require.NoError(t, service.Start(listener, nil, &testServerTLSConfig{config: serverStd}))

	client, err := NewClient(ClientOptions{
		Ctx:       t.Context(),
		Detour:    detour,
		Server:    M.ParseSocksaddr(listener.Addr().String()),
		Auth:      auth.User{Username: "test", Password: "test"},
		TLSConfig: &testClientTLSConfig{config: clientStd},
	})
	require.NoError(t, err)

	t.Cleanup(func() {
		_ = client.Close()
		_ = service.Close()
		cancelService()
	})

	return &testSetup{service: service, client: client}
}

func TestSharedDialLifecycle(t *testing.T) {
	t.Parallel()
	testSharedDialLifecycle(t, newHTTP2LifecycleTestSetup)
}

func testSharedDialLifecycle(t *testing.T, setup func(t *testing.T, detour N.Dialer) *testSetup) {
	t.Helper()

	t.Run("coalesce", func(t *testing.T) {
		t.Parallel()
		dialer := newGatedDialer()
		s := setup(t, dialer)

		type dialResult struct {
			conn net.Conn
			err  error
		}
		res1 := make(chan dialResult, 1)
		res2 := make(chan dialResult, 1)

		go func() {
			c, err := s.client.Dial(t.Context(), M.ParseSocksaddr("example.com:80"))
			res1 <- dialResult{conn: c, err: err}
		}()
		select {
		case <-dialer.started:
		case <-time.After(2 * time.Second):
			t.Fatal("first dial never started")
		}

		go func() {
			c, err := s.client.Dial(t.Context(), M.ParseSocksaddr("example.com:80"))
			res2 <- dialResult{conn: c, err: err}
		}()
		// Give the second caller time to enqueue on dialOffer.
		time.Sleep(20 * time.Millisecond)
		require.Equal(t, int32(1), dialer.dialCount.Load(), "concurrent dials must coalesce")

		close(dialer.release)
		for _, ch := range []chan dialResult{res1, res2} {
			r := <-ch
			require.NoError(t, r.err)
			require.NoError(t, r.conn.Close())
		}
		require.Equal(t, int32(1), dialer.dialCount.Load())
	})

	t.Run("requester cancel allows waiter retry", func(t *testing.T) {
		t.Parallel()
		dialer := newGatedDialer()
		s := setup(t, dialer)

		ctx1, cancel1 := context.WithCancel(t.Context())
		defer cancel1()

		res1 := make(chan error, 1)
		res2 := make(chan error, 1)

		go func() {
			c, err := s.client.Dial(ctx1, M.ParseSocksaddr("example.com:80"))
			if c != nil {
				_ = c.Close()
			}
			res1 <- err
		}()
		select {
		case <-dialer.started:
		case <-time.After(2 * time.Second):
			t.Fatal("first dial never started")
		}

		go func() {
			c, err := s.client.Dial(t.Context(), M.ParseSocksaddr("example.com:80"))
			if c != nil {
				_ = c.Close()
			}
			res2 <- err
		}()
		time.Sleep(20 * time.Millisecond)

		cancel1()
		require.ErrorIs(t, <-res1, context.Canceled)
		require.NoError(t, <-res2, "second caller must retry and succeed after first caller cancels")
		require.Equal(t, int32(2), dialer.dialCount.Load())
	})

	for _, action := range []string{"close", "reset"} {
		t.Run(action, func(t *testing.T) {
			t.Parallel()
			dialer := newGatedDialer()
			s := setup(t, dialer)

			res1 := make(chan error, 1)
			go func() {
				c, err := s.client.Dial(t.Context(), M.ParseSocksaddr("example.com:80"))
				if c != nil {
					_ = c.Close()
				}
				res1 <- err
			}()
			select {
			case <-dialer.started:
			case <-time.After(2 * time.Second):
				t.Fatal("first dial never started")
			}

			switch action {
			case "close":
				require.NoError(t, s.client.Close())
			case "reset":
				s.client.ResetConnections()
			}

			close(dialer.release)
			require.ErrorIs(t, <-res1, net.ErrClosed, "stale in-flight dial must fail with net.ErrClosed")
			require.Eventually(t, func() bool {
				return dialer.inner.liveCount() == 0
			}, 2*time.Second, 10*time.Millisecond, "stale connection must be closed")

			if action == "reset" {
				conn := openLiveTCP(t, s.client, []byte("after reset"))
				require.NoError(t, conn.Close())
				require.Equal(t, int32(2), dialer.dialCount.Load())
			}
		})
	}
}

type delayedPipeDialer struct {
	pipeDialer
}

func (d *delayedPipeDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	time.Sleep(10 * time.Second)
	return d.pipeDialer.DialContext(ctx, network, destination)
}

type blockingHandshakeConfig struct {
	fakeTLSConfig
	timeout time.Duration
}

func (c *blockingHandshakeConfig) HandshakeTimeout() time.Duration { return c.timeout }

func (c *blockingHandshakeConfig) Client(conn net.Conn) (tls.Conn, error) {
	return &blockingHandshakeConn{fakeTLSConn: fakeTLSConn{Conn: conn}}, nil
}

type blockingHandshakeConn struct {
	fakeTLSConn
}

func (c *blockingHandshakeConn) HandshakeContext(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

// The only deadline dialTLS honors comes from the caller: the TLS config here,
// and the request context in TestSharedDialLifecycle.
func TestDialTLSHandshakeTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dialer := new(delayedPipeDialer)
		defer dialer.Close()
		config := &blockingHandshakeConfig{timeout: 5 * time.Second}
		client, err := NewClient(ClientOptions{Ctx: t.Context(), Detour: dialer, TLSConfig: config})
		require.NoError(t, err)
		defer client.Close()
		start := time.Now()
		_, err = client.dialTLS(t.Context(), config)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, 10*time.Second+config.timeout, time.Since(start))
	})
}

func TestStreamEarlyWrite(t *testing.T) {
	t.Parallel()

	s := newTestSetup(t)
	conn, err := s.client.Dial(t.Context(), M.ParseSocksaddr("example.com:80"))
	require.NoError(t, err)
	defer conn.Close()

	payload := []byte("early-write-before-read")
	_, err = conn.Write(payload)
	require.NoError(t, err)
	got := make([]byte, len(payload))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, payload, got)
}
