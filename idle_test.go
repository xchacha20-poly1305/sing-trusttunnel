package trusttunnel

import (
	"io"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func TestDefaultKeepIdleConnections(t *testing.T) {
	t.Parallel()

	dialer := newTrackingDialer()
	serverStd, clientStd := generateTestTLSPair(t)
	s := newTestSetupWith(t, &testServerTLSConfig{config: serverStd}, &testClientTLSConfig{config: clientStd}, dialer)

	stream := openLiveTCP(t, s.client, []byte("default-keep"))
	require.NoError(t, stream.Close())
	require.Equal(t, 1, dialer.liveCount(), "a newly created client must keep idle connections by default")

	s.client.CloseIdleConnections()
	require.Eventually(t, func() bool {
		return dialer.liveCount() == 0
	}, 5*time.Second, 10*time.Millisecond, "CloseIdleConnections must close idle connections")
}

func TestSetKeepIdleConnectionsClosesAfterLastStream(t *testing.T) {
	t.Parallel()

	dialer := newTrackingDialer()
	serverStd, clientStd := generateTestTLSPair(t)
	s := newTestSetupWith(t, &testServerTLSConfig{config: serverStd}, &testClientTLSConfig{config: clientStd}, dialer)

	stream := openLiveTCP(t, s.client, []byte("keep"))
	require.Equal(t, 1, dialer.liveCount())

	// A stream is still open, so the connection must survive.
	s.client.SetKeepIdleConnections(false)
	require.Equal(t, 1, dialer.liveCount())
	assertStreamsStillLive(t, []io.Closer{stream})

	require.NoError(t, stream.Close())
	require.Eventually(t, func() bool {
		return dialer.liveCount() == 0
	}, 5*time.Second, 10*time.Millisecond, "the last stream going away must close the connection")
}

func TestSetKeepIdleConnectionsClosesIdleConnection(t *testing.T) {
	t.Parallel()

	dialer := newTrackingDialer()
	serverStd, clientStd := generateTestTLSPair(t)
	s := newTestSetupWith(t, &testServerTLSConfig{config: serverStd}, &testClientTLSConfig{config: clientStd}, dialer)

	stream := openLiveTCPKeepSession(t, s.client, []byte("idle"))
	require.NoError(t, stream.Close())
	// The stream asked for its session to be kept, so the connection is held open.
	require.Equal(t, 1, dialer.liveCount())

	s.client.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool {
		return dialer.liveCount() == 0
	}, 5*time.Second, 10*time.Millisecond)
}

func TestKeepIdleConnectionsResumed(t *testing.T) {
	t.Parallel()

	dialer := newTrackingDialer()
	serverStd, clientStd := generateTestTLSPair(t)
	s := newTestSetupWith(t, &testServerTLSConfig{config: serverStd}, &testClientTLSConfig{config: clientStd}, dialer)

	s.client.SetKeepIdleConnections(false)
	stream := openLiveTCP(t, s.client, []byte("suspended"))
	require.NoError(t, stream.Close())
	require.Eventually(t, func() bool {
		return dialer.liveCount() == 0
	}, 5*time.Second, 10*time.Millisecond, "a suspended client must not keep the connection it just dialed")

	s.client.SetKeepIdleConnections(true)
	resumed := openLiveTCP(t, s.client, []byte("resumed"))
	require.NoError(t, resumed.Close())
	require.Equal(t, 1, dialer.liveCount(), "the connection must be kept again after resuming")
}

func TestHealthCheckerArmAndSuspend(t *testing.T) {
	t.Parallel()

	s := newTestSetup(t)
	checker := newHealthCheckScheduler(s.client, true)
	checker.Start()
	require.True(t, checker.timer.Stop(), "arming must schedule a check")
	checker.timer.Reset(DefaultHealthCheckTimeout)

	checker.Stop()
	require.False(t, checker.timer.Stop(), "suspending must stop the scheduled check")

	checker.Postpone()
	require.False(t, checker.timer.Stop(), "postponing must not resurrect a suspended checker")

	checker.Start()
	require.True(t, checker.timer.Stop(), "resuming must schedule a check again")
	checker.Stop()
}

func TestNewClientStartsHealthCheckScheduler(t *testing.T) {
	t.Parallel()

	client, err := NewClient(ClientOptions{
		Ctx:         t.Context(),
		Detour:      &failingDialer{},
		Server:      M.ParseSocksaddr("127.0.0.1:443"),
		TLSConfig:   &fakeTLSConfig{},
		HealthCheck: true,
	})
	require.NoError(t, err)
	defer client.Close()

	require.NotNil(t, client.healthCheck)
	require.True(t, client.healthCheck.timer.Stop(), "NewClient must start health check scheduler when enabled")
	client.healthCheck.timer.Reset(DefaultHealthCheckTimeout)

	client.SetKeepIdleConnections(false)
	require.False(t, client.healthCheck.timer.Stop(), "SetKeepIdleConnections(false) must stop health check scheduler")

	client.SetKeepIdleConnections(true)
	require.True(t, client.healthCheck.timer.Stop(), "SetKeepIdleConnections(true) must start health check scheduler")
}

func TestDisabledHealthCheckerIsInert(t *testing.T) {
	t.Parallel()

	s := newTestSetup(t)
	checker := newHealthCheckScheduler(s.client, false)
	require.Nil(t, checker)
	require.NotPanics(t, func() {
		checker.Start()
		checker.Postpone()
		checker.Stop()
	})
}

func TestDialWithoutKeepSessionDoesNotKeepConnections(t *testing.T) {
	t.Parallel()

	dialer := newTrackingDialer()
	serverStd, clientStd := generateTestTLSPair(t)
	s := newTestSetupWith(t, &testServerTLSConfig{config: serverStd}, &testClientTLSConfig{config: clientStd}, dialer)
	s.client.SetKeepIdleConnections(false)

	stream := openLiveTCP(t, s.client, []byte("no-keep"))
	require.Equal(t, 1, dialer.liveCount())

	require.NoError(t, stream.Close())
	require.Eventually(t, func() bool {
		return dialer.liveCount() == 0
	}, 5*time.Second, 10*time.Millisecond, "a stream dialed without ContextWithKeepSession must not keep the connection")
}

func TestDialWithKeepSessionKeepsConnections(t *testing.T) {
	t.Parallel()

	dialer := newTrackingDialer()
	serverStd, clientStd := generateTestTLSPair(t)
	s := newTestSetupWith(t, &testServerTLSConfig{config: serverStd}, &testClientTLSConfig{config: clientStd}, dialer)
	s.client.SetKeepIdleConnections(false)

	stream := openLiveTCPKeepSession(t, s.client, []byte("keep"))
	require.NoError(t, stream.Close())
	require.Equal(t, 1, dialer.liveCount(), "a stream dialed with ContextWithKeepSession must keep the connection after it closes")

	// The exemption is per stream: a plain stream closing still ends the session.
	plain := openLiveTCP(t, s.client, []byte("plain"))
	require.NoError(t, plain.Close())
	require.Eventually(t, func() bool {
		return dialer.liveCount() == 0
	}, 5*time.Second, 10*time.Millisecond)
}
