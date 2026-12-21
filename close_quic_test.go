//go:build with_quic

package trusttunnel

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestClientCloseClosesActiveQUICConnections(t *testing.T) {
	t.Parallel()

	dialer := newTrackingDialer()
	s := newQUICTestSetup(t, dialer)

	streams := openLiveStreams(t, s.client, 3)
	udpConns := dialer.snapshot()
	require.NotEmpty(t, udpConns, "client should have dialed at least one UDP connection")
	require.Equal(t, len(udpConns), dialer.liveCount())
	assertStreamsStillLive(t, streams)

	require.NoError(t, s.client.Close())
	require.Eventually(t, func() bool {
		return dialer.liveCount() == 0
	}, 5*time.Second, 10*time.Millisecond, "client.Close must close every underlying UDP connection")
	assertStreamsClosed(t, streams)
}

func TestClientResetConnectionsClosesActiveQUICConnections(t *testing.T) {
	t.Parallel()

	dialer := newTrackingDialer()
	s := newQUICTestSetup(t, dialer)

	streams := openLiveStreams(t, s.client, 3)
	oldConns := dialer.snapshot()
	require.NotEmpty(t, oldConns)

	s.client.ResetConnections()
	require.Eventually(t, func() bool {
		for _, conn := range oldConns {
			if !conn.closed.Load() {
				return false
			}
		}
		return true
	}, 5*time.Second, 10*time.Millisecond, "reset must close old UDP connections")
	assertStreamsClosed(t, streams)

	// The HTTP/3 transport must stay usable after a reset.
	newStream := openLiveTCP(t, s.client, []byte("after reset"))
	t.Cleanup(func() { _ = newStream.Close() })
	require.Positive(t, dialer.liveCount())
}

func TestQUICIdleCloseReleasesTrackedConnections(t *testing.T) {
	t.Parallel()

	dialer := newTrackingDialer()
	s := newQUICTestSetupWith(t, dialer)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, s.client.HealthCheck(ctx))
	require.Positive(t, dialer.liveCount())

	// quic-go never closes a net.Conn it did not create, so an idle close must not
	// leak the UDP socket.
	s.client.CloseIdleConnections()
	require.Eventually(t, func() bool {
		return dialer.liveCount() == 0
	}, 5*time.Second, 10*time.Millisecond, "idle QUIC connections must be closed")
}

func TestSetKeepIdleConnectionsClosesQUICConnection(t *testing.T) {
	t.Parallel()

	dialer := newTrackingDialer()
	s := newQUICTestSetupWith(t, dialer)

	stream := openLiveTCPKeepSession(t, s.client, []byte("idle"))
	require.NoError(t, stream.Close())
	require.Positive(t, dialer.liveCount())

	s.client.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool {
		return dialer.liveCount() == 0
	}, 5*time.Second, 10*time.Millisecond, "suspending must close the idle QUIC connection")
}

func TestHTTP3StreamNotifyClose(t *testing.T) {
	t.Parallel()

	type closeNotifier interface {
		NotifyClose(func())
	}

	dialer := newTrackingDialer()
	s := newQUICTestSetup(t, dialer)

	stream := openLiveTCP(t, s.client, []byte("ping"))
	notifier, isNotifier := stream.(closeNotifier)
	require.True(t, isNotifier, "HTTP/3 stream must implement NotifyClose")

	notified := make(chan struct{}, 1)
	notifier.NotifyClose(func() {
		notified <- struct{}{}
	})
	select {
	case <-notified:
		t.Fatal("NotifyClose fired while QUIC stream is still open")
	default:
	}

	require.NoError(t, stream.Close())
	select {
	case <-notified:
	case <-time.After(2 * time.Second):
		t.Fatal("NotifyClose did not fire after QUIC stream close")
	}
}
