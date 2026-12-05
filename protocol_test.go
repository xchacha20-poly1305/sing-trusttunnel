package trusttunnel

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	sHTTP "github.com/sagernet/sing/protocol/http"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse16BytesIP(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name     string
		buf      [16]byte
		wantAddr netip.Addr
		wantIs4  bool
	}{
		{
			name:     "IPv4",
			buf:      [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4},
			wantAddr: netip.MustParseAddr("1.2.3.4"),
			wantIs4:  true,
		},
		{
			name:     "IPv6",
			buf:      netip.MustParseAddr("2001:db8::1").As16(),
			wantAddr: netip.MustParseAddr("2001:db8::1"),
			wantIs4:  false,
		},
		{
			// ::1 shares the same 16-byte layout as 0.0.0.1; must not be misread as IPv4
			name:     "loopback ::1",
			buf:      [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
			wantAddr: netip.MustParseAddr("::1"),
			wantIs4:  false,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			addr := parse16BytesIP(tc.buf)
			assert.Equal(t, tc.wantAddr, addr)
			assert.Equal(t, tc.wantIs4, addr.Is4())
		})
	}
}

func TestBuildPaddingIP(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name string
		addr netip.Addr
	}{
		{name: "IPv4", addr: netip.MustParseAddr("192.168.1.100")},
		{name: "IPv6", addr: netip.MustParseAddr("2001:db8::1")},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			buf := buildPaddingIP(tc.addr)
			if tc.addr.Is4() {
				for i := range 12 {
					assert.Zero(t, buf[i], "byte %d should be zero for IPv4 padding", i)
				}
				ipv4 := tc.addr.As4()
				assert.Equal(t, ipv4[:], buf[12:])
			} else {
				assert.Equal(t, tc.addr.As16(), buf)
			}
		})
	}
}

func TestBuildAuth(t *testing.T) {
	t.Parallel()
	user := auth.User{Username: "alice", Password: "s3cr3t"}
	username, password, ok := sHTTP.ParseBasicAuth(buildAuth(user))
	require.True(t, ok)
	assert.Equal(t, user.Username, username)
	assert.Equal(t, user.Password, password)
}

func TestServerUDPConnPreservesClientSource(t *testing.T) {
	t.Parallel()

	var clientToServer bytes.Buffer
	writeClientPacket := func(src, dst netip.AddrPort, appName string, payload []byte) {
		srcBytes := buildPaddingIP(src.Addr())
		dstBytes := buildPaddingIP(dst.Addr())
		length := uint32(16 + 2 + 16 + 2 + 1 + len(appName) + len(payload))
		require.NoError(t, binary.Write(&clientToServer, binary.BigEndian, length))
		_, _ = clientToServer.Write(srcBytes[:])
		require.NoError(t, binary.Write(&clientToServer, binary.BigEndian, src.Port()))
		_, _ = clientToServer.Write(dstBytes[:])
		require.NoError(t, binary.Write(&clientToServer, binary.BigEndian, dst.Port()))
		require.NoError(t, binary.Write(&clientToServer, binary.BigEndian, uint8(len(appName))))
		_, _ = clientToServer.WriteString(appName)
		_, _ = clientToServer.Write(payload)
	}

	src1 := netip.MustParseAddrPort("127.0.0.1:41001")
	dst1 := netip.MustParseAddrPort("192.0.2.10:5353")
	src2 := netip.MustParseAddrPort("127.0.0.1:41002")
	dst2 := netip.MustParseAddrPort("192.0.2.20:8053")

	writeClientPacket(src1, dst1, "trusttunnel_client", []byte("one"))
	writeClientPacket(src2, dst2, "trusttunnel_client", []byte("two"))

	var serverToClient bytes.Buffer
	conn := &serverUDPConn{
		udpConn: udpConn{
			httpConn: httpConn{
				writer:    &serverToClient,
				wrapError: func(err error) error { return err },
				created:   make(chan struct{}),
			},
		},
		clientSources: make(map[netip.AddrPort]netip.AddrPort),
	}
	conn.setUp(io.NopCloser(&clientToServer), nil)

	pkt1 := buf.NewPacket()
	defer pkt1.Release()
	gotDst1, err := conn.ReadPacket(pkt1)
	require.NoError(t, err)
	assert.Equal(t, dst1, gotDst1.AddrPort())
	assert.Equal(t, []byte("one"), pkt1.Bytes())

	pkt2 := buf.NewPacket()
	defer pkt2.Release()
	gotDst2, err := conn.ReadPacket(pkt2)
	require.NoError(t, err)
	assert.Equal(t, dst2, gotDst2.AddrPort())
	assert.Equal(t, []byte("two"), pkt2.Bytes())

	// Reply out-of-order (dst1 first, then dst2) and verify each reply restores its originating client source.
	require.NoError(t, conn.WritePacket(packetWriteBuffer([]byte("reply1"), serverPacketHeaderFixedLen), M.SocksaddrFromNetIP(dst1)))
	require.NoError(t, conn.WritePacket(packetWriteBuffer([]byte("reply2"), serverPacketHeaderFixedLen), M.SocksaddrFromNetIP(dst2)))

	readServerPacket := func() (src, dst netip.AddrPort, payload []byte) {
		var length uint32
		require.NoError(t, binary.Read(&serverToClient, binary.BigEndian, &length))
		var srcBuf, dstBuf [16]byte
		var srcPort, dstPort uint16
		_, err := io.ReadFull(&serverToClient, srcBuf[:])
		require.NoError(t, err)
		require.NoError(t, binary.Read(&serverToClient, binary.BigEndian, &srcPort))
		_, err = io.ReadFull(&serverToClient, dstBuf[:])
		require.NoError(t, err)
		require.NoError(t, binary.Read(&serverToClient, binary.BigEndian, &dstPort))
		payload = make([]byte, int(length)-(16+2+16+2))
		_, err = io.ReadFull(&serverToClient, payload)
		require.NoError(t, err)
		return netip.AddrPortFrom(parse16BytesIP(srcBuf), srcPort), netip.AddrPortFrom(parse16BytesIP(dstBuf), dstPort), payload
	}

	rSrc1, rDst1, rPayload1 := readServerPacket()
	assert.Equal(t, dst1, rSrc1)
	assert.Equal(t, src1, rDst1)
	assert.Equal(t, []byte("reply1"), rPayload1)

	rSrc2, rDst2, rPayload2 := readServerPacket()
	assert.Equal(t, dst2, rSrc2)
	assert.Equal(t, src2, rDst2)
	assert.Equal(t, []byte("reply2"), rPayload2)
}
