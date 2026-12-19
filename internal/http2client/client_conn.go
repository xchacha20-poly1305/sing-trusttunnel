package http2client

import (
	"context"
	"math"
	"net"
	"sync"
	"sync/atomic"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/pipe"
	"github.com/sagernet/sing/common/x/list"
)

const (
	frameSize               = 1 << 14
	initialWindow           = 65535
	maxHeaderBytes          = 1 << 20
	defaultStreamWindow     = 4 << 20
	defaultConnectionWindow = 16 << 20
	defaultMaxStreams       = 1000
)

type clientConn struct {
	conn       net.Conn
	access     sync.Mutex
	err        error
	draining   bool
	done       chan struct{}
	settings   chan struct{}
	closeIdle  *atomic.Bool
	nextID     uint32
	maxStreams uint32
	streams    map[uint32]*StreamConn

	initialSend   int64
	sendWindow    int64
	receiveWindow receiveWindow
	writers       list.List[*StreamConn]
	control       []writeControl
	writeReady    sync.Cond
	controlSpace  sync.Cond
}

func newClientConn(conn net.Conn, closeIdle *atomic.Bool) *clientConn {
	cc := &clientConn{
		conn:          conn,
		done:          make(chan struct{}),
		settings:      make(chan struct{}),
		closeIdle:     closeIdle,
		nextID:        1,
		maxStreams:    defaultMaxStreams,
		streams:       make(map[uint32]*StreamConn),
		initialSend:   initialWindow,
		sendWindow:    initialWindow,
		receiveWindow: receiveWindow{available: defaultConnectionWindow},
	}
	cc.writeReady.L = &cc.access
	cc.controlSpace.L = &cc.access
	go cc.writeLoop()
	go cc.readLoop()
	return cc
}

func (cc *clientConn) isClosed() bool {
	select {
	case <-cc.done:
		return true
	default:
		return false
	}
}

func (cc *clientConn) waitSettings(ctx context.Context) error {
	select {
	case <-cc.settings:
		return nil
	case <-cc.done:
		return cc.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

type connState uint8

const (
	connReady connState = iota
	connUnavailable
	connWaitSettings
)

func (cc *clientConn) state() connState {
	if cc.err != nil || cc.draining {
		return connUnavailable
	}
	if cc.nextID > 1 {
		select {
		case <-cc.settings:
		default:
			return connWaitSettings
		}
	}
	if cc.maxStreams != 0 && uint32(len(cc.streams)) >= cc.maxStreams {
		return connUnavailable
	}
	return connReady
}

func (cc *clientConn) openStream(request Request, keepSession bool) (*StreamConn, error) {
	if cc.maxStreams == 0 {
		return nil, E.New("HTTP/2 server allows no concurrent streams")
	}
	stream := &StreamConn{
		conn:          cc,
		id:            cc.nextID,
		keepSession:   keepSession,
		onResponse:    request.OnResponse,
		sendWindow:    cc.initialSend,
		receiveWindow: receiveWindow{available: defaultStreamWindow},
		response:      make(chan struct{}),
		readable:      make(chan struct{}, 1),
		written:       make(chan writeResult, 1),
		writeEnd:      request.EndStream,
		readDeadline:  pipe.MakeDeadline(),
		writeDeadline: pipe.MakeDeadline(),
	}
	cc.streams[stream.id] = stream
	cc.nextID += 2
	if cc.nextID > math.MaxInt32 {
		cc.draining = true
	}
	cc.queueControl(func(w *frameWriter) error { return w.writeHeaders(stream.id, request) })
	return stream, nil
}

func (cc *clientConn) closeIfIdle() bool {
	cc.access.Lock()
	defer cc.access.Unlock()
	if len(cc.streams) > 0 {
		return false
	}
	cc.draining = true
	cc.writeReady.Signal()
	return true
}

func (cc *clientConn) close(err error) {
	cc.access.Lock()
	if cc.err != nil {
		cc.access.Unlock()
		return
	}
	cc.err = err
	close(cc.done)
	for _, stream := range cc.streams {
		stream.fail(err)
	}
	cc.control = nil
	cc.writeReady.Signal()
	cc.controlSpace.Signal()
	cc.access.Unlock()
	_ = cc.conn.Close()
}
