package http2client

import (
	"net/http"
	"strconv"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type Request struct {
	Method     string
	Authority  string
	Header     Header
	EndStream  bool
	OnResponse func()
}

type StatusError int

func (e StatusError) Error() string {
	return F.ToString("unexpected HTTP/2 status: ", int(e), " ", http.StatusText(int(e)))
}

type Header struct {
	fields []hpack.HeaderField
}

func NewHeader(header http.Header) (Header, error) {
	fields := make([]hpack.HeaderField, 0, len(header))
	for name, values := range header {
		if !httpguts.ValidHeaderFieldName(name) {
			return Header{}, E.New("invalid HTTP/2 header name: ", name)
		}
		name = strings.ToLower(name)
		switch name {
		case "host", "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "content-length":
			continue
		}
		for _, value := range values {
			if !httpguts.ValidHeaderFieldValue(value) {
				return Header{}, E.New("invalid HTTP/2 header value for ", name)
			}
			fields = append(fields, hpack.HeaderField{
				Name:      name,
				Value:     value,
				Sensitive: name == "authorization" || name == "proxy-authorization" || name == "cookie",
			})
		}
	}
	return Header{fields: fields}, nil
}

func (w *frameWriter) writeHeaders(id uint32, request Request) error {
	w.headers.Reset()
	_ = w.encoder.WriteField(hpack.HeaderField{Name: ":authority", Value: request.Authority})
	_ = w.encoder.WriteField(hpack.HeaderField{Name: ":method", Value: request.Method})
	for _, field := range request.Header.fields {
		_ = w.encoder.WriteField(field)
	}
	err := w.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      id,
		BlockFragment: w.headers.Next(frameSize),
		EndStream:     request.EndStream,
		EndHeaders:    w.headers.Len() == 0,
	})
	for err == nil && w.headers.Len() > 0 {
		fragment := w.headers.Next(frameSize)
		err = w.WriteContinuation(id, w.headers.Len() == 0, fragment)
	}
	return err
}

func (s *StreamConn) receiveHeaders(frame *http2.MetaHeadersFrame) func() {
	if frame.Truncated || s.readEnd {
		s.reset(E.New("invalid HTTP/2 response headers"), http2.ErrCodeProtocol)
		return nil
	}
	var onResponse func()
	if s.responded {
		if !frame.StreamEnded() || len(frame.PseudoFields()) != 0 {
			s.reset(E.New("invalid HTTP/2 trailers"), http2.ErrCodeProtocol)
			return nil
		}
	} else {
		value := frame.PseudoValue("status")
		status, err := strconv.Atoi(value)
		if err != nil || len(value) != 3 || status < 100 || status == http.StatusSwitchingProtocols {
			s.reset(E.New("invalid HTTP/2 status: ", value), http2.ErrCodeProtocol)
			return nil
		}
		if status < 200 {
			if frame.StreamEnded() {
				s.reset(E.New("unexpected end of HTTP/2 response"), http2.ErrCodeProtocol)
			}
			return nil
		}
		if status != http.StatusOK {
			s.reset(StatusError(status), http2.ErrCodeCancel)
			return nil
		}
		s.responded = true
		onResponse = s.onResponse
		s.onResponse = nil
		close(s.response)
	}
	if frame.StreamEnded() {
		s.enqueue(nil, true)
	}
	return onResponse
}
