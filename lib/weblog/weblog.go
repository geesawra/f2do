package weblog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"net/http"
	"net/url"
	"sync/atomic"

	_ "embed"

	"github.com/empijei/srpc"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const (
	zapSSEScheme = "sse"
	zapSSEURL    = "sse://sse"
)

type zapAdapter struct {
	connected atomic.Bool
	blocking  bool
	data      chan []byte
}

func (za *zapAdapter) Write(b []byte) (int, error) {
	if !za.connected.Load() {
		if !za.blocking {
			// fallback on slog
			slog.Debug(string(b))
			return len(b), nil // as if we wrote
		}
	}

	za.data <- b

	return len(b), nil
}

func (za *zapAdapter) Close() error {
	close(za.data)
	za.connected.Store(false)
	return nil
}

func (za *zapAdapter) Sync() error {
	return nil
}

func (za *zapAdapter) seqEP(ctx context.Context, req struct{}) (iter.Seq2[string, error], error) {
	return func(yield func(string, error) bool) {
		if za.connected.Load() {
			yield("", errors.New("logger already connected"))
			return
		}

		za.connected.Store(true)
		defer za.connected.Store(false)

		for {
			select {
			case <-ctx.Done():
				return
			case data, ok := <-za.data:
				if !ok {
					return
				}

				if !yield(string(data), nil) {
					return
				}
			}
		}
	}, nil
}

//go:embed viewer.html
var viewer []byte

// Setup initializes a zap logger at the provided level, forwarding logs
// to an SSE.
// If blocking is true, log calls will block until a caller is consuming the SSE.
// The web viewer will be available at viewerPath.
func Setup(level zapcore.Level, m *http.ServeMux, viewerPath string, blocking bool) (*zap.SugaredLogger, error) {
	viewerEP := srpc.NewEndpoint(http.MethodGet, viewerPath, newHTMLCodec(), newHTMLCodec())
	viewerEP.Register(m, func(ctx context.Context, req []byte) ([]byte, error) {
		return viewer, nil
	})

	logSSE := srpc.NewEndpointSeq[string, struct{}]("/logs")

	if err := zap.RegisterSink(zapSSEScheme, func(u *url.URL) (zap.Sink, error) {
		za := &zapAdapter{
			data:     make(chan []byte),
			blocking: blocking,
		}

		logSSE.Register(m, za.seqEP)

		return za, nil
	}); err != nil {
		return nil, fmt.Errorf("register zap sse sink: %w", err)
	}

	zc, err := zap.Config{
		Level: zap.NewAtomicLevelAt(level),
		OutputPaths: []string{
			zapSSEURL,
		},
		EncoderConfig: zap.NewDevelopmentEncoderConfig(),
		Encoding:      "json",
	}.Build()
	if err != nil {
		return nil, fmt.Errorf("create zap sse logger: %w", err)
	}

	return zc.Sugar(), nil
}

func newHTMLCodec() srpc.Codec[[]byte] {
	return srpc.Codec[[]byte]{
		ContentType: "text/html; charset=utf-8",
		Co: func(_ context.Context, t []byte) (io.Reader, error) {
			return bytes.NewReader(t), nil
		},
		Dec: func(_ context.Context, r io.Reader) (t []byte, err error) {
			return t, nil
		},
	}
}
