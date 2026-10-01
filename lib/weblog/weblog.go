// Package weblog streams zap logs to an embedded browser viewer.
package weblog

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"strings"
	"sync"

	"github.com/empijei/srpc"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const (
	historySize    = 128
	subscriberSize = 64
	maxSubscribers = 4
)

type subscriber struct {
	data chan string
	done chan struct{}
	ctx  context.Context
}

type zapAdapter struct {
	mu          sync.Mutex
	blocking    bool
	closed      bool
	done        chan struct{}
	changed     chan struct{}
	subscribers map[*subscriber]struct{}
	history     [historySize]string
	historyNext int
	historyLen  int
}

func newZapAdapter(blocking bool) *zapAdapter {
	return &zapAdapter{
		blocking:    blocking,
		done:        make(chan struct{}),
		changed:     make(chan struct{}),
		subscribers: make(map[*subscriber]struct{}),
	}
}

func (za *zapAdapter) remember(record string) {
	za.history[za.historyNext] = record
	za.historyNext = (za.historyNext + 1) % historySize
	if za.historyLen < historySize {
		za.historyLen++
	}
}

func (za *zapAdapter) Write(b []byte) (int, error) {
	// zap returns its encoder buffer to a pool immediately after Write.
	record := string(b)
	for {
		za.mu.Lock()
		if za.closed {
			za.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		if !za.blocking {
			za.remember(record)
			for sub := range za.subscribers {
				select {
				case sub.data <- record:
				default:
					// The authenticator must never wait for a slow browser.
				}
			}
			za.mu.Unlock()
			return len(b), nil
		}
		if len(za.subscribers) != 0 {
			za.remember(record)
			subs := make([]*subscriber, 0, len(za.subscribers))
			for sub := range za.subscribers {
				subs = append(subs, sub)
			}
			za.mu.Unlock()
			for _, sub := range subs {
				select {
				case sub.data <- record:
				case <-sub.ctx.Done():
				case <-sub.done:
				case <-za.done:
					return 0, io.ErrClosedPipe
				}
			}
			return len(b), nil
		}
		changed := za.changed
		za.mu.Unlock()
		select {
		case <-changed:
		case <-za.done:
			return 0, io.ErrClosedPipe
		}
	}
}

func (za *zapAdapter) Close() error {
	za.mu.Lock()
	defer za.mu.Unlock()
	if !za.closed {
		za.closed = true
		close(za.done)
		clear(za.history[:])
	}
	return nil
}

func (za *zapAdapter) Sync() error {
	return nil
}

func (za *zapAdapter) seqEP(ctx context.Context, _ struct{}) (iter.Seq2[string, error], error) {
	return func(yield func(string, error) bool) {
		queueSize := subscriberSize
		if za.blocking {
			queueSize = 0
		}
		sub := &subscriber{data: make(chan string, queueSize), done: make(chan struct{}), ctx: ctx}
		za.mu.Lock()
		if za.closed || ctx.Err() != nil {
			za.mu.Unlock()
			return
		}
		if len(za.subscribers) >= maxSubscribers {
			za.mu.Unlock()
			yield("", errors.New("too many log viewers connected"))
			return
		}
		history := make([]string, za.historyLen)
		start := (za.historyNext - za.historyLen + historySize) % historySize
		for i := range history {
			history[i] = za.history[(start+i)%historySize]
		}
		za.subscribers[sub] = struct{}{}
		close(za.changed)
		za.changed = make(chan struct{})
		za.mu.Unlock()
		defer func() {
			za.mu.Lock()
			delete(za.subscribers, sub)
			close(sub.done)
			za.mu.Unlock()
		}()

		for _, record := range history {
			select {
			case <-ctx.Done():
				return
			case <-za.done:
				return
			default:
			}
			if !yield(record, nil) {
				return
			}
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-za.done:
				return
			case record := <-sub.data:
				if !yield(record, nil) {
					return
				}
			}
		}
	}, nil
}

//go:embed viewer.html
var viewer []byte

// Setup initializes a zap logger and an embedded viewer at viewerPath. The
// viewerPath/events SSE endpoint replays the latest 128 records and supports four viewers.
// With blocking=false, writes never wait for a viewer; a full 64-record viewer
// queue drops new records until the viewer catches up. With blocking=true, log
// calls wait for a viewer to consume them, until it disconnects.
func Setup(level zapcore.Level, m *http.ServeMux, viewerPath string, blocking bool) (*zap.SugaredLogger, error) {
	if m == nil || !strings.HasPrefix(viewerPath, "/") {
		return nil, fmt.Errorf("invalid web logger mux or viewer path %q", viewerPath)
	}
	viewerEP := srpc.NewEndpoint(http.MethodGet, viewerPath, newHTMLCodec(), newHTMLCodec())
	viewerEP.Register(m, func(_ context.Context, _ []byte) ([]byte, error) {
		return viewer, nil
	})

	za := newZapAdapter(blocking)
	logSSE := srpc.NewEndpointSeq[string, struct{}](strings.TrimSuffix(viewerPath, "/") + "/events")
	logSSE.Register(m, za.seqEP)

	core := zapcore.NewCore(zapcore.NewJSONEncoder(zap.NewDevelopmentEncoderConfig()), za, level)
	return zap.New(core, zap.AddCaller(), zap.AddStacktrace(zapcore.ErrorLevel)).Sugar(), nil
}

func newHTMLCodec() srpc.Codec[[]byte] {
	return srpc.Codec[[]byte]{
		ContentType: "text/html; charset=utf-8",
		Co: func(_ context.Context, t []byte) (io.Reader, error) {
			return bytes.NewReader(t), nil
		},
		Dec: func(_ context.Context, _ io.Reader) ([]byte, error) {
			return nil, nil
		},
	}
}
