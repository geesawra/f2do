package weblog

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap/zapcore"
)

func await[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(2 * time.Second):
		t.Fatal("web logger operation stalled")
		var zero T
		return zero
	}
}

func startViewer(t *testing.T, za *zapAdapter, ctx context.Context, yield func(string, error) bool) <-chan struct{} {
	t.Helper()
	seq, err := za.seqEP(ctx, struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	za.mu.Lock()
	changed := za.changed
	za.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		seq(yield)
	}()
	await(t, changed)
	return done
}

func TestNonBlockingWithoutViewer(t *testing.T) {
	za := newZapAdapter(false)
	defer func() { _ = za.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 10_000 {
			if _, err := za.Write([]byte("no browser connected")); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	await(t, done)
}

func TestSlowViewerDoesNotBlockWriter(t *testing.T) {
	za := newZapAdapter(false)
	defer func() { _ = za.Close() }()
	_, _ = za.Write([]byte("boot"))
	entered := make(chan struct{})
	release := make(chan struct{})
	viewerDone := startViewer(t, za, context.Background(), func(_ string, _ error) bool {
		close(entered)
		<-release
		return false
	})
	t.Cleanup(func() {
		close(release)
		await(t, viewerDone)
	})
	await(t, entered)
	writesDone := make(chan struct{})
	go func() {
		defer close(writesDone)
		for range 10_000 {
			if _, err := za.Write([]byte("authenticator still running")); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	await(t, writesDone)
	za.mu.Lock()
	for sub := range za.subscribers {
		if len(sub.data) != subscriberSize {
			t.Errorf("slow viewer queued %d records, want %d", len(sub.data), subscriberSize)
		}
	}
	za.mu.Unlock()
}

func TestHistoryOwnsBuffersAndReplaysInOrder(t *testing.T) {
	za := newZapAdapter(false)
	defer func() { _ = za.Close() }()
	const records = historySize + 23
	for i := range records {
		buffer := []byte(fmt.Sprintf("record %d", i))
		if n, err := za.Write(buffer); err != nil || n != len(buffer) {
			t.Fatalf("write = %d, %v", n, err)
		}
		for j := range buffer {
			buffer[j] = 'x'
		}
	}
	var got []string
	seq, _ := za.seqEP(context.Background(), struct{}{})
	seq(func(record string, err error) bool {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, record)
		return len(got) < historySize
	})
	if len(got) != historySize {
		t.Fatalf("replayed %d records, want %d", len(got), historySize)
	}
	for i, record := range got {
		if want := fmt.Sprintf("record %d", records-historySize+i); record != want {
			t.Errorf("replay[%d] = %q, want %q", i, record, want)
		}
	}
}

func TestBroadcastAndReconnect(t *testing.T) {
	za := newZapAdapter(false)
	defer func() { _ = za.Close() }()
	first, second := make(chan string, 1), make(chan string, 1)
	firstDone := startViewer(t, za, context.Background(), func(record string, _ error) bool {
		first <- record
		return false
	})
	secondDone := startViewer(t, za, context.Background(), func(record string, _ error) bool {
		second <- record
		return false
	})
	_, _ = za.Write([]byte("one log, two viewers"))
	for _, ch := range []<-chan string{first, second} {
		if got := await(t, ch); got != "one log, two viewers" {
			t.Errorf("broadcast = %q", got)
		}
	}
	await(t, firstDone)
	await(t, secondDone)
	_, _ = za.Write([]byte("logged while disconnected"))
	seq, _ := za.seqEP(context.Background(), struct{}{})
	var got []string
	seq(func(record string, _ error) bool {
		got = append(got, record)
		return len(got) < 2
	})
	if strings.Join(got, ";") != "one log, two viewers;logged while disconnected" {
		t.Fatalf("reconnect replay = %q", got)
	}
}

func TestViewerLimitAndCancellation(t *testing.T) {
	za := newZapAdapter(false)
	defer func() { _ = za.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make([]<-chan struct{}, maxSubscribers)
	for i := range done {
		done[i] = startViewer(t, za, ctx, func(_ string, _ error) bool { return true })
	}
	seq, _ := za.seqEP(context.Background(), struct{}{})
	var got error
	seq(func(_ string, err error) bool {
		got = err
		return true
	})
	if got == nil || got.Error() != "too many log viewers connected" {
		t.Fatalf("extra viewer error = %v", got)
	}
	cancel()
	for _, ch := range done {
		await(t, ch)
	}
	za.mu.Lock()
	defer za.mu.Unlock()
	if len(za.subscribers) != 0 {
		t.Errorf("%d canceled viewers retained", len(za.subscribers))
	}
}

func TestBlockingWaitsForViewer(t *testing.T) {
	za := newZapAdapter(true)
	defer func() { _ = za.Close() }()
	written := make(chan error, 1)
	go func() {
		_, err := za.Write([]byte("waiting for browser"))
		written <- err
	}()
	select {
	case err := <-written:
		t.Fatalf("blocking write returned without a viewer: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	got := make(chan string, 1)
	done := startViewer(t, za, context.Background(), func(record string, _ error) bool {
		got <- record
		return false
	})
	if record := await(t, got); record != "waiting for browser" {
		t.Errorf("record = %q", record)
	}
	if err := await(t, written); err != nil {
		t.Error(err)
	}
	await(t, done)
}

func TestBlockingDisconnectReleasesWriter(t *testing.T) {
	za := newZapAdapter(true)
	defer func() { _ = za.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	done := startViewer(t, za, ctx, func(_ string, _ error) bool {
		close(entered)
		<-release
		return false
	})
	_, _ = za.Write([]byte("first"))
	await(t, entered)
	written := make(chan error, 1)
	go func() {
		_, err := za.Write([]byte("second"))
		written <- err
	}()
	select {
	case err := <-written:
		t.Fatalf("blocking write did not wait for the slow viewer: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	if err := await(t, written); err != nil {
		t.Error(err)
	}
	close(release)
	await(t, done)
}

func TestCloseReleasesBlockedWriterAndIsConcurrentSafe(t *testing.T) {
	t.Run("viewer", func(t *testing.T) {
		za := newZapAdapter(false)
		done := startViewer(t, za, context.Background(), func(_ string, _ error) bool { return true })
		_ = za.Close()
		_ = za.Close()
		await(t, done)
	})
	t.Run("blocked", func(t *testing.T) {
		za := newZapAdapter(true)
		written := make(chan error, 1)
		go func() {
			_, err := za.Write([]byte("no browser"))
			written <- err
		}()
		_ = za.Close()
		_ = za.Close()
		if err := await(t, written); !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("closed write = %v", err)
		}
	})
	t.Run("concurrent", func(t *testing.T) {
		za := newZapAdapter(false)
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for range 500 {
					_, err := za.Write([]byte("concurrent log"))
					if err != nil && !errors.Is(err, io.ErrClosedPipe) {
						t.Error(err)
					}
				}
			})
		}
		wg.Go(func() { _ = za.Close() })
		wg.Go(func() { _ = za.Close() })
		wg.Wait()
	})
}

func TestSetupAndSSEWireFormat(t *testing.T) {
	for _, viewerPath := range []string{"/", "/logs"} {
		m := http.NewServeMux()
		logger, err := Setup(zapcore.DebugLevel, m, viewerPath, false)
		if err != nil {
			t.Fatal(err)
		}
		page := httptest.NewRecorder()
		m.ServeHTTP(page, httptest.NewRequest(http.MethodGet, viewerPath, nil))
		if page.Code != http.StatusOK || page.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatalf("viewer response: %d, %q", page.Code, page.Header().Get("Content-Type"))
		}
		if strings.Contains(page.Body.String(), "https://") || strings.Contains(page.Body.String(), "http://") {
			t.Fatal("embedded viewer depends on an external URL")
		}
		logger.Infow("boot log", "counter", 42)
		server := httptest.NewServer(m)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+strings.TrimSuffix(viewerPath, "/")+"/events", nil)
		resp, err := server.Client().Do(req)
		if err != nil {
			cancel()
			server.Close()
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
			t.Errorf("SSE response: %d, %q", resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		reader := bufio.NewReader(resp.Body)
		kind, err := reader.ReadString('\n')
		if err != nil || kind != "event: val\n" {
			t.Errorf("SSE kind = %q, %v", kind, err)
		}
		data, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(data, "data: ") {
			t.Errorf("SSE data = %q, %v", data, err)
		}
		var record string
		if err := json.Unmarshal([]byte(strings.TrimPrefix(data, "data: ")), &record); err != nil {
			t.Error(err)
		}
		var fields map[string]any
		if err := json.Unmarshal([]byte(record), &fields); err != nil {
			t.Error(err)
		}
		if fields["M"] != "boot log" || fields["counter"] != float64(42) || fields["C"] == nil {
			t.Errorf("SSE log fields = %v", fields)
		}
		_ = resp.Body.Close()
		cancel()
		server.Close()
	}
}
