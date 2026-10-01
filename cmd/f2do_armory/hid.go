//go:build tamago

package main

import (
	"fmt"
	"sync"

	"github.com/geesawra/f2do/ctaphid"
	"go.uber.org/zap"
)

// hidAdapter connects TamaGo's endpoint callbacks to the portable CTAPHID
// arbitrator. The endpoint driver may reuse its OUT buffer after receive
// returns, so reports are handed to the arbitrator synchronously and response
// reports are copied into responseQueue storage.
type hidAdapter struct {
	mu         sync.Mutex
	arbitrator *ctaphid.Arbitrator
	logger     *zap.SugaredLogger
	responses  responseQueue

	rxBuffer [ctaphid.MaxPacketSize]byte
	txBuffer [ctaphid.MaxPacketSize]byte
}

func newHIDAdapter(arbitrator *ctaphid.Arbitrator, logger *zap.SugaredLogger) *hidAdapter {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}

	return &hidAdapter{
		arbitrator: arbitrator,
		logger:     logger,
	}
}

// receive is the OUT interrupt endpoint callback. It always returns the
// adapter's fixed receive buffer after a report so the endpoint can issue its
// next transfer without allocating a new target buffer.
func (h *hidAdapter) receive(buf []byte, lastErr error) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if lastErr != nil {
		h.logger.Warnw("recovering HID OUT endpoint after transfer error", "error", lastErr)
		return h.rxBuffer[:], nil
	}
	if len(buf) != ctaphid.MaxPacketSize {
		h.logger.Warnw("discarding HID report with invalid size", "bytes", len(buf))
		return h.rxBuffer[:], nil
	}

	copy(h.rxBuffer[:], buf)
	responses, err := h.arbitrator.Process(h.rxBuffer[:])
	if err != nil {
		// Process reports transport errors that do not have a usable CID as
		// Go errors. There is no report to enqueue in that case; keep the
		// endpoint alive so a subsequent INIT can resynchronize the channel.
		h.logger.Warnw("discarding malformed HID report", "error", err)
		return h.rxBuffer[:], nil
	}
	if err := h.responses.enqueue(responses); err != nil {
		return nil, fmt.Errorf("queue CTAPHID response: %w", err)
	}

	return h.rxBuffer[:], nil
}

// transmit is the IN interrupt endpoint callback. TamaGo polls this callback
// while the endpoint is idle, so an empty queue must be reported as no data,
// not as a zero-length HID report.
func (h *hidAdapter) transmit(_ []byte, lastErr error) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if lastErr != nil {
		h.logger.Warnw("recovering HID IN endpoint after transfer error", "error", lastErr)
		h.responses.clear()
		return nil, nil
	}
	if !h.responses.dequeue(h.txBuffer[:]) {
		return nil, nil
	}

	return h.txBuffer[:], nil
}

func (h *hidAdapter) clearResponses() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.responses.clear()
}
