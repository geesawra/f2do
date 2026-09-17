//go:build tamago

package main

import (
	"errors"
	"sync"

	"github.com/geesawra/f2do/ctaphid"
)

const maxResponsePackets = 1 +
	(ctaphid.MaxMessageSize-ctaphid.InitPacketSize+ctaphid.ContPacketSize-1)/
		ctaphid.ContPacketSize

// Leave room for several complete maximum-sized responses so normal
// concurrent channels do not exhaust the queue before the IN endpoint drains.
const maxResponseQueuePackets = 4 * maxResponsePackets

var errResponseQueueFull = errors.New("HID response queue is full")

// responseQueue is the target-side handoff between the CTAPHID handler and
// the polled USB IN endpoint. Keeping the reports in fixed-size storage means
// the endpoint callback never exposes a buffer owned by the protocol core.
type responseQueue struct {
	mu sync.Mutex

	packets [maxResponseQueuePackets][ctaphid.MaxPacketSize]byte
	head    int
	tail    int
	count   int
}

func (q *responseQueue) enqueue(packets [][]byte) error {
	for _, packet := range packets {
		if len(packet) != ctaphid.MaxPacketSize {
			return errors.New("HID response is not a 64-byte report")
		}
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	if len(packets) > len(q.packets)-q.count {
		return errResponseQueueFull
	}

	for _, packet := range packets {
		copy(q.packets[q.tail][:], packet)
		q.tail = (q.tail + 1) % len(q.packets)
		q.count++
	}

	return nil
}

func (q *responseQueue) dequeue(dst []byte) bool {
	if len(dst) < ctaphid.MaxPacketSize {
		return false
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	if q.count == 0 {
		return false
	}

	copy(dst[:ctaphid.MaxPacketSize], q.packets[q.head][:])
	clear(q.packets[q.head][:])
	q.head = (q.head + 1) % len(q.packets)
	q.count--
	return true
}

func (q *responseQueue) clear() {
	q.mu.Lock()
	defer q.mu.Unlock()

	for i := range q.packets {
		clear(q.packets[i][:])
	}
	q.head = 0
	q.tail = 0
	q.count = 0
}
