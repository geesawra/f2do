//go:build tamago || armorytest

package main

import (
	"encoding/binary"
	"fmt"
	"sync"
	"sync/atomic"

	"go.uber.org/zap"
)

const (
	ethernetControlInterface = 1
	ethernetDataInterface    = 2
	ethernetMaxFrameSize     = 1514
	ethernetHostMAC          = "1a:55:89:a2:69:42"
)

// packetStack exchanges complete Ethernet frames with the USB endpoints.
type packetStack interface {
	RecvInboundPacket([]byte) error
	WriteOutboundPacket([]byte) (int, error)
}

type ethernetAdapter struct {
	stack        packetStack
	logger       *zap.SugaredLogger
	active       atomic.Bool
	packetFilter atomic.Uint32
	rxBuffer     [ethernetMaxFrameSize + 4]byte
	txBuffer     [ethernetMaxFrameSize + 4]byte

	notificationMu  sync.Mutex
	connections     [2]bool
	connectionHead  int
	connectionCount int
	speed           bool
	notification    [16]byte
}

func newEthernetAdapter(stack packetStack, logger *zap.SugaredLogger) *ethernetAdapter {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	return &ethernetAdapter{stack: stack, logger: logger}
}

// receive gets one completed USB transfer, including its short packet or ZLP.
// TamaGo's first receive uses 20 KiB; subsequent transfers reuse this bounded
// buffer. A 512-byte transfer is a complete frame, not a frame fragment.
func (e *ethernetAdapter) receive(frame []byte, lastErr error) ([]byte, error) {
	if lastErr != nil {
		e.logger.Warnw("recovering Ethernet OUT endpoint after transfer error", "error", lastErr)
		return e.rxBuffer[:], nil
	}
	if !e.active.Load() {
		return e.rxBuffer[:], nil
	}
	if len(frame) < 14 || len(frame) > ethernetMaxFrameSize {
		e.logger.Warnw("discarding Ethernet frame with invalid size", "bytes", len(frame))
		return e.rxBuffer[:], nil
	}
	if err := e.stack.RecvInboundPacket(frame); err != nil {
		e.logger.Warnw("discarding malformed Ethernet frame", "error", err)
	}
	return e.rxBuffer[:], nil
}

func (e *ethernetAdapter) transmit(_ []byte, lastErr error) ([]byte, error) {
	if lastErr != nil {
		e.logger.Warnw("recovering Ethernet IN endpoint after transfer error", "error", lastErr)
		return nil, nil
	}
	if !e.active.Load() {
		return nil, nil
	}
	n, err := e.stack.WriteOutboundPacket(e.txBuffer[:])
	if err != nil {
		e.logger.Warnw("discarding outbound Ethernet frame", "error", err)
		return nil, nil
	}
	if n == 0 {
		return nil, nil
	}
	if n < 14 || n > ethernetMaxFrameSize {
		e.logger.Warnw("discarding outbound Ethernet frame with invalid size", "bytes", n)
		return nil, nil
	}
	return e.txBuffer[:n], nil
}

func (e *ethernetAdapter) alternate(index uint16) (byte, error) {
	switch index {
	case 0, ethernetControlInterface:
		return 0, nil
	case ethernetDataInterface:
		if e.active.Load() {
			return 1, nil
		}
		return 0, nil
	default:
		return 0, fmt.Errorf("unknown USB interface %d", index)
	}
}

func (e *ethernetAdapter) setAlternate(index, alternate uint16) error {
	switch index {
	case 0, ethernetControlInterface:
		if alternate != 0 {
			return fmt.Errorf("interface %d has no alternate setting %d", index, alternate)
		}
		return nil
	case ethernetDataInterface:
		if alternate > 1 {
			return fmt.Errorf("ethernet interface has no alternate setting %d", alternate)
		}
		active := alternate == 1
		if e.active.Swap(active) != active {
			e.notificationMu.Lock()
			e.queueConnection(active)
			e.notificationMu.Unlock()
		}
		return nil
	default:
		return fmt.Errorf("unknown USB interface %d", index)
	}
}

func (e *ethernetAdapter) setPacketFilter(index, filter uint16) error {
	if index != ethernetControlInterface {
		return fmt.Errorf("ethernet packet filter addressed to interface %d", index)
	}
	if filter&^uint16(0x1f) != 0 {
		return fmt.Errorf("unsupported Ethernet packet filter 0x%04x", filter)
	}
	e.packetFilter.Store(uint32(filter))
	return nil
}

func (e *ethernetAdapter) reset() {
	e.active.Store(false)
	e.packetFilter.Store(0)
	e.notificationMu.Lock()
	e.connectionHead, e.connectionCount, e.speed = 0, 0, false
	e.queueConnection(false)
	e.notificationMu.Unlock()
}

// queueConnection is called with notificationMu held. Keep the current
// connection/speed pair intact and coalesce further changes to the latest state.
func (e *ethernetAdapter) queueConnection(active bool) {
	if e.connectionCount == len(e.connections) {
		e.connections[(e.connectionHead+1)%len(e.connections)] = active
		return
	}
	e.connections[(e.connectionHead+e.connectionCount)%len(e.connections)] = active
	e.connectionCount++
}

// control emits the notifications defined by USB CDC 1.2 sections 6.3.1/6.3.3.
// Every connection notification is followed immediately by its matching speed.
func (e *ethernetAdapter) control(_ []byte, lastErr error) ([]byte, error) {
	e.notificationMu.Lock()
	defer e.notificationMu.Unlock()
	if lastErr != nil {
		e.connectionHead, e.connectionCount, e.speed = 0, 0, false
		e.queueConnection(e.active.Load())
		return nil, nil
	}
	if e.connectionCount == 0 {
		return nil, nil
	}
	active := e.connections[e.connectionHead]
	clear(e.notification[:])
	e.notification[0] = 0xa1 // Class notification, device to host, interface.
	binary.LittleEndian.PutUint16(e.notification[4:6], ethernetControlInterface)
	if !e.speed {
		e.speed = true
		if active {
			e.notification[2] = 1
		}
		return e.notification[:8], nil // NETWORK_CONNECTION (0x00).
	}
	e.speed = false
	e.connectionHead = (e.connectionHead + 1) % len(e.connections)
	e.connectionCount--
	e.notification[1] = 0x2a // CONNECTION_SPEED_CHANGE.
	binary.LittleEndian.PutUint16(e.notification[6:8], 8)
	if active {
		binary.LittleEndian.PutUint32(e.notification[8:12], 480_000_000)
		binary.LittleEndian.PutUint32(e.notification[12:16], 480_000_000)
	}
	return e.notification[:], nil
}
