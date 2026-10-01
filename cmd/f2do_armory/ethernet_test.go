//go:build armorytest && !tamago

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
)

type recordingPacketStack struct {
	frames   [][]byte
	recvErr  error
	txFrame  []byte
	txErr    error
	txLength int
	txCalls  int
}

func (s *recordingPacketStack) RecvInboundPacket(frame []byte) error {
	s.frames = append(s.frames, bytes.Clone(frame))
	return s.recvErr
}

func (s *recordingPacketStack) WriteOutboundPacket(buffer []byte) (int, error) {
	s.txCalls++
	if s.txLength != 0 {
		return s.txLength, s.txErr
	}
	return copy(buffer, s.txFrame), s.txErr
}

func activeEthernet(t *testing.T, stack packetStack) *ethernetAdapter {
	t.Helper()
	e := newEthernetAdapter(stack, nil)
	if err := e.setAlternate(ethernetDataInterface, 1); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestEthernetReceiveCompleteTransfers(t *testing.T) {
	// Exact endpoint-packet multiples complete through a ZLP; TamaGo gives
	// the callback the whole frame, just like an ordinary short transfer.
	for _, size := range []int{14, 64, 512, 1024, ethernetMaxFrameSize} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			stack := &recordingPacketStack{}
			e := activeEthernet(t, stack)
			frame := bytes.Repeat([]byte{0x5a}, size)
			buffer, err := e.receive(frame, nil)
			if err != nil || len(buffer) != ethernetMaxFrameSize+4 {
				t.Fatalf("receive buffer: len=%d err=%v", len(buffer), err)
			}
			if len(stack.frames) != 1 || !bytes.Equal(stack.frames[0], frame) {
				t.Fatalf("received frame differs: %v", stack.frames)
			}
		})
	}
}

func TestEthernetReceiveRejectsMalformedTransfers(t *testing.T) {
	for _, size := range []int{0, 13, ethernetMaxFrameSize + 1, 20 * 1024} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			stack := &recordingPacketStack{}
			e := activeEthernet(t, stack)
			buffer, err := e.receive(make([]byte, size), nil)
			if err != nil || len(buffer) != ethernetMaxFrameSize+4 || len(stack.frames) != 0 {
				t.Fatalf("invalid transfer was accepted or stalled: buffer=%d frames=%d err=%v", len(buffer), len(stack.frames), err)
			}
		})
	}
}

func TestEthernetReceiveRecoversFromErrors(t *testing.T) {
	stack := &recordingPacketStack{recvErr: errors.New("bad packet")}
	e := activeEthernet(t, stack)
	frame := make([]byte, 64)
	buffer, err := e.receive(frame, errors.New("USB transfer error"))
	if err != nil || len(buffer) != ethernetMaxFrameSize+4 || len(stack.frames) != 0 {
		t.Fatalf("USB error recovery: buffer=%d frames=%d err=%v", len(buffer), len(stack.frames), err)
	}
	if _, err := e.receive(frame, nil); err != nil {
		t.Fatalf("packet error stalled endpoint: %v", err)
	}
	stack.recvErr = nil
	if _, err := e.receive(frame, nil); err != nil || len(stack.frames) != 2 {
		t.Fatalf("next packet not received: frames=%d err=%v", len(stack.frames), err)
	}
}

func TestEthernetInactiveDataInterface(t *testing.T) {
	stack := &recordingPacketStack{txFrame: make([]byte, 64)}
	e := newEthernetAdapter(stack, nil)
	if _, err := e.receive(make([]byte, 64), nil); err != nil || len(stack.frames) != 0 {
		t.Fatalf("inactive receive: frames=%d err=%v", len(stack.frames), err)
	}
	if data, err := e.transmit(nil, nil); err != nil || len(data) != 0 || stack.txCalls != 0 {
		t.Fatalf("inactive transmit: data=%d calls=%d err=%v", len(data), stack.txCalls, err)
	}
	if err := e.setAlternate(ethernetDataInterface, 1); err != nil {
		t.Fatal(err)
	}
	if data, err := e.transmit(nil, nil); err != nil || len(data) != 64 {
		t.Fatalf("active transmit: data=%d err=%v", len(data), err)
	}
	e.reset()
	if data, err := e.transmit(nil, nil); err != nil || len(data) != 0 || stack.txCalls != 1 {
		t.Fatalf("reset transmit: data=%d calls=%d err=%v", len(data), stack.txCalls, err)
	}
}

func TestEthernetTransmit(t *testing.T) {
	for _, size := range []int{14, 64, 512, 1024, ethernetMaxFrameSize} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			frame := bytes.Repeat([]byte{0xa5}, size)
			e := activeEthernet(t, &recordingPacketStack{txFrame: frame})
			data, err := e.transmit(nil, nil)
			if err != nil || !bytes.Equal(data, frame) {
				t.Fatalf("transmitted frame differs: len=%d err=%v", len(data), err)
			}
		})
	}
	for _, size := range []int{0, 13, ethernetMaxFrameSize + 1, 20 * 1024} {
		t.Run("invalid"+fmt.Sprint(size), func(t *testing.T) {
			e := activeEthernet(t, &recordingPacketStack{txLength: size})
			if data, err := e.transmit(nil, nil); err != nil || len(data) != 0 {
				t.Fatalf("invalid output size: len=%d err=%v", len(data), err)
			}
		})
	}
}

func TestEthernetTransmitRecoversFromErrors(t *testing.T) {
	stack := &recordingPacketStack{txFrame: make([]byte, 64), txErr: errors.New("packet error")}
	e := activeEthernet(t, stack)
	if data, err := e.transmit(nil, errors.New("USB error")); err != nil || len(data) != 0 || stack.txCalls != 0 {
		t.Fatalf("USB error recovery: data=%d calls=%d err=%v", len(data), stack.txCalls, err)
	}
	if data, err := e.transmit(nil, nil); err != nil || len(data) != 0 {
		t.Fatalf("packet error recovery: data=%d err=%v", len(data), err)
	}
	stack.txErr = nil
	if data, err := e.transmit(nil, nil); err != nil || len(data) != 64 {
		t.Fatalf("next packet not transmitted: data=%d err=%v", len(data), err)
	}
}

func TestEthernetAlternateSettings(t *testing.T) {
	e := newEthernetAdapter(&recordingPacketStack{}, nil)
	if err := e.setAlternate(ethernetDataInterface, 1); err != nil {
		t.Fatal(err)
	}
	for _, index := range []uint16{0, ethernetControlInterface} {
		alternate, err := e.alternate(index)
		if err != nil || alternate != 0 {
			t.Fatalf("interface %d inherited data alternate: alternate=%d err=%v", index, alternate, err)
		}
		if err := e.setAlternate(index, 1); err == nil {
			t.Fatalf("interface %d accepted alternate1", index)
		}
	}
	if alternate, err := e.alternate(ethernetDataInterface); err != nil || alternate != 1 {
		t.Fatalf("data alternate: alternate=%d err=%v", alternate, err)
	}
	for _, index := range []uint16{3, 256} {
		if _, err := e.alternate(index); err == nil {
			t.Fatalf("accepted unknown interface %d", index)
		}
		if err := e.setAlternate(index, 0); err == nil {
			t.Fatalf("set unknown interface %d", index)
		}
	}
	if err := e.setAlternate(ethernetDataInterface, 2); err == nil {
		t.Fatal("accepted unsupported alternate2")
	}
}

func TestEthernetPacketFilter(t *testing.T) {
	e := newEthernetAdapter(&recordingPacketStack{}, nil)
	if err := e.setPacketFilter(ethernetControlInterface, 0x1f); err != nil || e.packetFilter.Load() != 0x1f {
		t.Fatalf("valid packet filter: value=%x err=%v", e.packetFilter.Load(), err)
	}
	if err := e.setPacketFilter(0, 0); err == nil {
		t.Fatal("accepted filter for HID interface")
	}
	if err := e.setPacketFilter(ethernetControlInterface, 0x20); err == nil {
		t.Fatal("accepted reserved packet-filter bit")
	}
	e.reset()
	if e.packetFilter.Load() != 0 {
		t.Fatal("reset retained packet filter")
	}
}

func TestEthernetNotifications(t *testing.T) {
	e := newEthernetAdapter(&recordingPacketStack{}, nil)
	check := func(active bool) {
		t.Helper()
		data, err := e.control(nil, nil)
		connection := []byte{0xa1, 0, 0, 0, 1, 0, 0, 0}
		if active {
			connection[2] = 1
		}
		if err != nil || !bytes.Equal(data, connection) {
			t.Fatalf("connection notification: %x err=%v", data, err)
		}
		data, err = e.control(nil, nil)
		speed := []byte{0xa1, 0x2a, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		if active {
			binary.LittleEndian.PutUint32(speed[8:12], 480_000_000)
			binary.LittleEndian.PutUint32(speed[12:16], 480_000_000)
		}
		if err != nil || !bytes.Equal(data, speed) {
			t.Fatalf("speed notification: %x err=%v", data, err)
		}
	}
	e.reset()
	check(false)
	if err := e.setAlternate(ethernetDataInterface, 1); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := e.setAlternate(ethernetDataInterface, 0); err != nil {
		t.Fatal(err)
	}
	check(false)
	if data, err := e.control(nil, nil); err != nil || len(data) != 0 {
		t.Fatalf("idle notification endpoint: %x err=%v", data, err)
	}
}

func TestEthernetNotificationPairSurvivesStateChange(t *testing.T) {
	e := activeEthernet(t, &recordingPacketStack{})
	if _, err := e.control(nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.setAlternate(ethernetDataInterface, 0); err != nil {
		t.Fatal(err)
	}
	data, err := e.control(nil, nil)
	if err != nil || len(data) != 16 || binary.LittleEndian.Uint32(data[8:12]) != 480_000_000 {
		t.Fatalf("pending connection speed changed: %x err=%v", data, err)
	}
	data, err = e.control(nil, nil)
	if err != nil || len(data) != 8 || data[2] != 0 {
		t.Fatalf("disconnect lost: %x err=%v", data, err)
	}
}
