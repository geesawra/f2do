package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/geesawra/f2do/ctaphid"
)

const (
	hidReportSize       = ctaphid.MaxPacketSize
	hidInitDataSize     = ctaphid.InitPacketSize
	hidContinuationSize = ctaphid.ContPacketSize
	hidMaxMessageLength = ctaphid.MaxMessageSize
)

var broadcastCID = [4]byte{0xff, 0xff, 0xff, 0xff}

// hidClient is the small host-side CTAPHID client used by f2e2do. It owns one
// channel and serializes transactions on the HID report stream.
type hidClient struct {
	rw      io.ReadWriter
	cid     [4]byte
	mu      sync.Mutex
	timeout time.Duration
}

const defaultHIDOperationTimeout = 30 * time.Second

// newHIDClient allocates a CTAPHID channel on rw.
func newHIDClient(rw io.ReadWriter) (*hidClient, error) {
	c := &hidClient{rw: rw}

	var nonce [8]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, fmt.Errorf("generate CTAPHID_INIT nonce: %w", err)
	}

	response, err := c.exchange(broadcastCID, byte(ctaphid.CommandInit), nonce[:])
	if err != nil {
		return nil, fmt.Errorf("allocate CTAPHID channel: %w", err)
	}
	if len(response) != 17 {
		return nil, fmt.Errorf("invalid CTAPHID_INIT response length: got %d bytes, want 17", len(response))
	}
	if !bytes.Equal(response[:8], nonce[:]) {
		return nil, errors.New("CTAPHID_INIT response nonce mismatch")
	}
	if response[12] != 2 {
		return nil, fmt.Errorf("unsupported CTAPHID protocol version %d", response[12])
	}
	if response[16]&0x04 == 0 {
		return nil, errors.New("authenticator does not advertise CTAPHID_CBOR")
	}

	copy(c.cid[:], response[8:12])
	if c.cid == [4]byte{} || c.cid == broadcastCID {
		return nil, fmt.Errorf("authenticator allocated invalid channel ID 0x%x", c.cid)
	}

	return c, nil
}

// cbor sends one CTAPHID_CBOR request and returns its complete CTAP payload,
// including the CTAP status byte.
func (c *hidClient) cbor(command byte, request []byte) ([]byte, error) {
	payload := make([]byte, 1+len(request))
	payload[0] = command
	copy(payload[1:], request)
	return c.exchange(c.cid, byte(ctaphid.CommandCBOR), payload)
}

func (c *hidClient) exchange(cid [4]byte, command byte, payload []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	deadlineSet := false
	if d, ok := c.rw.(interface {
		SetReadDeadline(time.Time) error
		SetWriteDeadline(time.Time) error
	}); ok {
		timeout := c.timeout
		if timeout <= 0 {
			timeout = defaultHIDOperationTimeout
		}
		if err := d.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return nil, fmt.Errorf("set CTAPHID operation deadline: %w", err)
		}
		deadlineSet = true
		defer func() {
			if deadlineSet {
				_ = d.SetReadDeadline(time.Time{})
				_ = d.SetWriteDeadline(time.Time{})
			}
		}()
		if err := d.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			return nil, fmt.Errorf("set CTAPHID operation write deadline: %w", err)
		}
	} else if d, ok := c.rw.(interface{ SetReadDeadline(time.Time) error }); ok {
		timeout := c.timeout
		if timeout <= 0 {
			timeout = defaultHIDOperationTimeout
		}
		if err := d.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return nil, fmt.Errorf("set CTAPHID operation deadline: %w", err)
		}
		deadlineSet = true
		defer func() {
			if deadlineSet {
				_ = d.SetReadDeadline(time.Time{})
			}
		}()
	}

	if len(payload) > hidMaxMessageLength {
		return nil, fmt.Errorf("CTAPHID payload is %d bytes, maximum is %d", len(payload), hidMaxMessageLength)
	}

	packets, err := ctaphid.EncodeMessage(cid, ctaphid.Command(command), payload)
	if err != nil {
		return nil, fmt.Errorf("encode CTAPHID packet: %w", err)
	}
	for _, packet := range packets {
		// A HID report is atomic at this layer.  In particular, never retry a
		// short write with the tail of the packet as a new report.
		n, err := c.rw.Write(packet)
		if err != nil {
			return nil, fmt.Errorf("write CTAPHID packet: %w", err)
		}
		if n != len(packet) {
			return nil, fmt.Errorf("write CTAPHID packet: %w", io.ErrShortWrite)
		}
	}

	return c.readResponse(cid, command)
}

func (c *hidClient) readResponse(cid [4]byte, command byte) ([]byte, error) {
	for {
		var first [hidReportSize]byte
		if _, err := io.ReadFull(c.rw, first[:]); err != nil {
			return nil, fmt.Errorf("read CTAPHID response packet: %w", err)
		}

		if !bytes.Equal(first[:4], cid[:]) {
			return nil, fmt.Errorf("CTAPHID response channel mismatch: got 0x%x, want 0x%x", first[:4], cid)
		}

		responseCommand := first[4]
		if responseCommand == byte(ctaphid.CommandKeepalive) {
			if binary.BigEndian.Uint16(first[5:7]) != 1 {
				return nil, fmt.Errorf("invalid CTAPHID_KEEPALIVE payload length: got %d, want 1", binary.BigEndian.Uint16(first[5:7]))
			}
			// Keep-alives are separate one-packet messages interleaved while
			// the requested transaction is waiting for user interaction.
			continue
		}
		if responseCommand == byte(ctaphid.CommandError) {
			if binary.BigEndian.Uint16(first[5:7]) != 1 {
				return nil, fmt.Errorf("invalid CTAPHID_ERROR payload length: got %d, want 1", binary.BigEndian.Uint16(first[5:7]))
			}
			return nil, fmt.Errorf("CTAPHID_ERROR 0x%02x", first[7])
		}
		if responseCommand != command|0x80 {
			return nil, fmt.Errorf("unexpected CTAPHID response command 0x%02x, want 0x%02x", responseCommand, command|0x80)
		}

		length := int(binary.BigEndian.Uint16(first[5:7]))
		if length > hidMaxMessageLength {
			return nil, fmt.Errorf("CTAPHID response payload is %d bytes, maximum is %d", length, hidMaxMessageLength)
		}

		response := make([]byte, 0, length)
		firstLength := length
		if firstLength > hidInitDataSize {
			firstLength = hidInitDataSize
		}
		response = append(response, first[7:7+firstLength]...)

		for sequence := byte(0); len(response) < length; sequence++ {
			var continuation [hidReportSize]byte
			if _, err := io.ReadFull(c.rw, continuation[:]); err != nil {
				return nil, fmt.Errorf("read CTAPHID continuation packet: %w", err)
			}
			if !bytes.Equal(continuation[:4], cid[:]) {
				return nil, fmt.Errorf("CTAPHID continuation channel mismatch: got 0x%x, want 0x%x", continuation[:4], cid)
			}
			if continuation[4] != sequence {
				return nil, fmt.Errorf("CTAPHID continuation sequence mismatch: got %d, want %d", continuation[4], sequence)
			}

			remaining := length - len(response)
			chunkLength := hidContinuationSize
			if chunkLength > remaining {
				chunkLength = remaining
			}
			response = append(response, continuation[5:5+chunkLength]...)
		}

		return response, nil
	}
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}
