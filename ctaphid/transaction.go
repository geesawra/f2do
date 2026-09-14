package ctaphid

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	MaxPacketSize  = 64
	InitPacketSize = MaxPacketSize - 7
	ContPacketSize = MaxPacketSize - 5
	// MaxMessageSize is the largest message representable by the 7-bit
	// continuation sequence number in the current HID report format.
	MaxMessageSize = InitPacketSize + 128*ContPacketSize
)

// ErrNoMoreData is returned when a transaction cannot hold any more data, as it
// has reached the maximum amount.
var ErrNoMoreData = errors.New("no more data can be stored in this transaction")

type packetError struct {
	code byte
	err  error
}

func (e packetError) Error() string { return e.err.Error() }

func (e packetError) Unwrap() error { return e.err }

type Transaction struct {
	channelID           channelID
	data                []byte
	payloadLen          uint16
	lastSequence        byte
	nextSequence        byte
	expectedMaxSequence byte
	closed              bool

	Command Command
}

func (t *Transaction) String() string {
	return fmt.Sprintf("%s: %s, closed: %v", t.channelID, t.Command, t.closed)
}

func NewTransaction(data []byte) (s *Transaction, err error) {
	r := bytes.NewReader(data)

	ip, err := parseInitPacket(r)
	if err != nil {
		return s, fmt.Errorf("initialize transaction: %w", err)
	}

	s = &Transaction{}

	s.data = append(s.data, ip.Data[:]...)

	s.payloadLen = ip.PayloadLength
	s.channelID = ip.ChannelID
	s.Command = ip.Command
	if int(s.payloadLen) > MaxMessageSize {
		return nil, fmt.Errorf("payload length %d exceeds maximum message size %d", s.payloadLen, MaxMessageSize)
	}

	if s.payloadLen <= InitPacketSize {
		s.data = s.data[:s.payloadLen]
	}

	if len(s.data) == int(s.payloadLen) {
		s.closed = true
	}

	if s.payloadLen > InitPacketSize {
		// Store the final sequence number, not the number of continuation
		// packets.  The maximum payload uses sequence numbers 0..127.
		s.expectedMaxSequence = byte((int(s.payloadLen) - InitPacketSize - 1) / ContPacketSize)
	}

	return s, nil
}

// Reset resets t, emptying the data buffers and setting all the
// state variables to their default state.
func (s *Transaction) Reset() {
	s.data = []byte{}
	s.payloadLen = 0
	s.lastSequence = 0
	s.nextSequence = 0
	s.expectedMaxSequence = 0
	s.closed = false
	s.Command = 0
}

// Closed returns true if s cannot accept any more data.
func (s *Transaction) Closed() bool {
	return s.closed
}

// Data returns all the data read in s so far.
func (s *Transaction) Data() []byte {
	return s.data
}

// Continue reads a continuation packet from data and updates s.
func (s *Transaction) Continue(data []byte) error {
	if s.closed {
		return ErrNoMoreData
	}

	r := bytes.NewReader(data)

	cp, err := parseContPacket(r)
	if err != nil {
		return packetError{code: ErrInvalidLen, err: fmt.Errorf("continue transaction: %w", err)}
	}

	if cp.SequenceNumber != s.nextSequence {
		return packetError{
			code: ErrInvalidSeq,
			err:  fmt.Errorf("mismatched sequence number: expected %d, found %d", s.nextSequence, cp.SequenceNumber),
		}
	}

	if cp.ChannelID != s.channelID {
		return packetError{
			code: ErrInvalidChannel,
			err:  fmt.Errorf("mismatched channel ID: expected %s, found %s", s.channelID, cp.ChannelID),
		}
	}

	if cp.SequenceNumber == s.expectedMaxSequence {
		remaining := int(s.payloadLen) - len(s.data)
		s.data = append(s.data, cp.Data[:remaining]...)
	} else {
		s.data = append(s.data, cp.Data[:]...)
	}
	s.lastSequence = cp.SequenceNumber
	s.nextSequence++

	if len(s.data) == int(s.payloadLen) {
		s.closed = true
	}

	return nil
}

type channelID [4]byte

func (c channelID) String() string {
	return fmt.Sprintf("0x%x%x%x%x", c[0], c[1], c[2], c[3])
}

func isCommand(c Command) bool {
	return c > 127
}

func parseChannelID(r io.Reader) (channelID, error) {
	var ret channelID
	if _, err := io.ReadFull(r, ret[:]); err != nil {
		return channelID{}, fmt.Errorf("parse channel ID: %w", err)
	}

	return ret, nil
}

func parsePayloadLength(r io.Reader) (uint16, error) {
	rl := make([]byte, 2)
	if _, err := io.ReadFull(r, rl[:]); err != nil {
		return 0, fmt.Errorf("parse payload length: %w", err)
	}

	return binary.BigEndian.Uint16(rl), nil
}

type initPacket struct {
	/*
			 * 0 	4 	CID 	Channel identifier
		4 	1 	CMD 	Command identifier (bit 7 always set)
		5 	1 	BCNTH 	High part of payload length
		6 	1 	BCNTL 	Low part of payload length
		7 	(s - 7) 	DATA 	Payload data (s is equal to the fixed packet size)
	*/

	ChannelID     channelID
	Command       Command
	PayloadLength uint16
	Data          [InitPacketSize]byte
}

func parseInitPacket(r io.Reader) (ip initPacket, err error) {
	br := bufio.NewReader(r)

	cid, err := parseChannelID(br)
	if err != nil {
		return initPacket{}, err
	}

	ip.ChannelID = cid

	var command [1]byte
	if _, err := io.ReadFull(br, command[:]); err != nil {
		return initPacket{}, fmt.Errorf("parse command: %w", err)
	}

	ip.Command = Command(command[0])

	if !isCommand(ip.Command) {
		return initPacket{}, fmt.Errorf("not an init packet")
	}

	pl, err := parsePayloadLength(br)
	if err != nil {
		return initPacket{}, err
	}

	ip.PayloadLength = pl

	if _, err := io.ReadFull(br, ip.Data[:]); err != nil {
		return initPacket{}, fmt.Errorf("parse data: %w", err)
	}

	if _, err := br.Peek(1); err == nil {
		// packet wasn't the right size
		return initPacket{}, fmt.Errorf("packet greater than max size of %d", MaxPacketSize)
	}

	return ip, nil
}

type contPacket struct {
	/*
			 * 0 	4 	CID 	Channel identifier
		4 	1 	SEQ 	Packet sequence 0x00..0x7f (bit 7 always cleared)
		5 	(s - 5) 	DATA 	Payload data (s is equal to the fixed packet size)
	*/
	ChannelID      channelID
	SequenceNumber byte
	Data           [ContPacketSize]byte
}

func parseContPacket(r io.Reader) (cp contPacket, err error) {
	br := bufio.NewReader(r)

	cid, err := parseChannelID(br)
	if err != nil {
		return contPacket{}, err
	}

	cp.ChannelID = cid

	var seq [1]byte
	if _, err := io.ReadFull(br, seq[:]); err != nil {
		return contPacket{}, fmt.Errorf("parse sequence number: %w", err)
	}

	cp.SequenceNumber = seq[0]

	if isCommand(Command(cp.SequenceNumber)) {
		return contPacket{}, fmt.Errorf("not a continuation packet")
	}

	if _, err := io.ReadFull(br, cp.Data[:]); err != nil {
		return contPacket{}, fmt.Errorf("parse data: %w", err)
	}

	if _, err := br.Peek(1); err == nil {
		// packet wasn't the right size
		return contPacket{}, fmt.Errorf("packet greater than max size of %d", MaxPacketSize)
	}

	return cp, nil
}
