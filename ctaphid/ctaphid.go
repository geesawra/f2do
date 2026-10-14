package ctaphid

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/geesawra/f2do/lib/tmap"
	"go.uber.org/zap"
)

// Handler is a function that Arbitrator calls once a Transaction's data
// is ready for processing.
type Handler func(data []byte) (resp []byte, err error)

// Error is a protocol-level error serialized based on CTAPHID conventions.
type Error struct {
	Err  error
	Byte byte
}

func (e Error) Error() string {
	return fmt.Sprintf("error %d: %s", e.Byte, e.Err)
}

// Arbitrator arbitrates ctaphid protocol parsing.
// Callers can call Process to read data in the appropriate Transaction, creating a new
// one if missing and if it becomes closed, Process will call the user-provided handling function.
// The handler function will only be called for CBOR commands.
type Arbitrator struct {
	transactions tmap.Map[channelID, *Transaction]
	handler      Handler
	l            *zap.SugaredLogger
	mu           sync.Mutex
}

// NewArbitrator returns an Arbitrator with the provided handler and optional
// logger. With no logger, or nil, it uses a development logger.
func NewArbitrator(h Handler, loggers ...*zap.SugaredLogger) (*Arbitrator, error) {
	if h == nil {
		return nil, fmt.Errorf("handler is nil")
	}
	if len(loggers) > 1 {
		return nil, fmt.Errorf("at most one logger may be provided")
	}
	var logger *zap.SugaredLogger
	if len(loggers) == 1 {
		logger = loggers[0]
	}
	if logger == nil {
		z, err := zap.NewDevelopment()
		if err != nil {
			return nil, fmt.Errorf("init logger: %w", err)
		}
		logger = z.Sugar()
	}

	return &Arbitrator{
		handler: h,
		l:       logger.With("component", "arbitrator"),
	}, nil
}

func peekChannelID(data []byte) (channelID, error) {
	cid, err := parseChannelID(bytes.NewReader(data))
	if err != nil {
		return channelID{}, fmt.Errorf("peek channel id: %w", err)
	}

	return cid, nil
}

// Process processes data, calling the user handler contained in a if appropriate.
// If resp is nil, no data needs to be returned to the USB host.
func (a *Arbitrator) Process(data []byte) (resp [][]byte, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	cid, err := peekChannelID(data)
	if err != nil {
		return nil, err
	}

	// TODO: special-case channel 0:
	/*
		 11.2.9.1.3. CTAPHID_INIT (0x06)

		This command has two functions.

		If sent on an allocated CID, it synchronizes a channel, discarding the current transaction, buffers and state as quickly as possible. It will then be ready for a new transaction. The device then responds with the CID of the channel it received the INIT on, using that channel.

		If sent on the broadcast CID, it requests the device to allocate a unique 32-bit channel identifier (CID) that can be used by the requesting application during its lifetime. The requesting application generates a nonce that is used to match the response. When the response is received, the application compares the sent nonce with the received one. After a positive match, the application stores the received channel id and uses that for subsequent transactions.

		To allocate a new channel, the requesting application SHALL use the broadcast channel CTAPHID_BROADCAST_CID (0xFFFFFFFF). The device then responds with the newly allocated channel in the response, using the broadcast channel.
	*/

	// TODO: some commands must be managed by the arbitrator, like INIT, PING, CANCEL etc
	// refer to https://fidoalliance.org/specs/fido-v2.2-rd-20230321/fido-client-to-authenticator-protocol-v2.2-rd-20230321.html#usb-commands for commands

	t, ok := a.transactions.Load(cid)
	if !ok {
		t, err = NewTransaction(data)
		if err != nil {
			return [][]byte{ctaphidErrorForCID(cid, ErrInvalidLen)}, nil
		}

		if !commands.Has(t.Command) {
			return [][]byte{ctaphidError(t, ErrInvalidCmd)}, nil
		}

		a.transactions.Store(cid, t)

		a.l.Debugw("new transaction", "tx", t.String())
	} else {
		// INIT is also the channel resynchronization mechanism.  It must be
		// accepted while a previous transaction is incomplete.
		if len(data) == MaxPacketSize && data[4] == byte(CommandInit) {
			newTx, newErr := NewTransaction(data)
			if newErr != nil {
				a.transactions.Delete(cid)
				return [][]byte{ctaphidErrorForCID(cid, ErrInvalidLen)}, nil
			}
			t = newTx
			a.transactions.Store(cid, t)
		} else if err := t.Continue(data); err != nil {
			a.transactions.Delete(cid)
			return [][]byte{ctaphidErrorForCID(cid, packetErrorCode(err))}, nil
		} else {
			a.l.Debugw("processed continuation packet", "tx", t.String())
		}
	}

	if !t.Closed() {
		return nil, nil
	}

	defer a.transactions.Delete(cid)

	if t.Command == CommandCancel {
		// CANCEL has no reply of its own, including when there is no active request.
		return nil, nil
	}

	var framedError bool
	fullResp, err := func() ([]byte, error) {
		var (
			resp []byte
			err  error
		)

		switch t.Command {
		case CommandInit:
			resp, err = handleInit(t, &a.transactions, rand.Read)
			framedError = isFramedError(resp)
		case CommandPing:
			resp = t.Data()
		case CommandCBOR:
			resp, err = a.handler(t.Data())
			if err != nil {
				var protoError Error
				if errors.As(err, &protoError) {
					if protoError.Err != nil {
						a.l.Errorw("process cbor", "error", protoError.Err)
					}
					// CTAP errors are carried as the one-byte payload of a
					// CTAPHID_CBOR response, not as a nested HID report.
					resp = []byte{protoError.Byte}
				} else {
					// Internal handler failures must still produce a bounded
					// protocol response so the host cannot wait forever.
					a.l.Errorw("process cbor", "error", err)
					resp = []byte{ErrOther}
				}
				return resp, nil
			}

			resp = append([]byte{ErrSuccess}, resp...)
		default:
			resp = ctaphidError(t, ErrInvalidCmd)
			framedError = true
		}

		return resp, err
	}()
	// PING and CBOR payload bytes can resemble a HID error report.
	// Only handlers that construct framed errors may bypass response framing.
	if framedError {
		return [][]byte{fullResp}, nil
	}
	if err != nil {
		a.l.Errorw("process command", "error", err)
		return [][]byte{ctaphidError(t, ErrOther)}, nil
	}

	r, err := formatResponse(t, fullResp)
	if err != nil {
		a.l.Errorw("format response", "error", err)
		return [][]byte{ctaphidError(t, ErrOther)}, nil
	}

	return r, nil
}

func ctaphidError(t *Transaction, code byte) []byte {
	return ctaphidErrorForCID(t.channelID, code)
}

func ctaphidErrorForCID(cid channelID, code byte) []byte {
	packet := make([]byte, MaxPacketSize)
	copy(packet[:4], cid[:])
	packet[4] = byte(CommandError)
	packet[6] = 1
	packet[7] = code
	return packet
}

func isFramedError(data []byte) bool {
	return len(data) == MaxPacketSize && data[4] == byte(CommandError)
}

func packetErrorCode(err error) byte {
	var packetErr packetError
	if errors.As(err, &packetErr) {
		return packetErr.code
	}
	return ErrOther
}

func formatResponse(t *Transaction, data []byte) ([][]byte, error) {
	if len(data) > MaxMessageSize {
		return nil, fmt.Errorf("response is %d bytes, maximum is %d", len(data), MaxMessageSize)
	}

	var ret [][]byte

	dr := bytes.NewReader(data)

	ip, err := mkInitPacket(t, uint16(len(data)), dr)
	if err != nil {
		return nil, fmt.Errorf("format init packet: %w", err)
	}

	ret = append(ret, ip)

	seq := byte(0)
	for {
		cont, nextSeq, err := mkContPacket(t, seq, dr)
		if errors.Is(err, io.EOF) {
			// no more data to read
			break
		}
		if err != nil {
			return nil, fmt.Errorf("format continuation packet: %w", err)
		}

		ret = append(ret, cont)
		seq = nextSeq
	}

	return checkLenghts(ret), nil
}

// EncodeMessage fragments a CTAPHID message into fixed-size HID reports.
// The command must be a CTAPHID command and data is padded with zeroes to the
// report size. The returned reports are suitable for writing to a HID device.
func EncodeMessage(cid [4]byte, command Command, data []byte) ([][]byte, error) {
	if !isCommand(command) {
		return nil, fmt.Errorf("invalid CTAPHID command 0x%02x", byte(command))
	}
	if len(data) > MaxMessageSize {
		return nil, fmt.Errorf("message is %d bytes, maximum is %d", len(data), MaxMessageSize)
	}

	return formatResponse(&Transaction{
		channelID: channelID(cid),
		Command:   command,
	}, data)
}

func checkLenghts(packets [][]byte) [][]byte {
	for _, p := range packets {
		if len(p) != MaxPacketSize {
			panic(fmt.Sprintf("found response packet of size %d, while max size must be %d", len(p), MaxPacketSize))
		}
	}

	return packets
}

func mkInitPacket(t *Transaction, totalSz uint16, r io.Reader) ([]byte, error) {
	var (
		ret  bytes.Buffer
		data [InitPacketSize]byte
	)

	n, err := r.Read(data[:])
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if n < 0 || n > len(data) {
		return nil, fmt.Errorf("invalid initial response read count %d", n)
	}

	_, _ = ret.Write(t.channelID[:])
	_ = ret.WriteByte(byte(t.Command))

	var sz [2]byte
	binary.BigEndian.PutUint16(sz[:], totalSz)

	_, _ = ret.Write(sz[:])
	_, _ = ret.Write(data[:])

	return ret.Bytes(), nil
}

func mkContPacket(t *Transaction, seq byte, r io.Reader) (packet []byte, nextSeq byte, err error) {
	var (
		ret  bytes.Buffer
		data [ContPacketSize]byte
	)

	n, err := r.Read(data[:])
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, err
	}
	if n == 0 && errors.Is(err, io.EOF) {
		return nil, 0, io.EOF
	}
	if n == 0 && err == nil {
		return nil, 0, io.ErrNoProgress
	}
	if n < 0 || n > len(data) {
		return nil, 0, fmt.Errorf("invalid continuation response read count %d", n)
	}

	_, _ = ret.Write(t.channelID[:])
	_ = ret.WriteByte(seq)
	_, _ = ret.Write(data[:])

	return ret.Bytes(), seq + 1, nil
}
