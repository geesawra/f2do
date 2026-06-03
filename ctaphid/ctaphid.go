package ctaphid

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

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
}

// NewArbitrator returns a new Arbitrator configured with the provided handler.
func NewArbitrator(h Handler) (*Arbitrator, error) {
	if h == nil {
		return nil, fmt.Errorf("handler is nil")
	}

	z, err := zap.NewDevelopment()
	if err != nil {
		return nil, fmt.Errorf("init logger: %w", err)
	}

	return &Arbitrator{
		handler: h,
		l:       z.Sugar().With("component", "arbitrator"),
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
			return nil, fmt.Errorf("create new transaction for channel %s: %w", cid, err)
		}

		if !commands.Has(t.Command) {
			return [][]byte{ctaphidError(t, ErrInvalidCmd)}, nil
		}

		a.transactions.Store(cid, t)

		a.l.Debugw("new transaction", "tx", t.String())
	} else {
		if err := t.Continue(data); err != nil {
			a.transactions.Delete(cid)
			return nil, fmt.Errorf("continue transaction for channel %s: %w", cid, err)
		}
		a.l.Debugw("processed continuation packet", "tx", t.String())
	}

	if !t.Closed() {
		return nil, nil
	}

	defer a.transactions.Delete(cid)

	fullResp, err := func() ([]byte, error) {
		var (
			resp []byte
			err  error
		)

		switch t.Command {
		case CommandInit:
			resp, err = handleInit(t, &a.transactions, rand.Read)
		case CommandPing:
			resp = t.Data()
		case CommandCancel:
			// TODO: maybe we need to do something else?
			a.transactions.Delete(t.channelID)
		case CommandCBOR:
			resp, err = a.handler(t.Data())
			if err != nil {
				protoError, ok := errors.AsType[Error](err)
				if ok {
					resp = ctaphidError(t, protoError.Byte)
					if protoError.Err != nil {
						a.l.Errorw("process cbor", "error", protoError.Err) // TODO: make this better, log from caller?
					}
				} else {
					return nil, fmt.Errorf("user handler error: %w", err)
				}
			}

			resp = append([]byte{ErrSuccess}, resp...)
		default:
			resp = ctaphidError(t, ErrInvalidCmd)
		}

		return resp, err
	}()

	r, err := formatResponse(t, fullResp)
	if err != nil {
		// always respond with the formatted response bytes,
		// maybe an handler had an application-level error.
		return r, fmt.Errorf("format response: %w", err)
	}

	return r, nil
}

func ctaphidError(t *Transaction, code byte) []byte {
	r, err := formatResponse(&Transaction{
		channelID: t.channelID,
		Command:   CommandError,
		data:      []byte{code},
	}, []byte{code})
	if err != nil {
		panic(fmt.Errorf("formatting invalid ctaphid error: %w", err))
	}

	return r[0]
}

func formatResponse(t *Transaction, data []byte) ([][]byte, error) {
	if len(data) == 0 {
		return nil, nil // some commands require no data in response, at all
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

		ret = append(ret, cont)
		seq = nextSeq
	}

	return checkLenghts(ret), nil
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

	if _, err := r.Read(data[:]); err != nil {
		return nil, err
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

	if _, err := r.Read(data[:]); err != nil {
		return nil, 0, err
	}

	_, _ = ret.Write(t.channelID[:])
	_ = ret.WriteByte(seq)
	_, _ = ret.Write(data[:])

	return ret.Bytes(), seq + 1, nil
}
