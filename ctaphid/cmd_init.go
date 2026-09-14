package ctaphid

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/geesawra/f2do/lib/tmap"
)

var channelZero = channelID{
	0xff, 0xff, 0xff, 0xff,
}

func handleInit(t *Transaction, transactions *tmap.Map[channelID, *Transaction], randFunc func(b []byte) (n int, err error)) (resp []byte, err error) {
	if len(t.Data()) != 8 {
		return ctaphidError(t, ErrInvalidLen), nil
	}
	nonce := t.Data()

	// This command has two functions.

	if t.channelID == channelZero {
		/*
			If sent on the broadcast CID, it requests the device to allocate a unique 32-bit channel identifier
			(CID) that can be used by the requesting application during its lifetime.
			The requesting application generates a nonce that is used to match the response.
			When the response is received, the application compares the sent nonce with the received one.
			After a positive match, the application stores the received channel id and uses
			that for subsequent transactions.
		*/

		for attempt := 0; attempt < 128; attempt++ {
			var nc channelID
			n, err := randFunc(nc[:])
			if err != nil {
				return ctaphidError(t, ErrOther), fmt.Errorf("read new channel ID entropy: %w", err)
			}
			if n != len(nc) {
				return ctaphidError(t, ErrOther), fmt.Errorf("read new channel ID entropy: got %d bytes, want %d", n, len(nc))
			}
			if nc == (channelID{}) || nc == channelZero {
				continue
			}
			if transactions != nil {
				if _, exists := transactions.Load(nc); exists {
					continue
				}
			}

			return mkCmdInitPacket(nonce, nc), nil
		}
		return ctaphidError(t, ErrOther), errors.New("unable to allocate a unique CTAPHID channel ID")
	}

	/*
		If sent on an allocated CID, it synchronizes a channel, discarding the current transaction,
		buffers and state as quickly as possible. It will then be ready for a new transaction.
		The device then responds with the CID of the channel it received the INIT on, using that channel.
	*/

	if transactions == nil {
		return ctaphidError(t, ErrInvalidChannel), nil
	}
	oldTx, ok := transactions.Load(t.channelID)
	if !ok {
		return ctaphidError(t, ErrInvalidChannel), nil
	}

	if oldTx != t {
		oldTx.Reset()
		transactions.Store(t.channelID, oldTx)
	}

	return mkCmdInitPacket(nonce, t.channelID), nil
}

func mkCmdInitPacket(nonce []byte, channel channelID) []byte {
	var resp bytes.Buffer
	_, _ = resp.Write(nonce)
	_, _ = resp.Write(channel[:])
	_ = resp.WriteByte(2)
	_, _, _ = resp.WriteByte(6), resp.WriteByte(7), resp.WriteByte(42)
	_ = resp.WriteByte(0x04 | 0x08) // we support CBOR but not MSG

	return resp.Bytes()
}
