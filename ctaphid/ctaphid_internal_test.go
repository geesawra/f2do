package ctaphid

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	. "github.com/empijei/tst"
)

func TestProcess(t *testing.T) {
	t.Run("single packet", func(t *testing.T) {
		var called atomic.Bool
		a := Do(NewArbitrator(func(data []byte) (resp []byte, err error) {
			called.Store(true)
			return data, nil
		}))(t)

		data := bytes.Repeat([]byte{42}, InitPacketSize)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			byte(CommandCBOR),
			0x0,
			0x1,
		}, data...)

		resp := Do(a.Process(packet))(t)

		Is([]byte{
			0x1, 0x2, 0x3, 0x4,
			0x90,
			0x0, 0x2,
			0x0, 0x2a, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0, 0x0,
		}, resp[0], t)

		Be(called.Load(), t)
	})

	t.Run("multi packet", func(t *testing.T) {
		var called atomic.Bool
		a := Do(NewArbitrator(func(data []byte) (resp []byte, err error) {
			called.Store(true)
			return data, nil
		}))(t)

		data := bytes.Repeat([]byte{42}, InitPacketSize)

		var l [2]byte
		binary.BigEndian.PutUint16(
			l[:],
			InitPacketSize+ContPacketSize,
		)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			byte(CommandCBOR),
		}, l[:]...)

		packet = append(packet, data...)

		resp := Do(a.Process(packet))(t)
		Is(nil, resp, t)
		Be(!called.Load(), t)

		dataCont := bytes.Repeat([]byte{42}, ContPacketSize)

		packet = append([]byte{
			0x1, 0x2, 0x3, 0x4,
			0,
		}, dataCont...)

		resp = Do(a.Process(packet))(t)
		Is(3, len(resp), t)
		_ = Do(parseInitPacket(bytes.NewReader(resp[0])))(t)
		_ = Do(parseContPacket(bytes.NewReader(resp[1])))(t)

		Be(called.Load(), t)
	})

	t.Run("invalid command", func(t *testing.T) {
		var called atomic.Bool
		a := Do(NewArbitrator(func(data []byte) (resp []byte, err error) {
			called.Store(true)
			return data, nil
		}))(t)

		data := bytes.Repeat([]byte{42}, InitPacketSize)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			255,
			0x0,
			0x1,
		}, data...)

		resp := Do(a.Process(packet))(t)

		Is([]byte{
			0x1, 0x2, 0x3, 0x4,
			0xbf,
			0x0, 0x1,
			0x1, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0,
			0x0, 0x0, 0x0, 0x0, 0x0,
		}, resp[0], t)

		Be(!called.Load(), t)
	})
}

func TestProcessCTAPErrorsStayInsideCBOR(t *testing.T) {
	cid := [4]byte{1, 2, 3, 4}

	for name, handler := range map[string]Handler{
		"protocol": func([]byte) ([]byte, error) {
			return nil, Error{Err: errors.New("bad request"), Byte: 0x31}
		},
		"internal": func([]byte) ([]byte, error) {
			return nil, errors.New("internal failure")
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := Do(NewArbitrator(handler))(t)
			request, err := EncodeMessage(cid, CommandCBOR, []byte{0xa0})
			if err != nil {
				t.Fatal(err)
			}
			response := Do(a.Process(request[0]))(t)
			if len(response) != 1 {
				t.Fatalf("response packet count = %d, want 1", len(response))
			}
			if response[0][4] != byte(CommandCBOR)|0x80 {
				t.Fatalf("response command = 0x%x, want CTAPHID_CBOR response", response[0][4])
			}
			if got := binary.BigEndian.Uint16(response[0][5:7]); got != 1 {
				t.Fatalf("response length = %d, want 1", got)
			}
			want := byte(0x31)
			if name == "internal" {
				want = ErrOther
			}
			if response[0][7] != want {
				t.Fatalf("CTAP status = 0x%x, want 0x%x", response[0][7], want)
			}
		})
	}
}

func TestProcessMalformedRequestsReturnProtocolErrors(t *testing.T) {
	cid := [4]byte{1, 2, 3, 4}
	a := Do(NewArbitrator(func(data []byte) ([]byte, error) {
		if len(data) == 0 {
			return nil, Error{Byte: ErrInvalidLen}
		}
		return nil, nil
	}))(t)

	initWithShortNonce, err := EncodeMessage(cid, CommandInit, bytes.Repeat([]byte{0x42}, 7))
	if err != nil {
		t.Fatal(err)
	}
	response := Do(a.Process(initWithShortNonce[0]))(t)
	assertHIDError(t, response, cid, ErrInvalidLen)

	emptyCBOR, err := EncodeMessage(cid, CommandCBOR, nil)
	if err != nil {
		t.Fatal(err)
	}
	response = Do(a.Process(emptyCBOR[0]))(t)
	if len(response) != 1 || response[0][4] != byte(CommandCBOR)|0x80 || response[0][7] != ErrInvalidLen {
		t.Fatalf("empty CBOR response = %x", response)
	}
}

func TestProcessSequenceFailureIsFramed(t *testing.T) {
	cid := [4]byte{1, 2, 3, 4}
	a := Do(NewArbitrator(func(data []byte) ([]byte, error) { return data, nil }))(t)
	payload := bytes.Repeat([]byte{0x42}, InitPacketSize+1)
	request, err := EncodeMessage(cid, CommandCBOR, payload)
	if err != nil {
		t.Fatal(err)
	}
	if response := Do(a.Process(request[0]))(t); response != nil {
		t.Fatalf("incomplete request returned %x", response)
	}
	badContinuation := append([]byte(nil), request[1]...)
	badContinuation[4] = 1
	response := Do(a.Process(badContinuation))(t)
	assertHIDError(t, response, cid, ErrInvalidSeq)
}

func TestProcessShortInputDoesNotPanic(t *testing.T) {
	a := Do(NewArbitrator(func([]byte) ([]byte, error) { return nil, nil }))(t)
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("Process panicked: %v", recovered)
		}
	}()
	_, _ = a.Process([]byte{1, 2, 3})
}

func TestEncodeMessageZeroLength(t *testing.T) {
	cid := [4]byte{1, 2, 3, 4}
	packets, err := EncodeMessage(cid, CommandPing, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 1 || binary.BigEndian.Uint16(packets[0][5:7]) != 0 {
		t.Fatalf("zero-length PING packets = %x", packets)
	}
}

func assertHIDError(t *testing.T, response [][]byte, cid [4]byte, code byte) {
	t.Helper()
	if len(response) != 1 || len(response[0]) != MaxPacketSize {
		t.Fatalf("response = %x, want one HID error packet", response)
	}
	if !bytes.Equal(response[0][:4], cid[:]) || response[0][4] != byte(CommandError) || binary.BigEndian.Uint16(response[0][5:7]) != 1 || response[0][7] != code {
		t.Fatalf("HID error packet = %x", response[0])
	}
}

func FuzzProcess(f *testing.F) {
	f.Add([]byte{0x1, 0x2, 0x3, 0x4}, []byte{
		0xbf,
		0x0, 0x1,
		0x1, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0, 0x0,
	})

	f.Fuzz(func(t *testing.T, cid []byte, raw []byte) {
		if len(cid) != 4 {
			return
		}

		if len(raw)%60 != 0 {
			return
		}

		if len(raw) == 0 {
			return
		}

		a, err := NewArbitrator(func(data []byte) (resp []byte, err error) {
			return []byte{1}, nil
		})
		if err != nil {
			t.Fatal(err)
		}

		chunks := slices.Collect(slices.Chunk(raw, 60))

		_, err = a.Process(append(cid, chunks[0]...))
		if err != nil {
			// ignore the target if we can't parse data as initial
			return
		}

		for _, c := range chunks[1:] {
			_, _ = a.Process(append(cid, c...))
		}
	})
}
