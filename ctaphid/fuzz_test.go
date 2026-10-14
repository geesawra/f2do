package ctaphid

import (
	"bytes"
	"encoding/binary"
	"testing"

	"go.uber.org/zap"
)

func FuzzProcess(f *testing.F) {
	cid := [4]byte{1, 2, 3, 4}
	seedMessage := func(command Command, payload []byte) [][]byte {
		f.Helper()
		reports, err := EncodeMessage(cid, command, payload)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(bytes.Join(reports, nil))
		return reports
	}
	for _, size := range []int{0, 1, 3, 4, 5, 7, 63, 65} {
		f.Add(make([]byte, size))
	}
	for _, size := range []int{0, 1, 57, 58, 116, 117, MaxMessageSize} {
		seedMessage(CommandPing, bytes.Repeat([]byte{0x42}, size))
	}
	seedMessage(CommandCBOR, []byte{0x04})
	seedMessage(CommandCBOR, bytes.Repeat([]byte{0x42}, MaxMessageSize-1))
	seedMessage(CommandCancel, nil)
	seedMessage(Command(0xff), nil)
	init := seedMessage(CommandInit, bytes.Repeat([]byte{0x42}, 8))
	broadcast := bytes.Join(init, nil)
	copy(broadcast[:4], channelZero[:])
	f.Add(broadcast)

	partial := seedMessage(CommandCBOR, bytes.Repeat([]byte{0x42}, InitPacketSize+1))
	f.Add(bytes.Clone(partial[0][:MaxPacketSize-1]))
	f.Add(append(bytes.Clone(partial[0]), 0))
	truncated := bytes.Join(partial, nil)
	f.Add(truncated[:len(truncated)-1])
	badSequence := bytes.Join(partial, nil)
	badSequence[MaxPacketSize+4] = 1
	f.Add(badSequence)
	tooLong := bytes.Clone(partial[0])
	binary.BigEndian.PutUint16(tooLong[5:7], MaxMessageSize+1)
	f.Add(tooLong)
	f.Add(bytes.Join([][]byte{partial[0], init[0]}, nil))
	otherChannel := bytes.Join(partial, nil)
	otherChannel[3] ^= 1
	otherChannel[MaxPacketSize+3] ^= 1
	f.Add(bytes.Join([][]byte{partial[0], otherChannel[:MaxPacketSize], partial[1], otherChannel[MaxPacketSize:]}, nil))

	f.Fuzz(func(t *testing.T, raw []byte) {
		// Bound work and retained transaction state, without filtering report lengths.
		if len(raw) > 256*MaxPacketSize {
			t.Skip()
		}
		a := newFuzzArbitrator(t)
		if len(raw) > MaxPacketSize {
			checkFuzzProcess(t, newFuzzArbitrator(t), raw)
		}
		if len(raw) == 0 {
			checkFuzzProcess(t, a, raw)
		}
		for len(raw) > 0 {
			n := min(len(raw), MaxPacketSize)
			checkFuzzProcess(t, a, raw[:n])
			raw = raw[n:]
		}
	})
}

func FuzzProcessRoundTrip(f *testing.F) {
	for _, cbor := range []bool{false, true} {
		for _, size := range []int{0, 1, 56, 57, 58, 63, 64, 115, 116, 117, 118, MaxMessageSize - 1, MaxMessageSize} {
			if cbor && size == MaxMessageSize {
				continue // The CBOR response also needs its status byte.
			}
			f.Add(uint32(0x01020304), cbor, bytes.Repeat([]byte{0x42}, size))
		}
	}
	// Payload bytes must never be mistaken for a preframed CTAPHID_ERROR.
	ping := make([]byte, 64)
	ping[4] = byte(CommandError)
	f.Add(uint32(0x01020304), false, ping)
	cbor := make([]byte, 63)
	cbor[3] = byte(CommandError)
	f.Add(uint32(0x01020304), true, cbor)

	f.Fuzz(func(t *testing.T, channel uint32, cbor bool, payload []byte) {
		limit := MaxMessageSize
		command := CommandPing
		if cbor {
			command = CommandCBOR
			limit--
		}
		if len(payload) > limit {
			t.Skip()
		}
		if channel == 0 || channel == 0xffffffff {
			channel = 1
		}
		var cid [4]byte
		binary.BigEndian.PutUint32(cid[:], channel)
		calls := 0
		a, err := NewArbitrator(func(data []byte) ([]byte, error) {
			calls++
			if !bytes.Equal(data, payload) {
				t.Fatalf("handler payload = %x, want %x", data, payload)
			}
			return data, nil
		}, zap.NewNop().Sugar())
		if err != nil {
			t.Fatal(err)
		}
		reports, err := EncodeMessage(cid, command, payload)
		if err != nil {
			t.Fatal(err)
		}
		encodedCommand, encodedPayload := checkFuzzMessage(t, cid, reports)
		if encodedCommand != command || !bytes.Equal(encodedPayload, payload) {
			t.Fatal("encoded request did not preserve command and payload")
		}
		for i, report := range reports {
			response, err := a.Process(report)
			if err != nil {
				t.Fatal(err)
			}
			if i < len(reports)-1 {
				if len(response) != 0 || calls != 0 {
					t.Fatal("incomplete request produced a response or called the handler")
				}
				continue
			}
			responseCommand, responsePayload := checkFuzzMessage(t, cid, response)
			wantPayload := payload
			wantCalls := 0
			if cbor {
				wantPayload = append([]byte{ErrSuccess}, payload...)
				wantCalls = 1
			}
			if responseCommand != command || !bytes.Equal(responsePayload, wantPayload) || calls != wantCalls {
				t.Fatalf("response command=%s payload=%x handler calls=%d; want %s %x %d", responseCommand, responsePayload, calls, command, wantPayload, wantCalls)
			}
		}
	})
}

func newFuzzArbitrator(t *testing.T) *Arbitrator {
	t.Helper()
	a, err := NewArbitrator(func(data []byte) ([]byte, error) {
		if len(data) > MaxMessageSize {
			t.Fatalf("handler received %d bytes", len(data))
		}
		return data, nil
	}, zap.NewNop().Sugar())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func checkFuzzProcess(t *testing.T, a *Arbitrator, report []byte) {
	t.Helper()
	response, err := a.Process(report)
	if len(report) < 4 {
		if err == nil || len(response) != 0 {
			t.Fatal("report without a complete CID must return a Go error and no response")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(response) > 0 {
		command, _ := checkFuzzMessage(t, [4]byte(report[:4]), response)
		if command == CommandCancel {
			t.Fatal("CTAPHID_CANCEL must not produce a response")
		}
	}
}

// checkFuzzMessage decodes wire bytes independently of the production parser.
// See CTAP 2.2 RD sections 11.2.4 and 11.2.5.4 for framing and sequencing.
func checkFuzzMessage(t *testing.T, cid [4]byte, reports [][]byte) (Command, []byte) {
	t.Helper()
	if len(reports) == 0 || len(reports) > 129 {
		t.Fatalf("response has %d reports", len(reports))
	}
	for i, report := range reports {
		if len(report) != MaxPacketSize || !bytes.Equal(report[:4], cid[:]) {
			t.Fatalf("report %d: size=%d, want 64 bytes on CID %x; report=%x", i, len(report), cid, report)
		}
		if i > 0 && report[4] != byte(i-1) {
			t.Fatalf("continuation %d has sequence %d", i-1, report[4])
		}
	}
	command := Command(reports[0][4])
	if byte(command)&0x80 == 0 {
		t.Fatalf("initial report has no command bit: %x", reports[0][4])
	}
	size := int(binary.BigEndian.Uint16(reports[0][5:7]))
	if size > MaxMessageSize {
		t.Fatalf("declared payload is %d bytes", size)
	}
	wantReports := 1
	if size > InitPacketSize {
		wantReports += (size - InitPacketSize + ContPacketSize - 1) / ContPacketSize
	}
	if len(reports) != wantReports {
		t.Fatalf("got %d reports for %d-byte payload, want %d", len(reports), size, wantReports)
	}
	if command == CommandError && size != 1 {
		t.Fatalf("CTAPHID_ERROR payload is %d bytes, want 1", size)
	}
	payload := bytes.Clone(reports[0][7:])
	for _, report := range reports[1:] {
		payload = append(payload, report[5:]...)
	}
	return command, payload[:size]
}
