package ctaphid_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	. "github.com/empijei/tst"
	"github.com/geesawra/f2do/ctaphid"
)

func TestSession(t *testing.T) {
	t.Run("ok, one packet", func(t *testing.T) {
		data := bytes.Repeat([]byte{42}, ctaphid.InitPacketSize)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			129,
			0x0,
			0x1,
		}, data...)

		s := Do(ctaphid.NewTransaction(packet))(t)

		Is(129, s.Command, t)
		Is(true, s.Closed(), t)
		Is([]byte{42}, s.Data(), t)
	})

	t.Run("ok, more than one packet", func(t *testing.T) {
		data := bytes.Repeat([]byte{42}, ctaphid.InitPacketSize)

		var l [2]byte
		binary.BigEndian.PutUint16(
			l[:],
			ctaphid.InitPacketSize+ctaphid.ContPacketSize,
		)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			129,
		}, l[:]...)

		packet = append(packet, data...)

		s := Do(ctaphid.NewTransaction(packet))(t)

		Is(129, s.Command, t)
		Is(false, s.Closed(), t)

		dataCont := bytes.Repeat([]byte{42}, ctaphid.ContPacketSize)

		packet = append([]byte{
			0x1, 0x2, 0x3, 0x4,
			0,
		}, dataCont...)

		No(s.Continue(packet), t)
		Is(true, s.Closed(), t)
		Is(append(data, dataCont...), s.Data(), t)
	})

	t.Run("bad, two init packets", func(t *testing.T) {
		data := bytes.Repeat([]byte{42}, ctaphid.InitPacketSize)

		var l [2]byte
		binary.BigEndian.PutUint16(
			l[:],
			ctaphid.InitPacketSize+ctaphid.ContPacketSize,
		)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			129,
		}, l[:]...)

		packet = append(packet, data...)

		s := Do(ctaphid.NewTransaction(packet))(t)

		Is(129, s.Command, t)
		Is(false, s.Closed(), t)

		err := s.Continue(packet)
		Err("not a continuation packet", err, t)
	})

	t.Run("bad sequence number", func(t *testing.T) {
		data := bytes.Repeat([]byte{42}, ctaphid.InitPacketSize)

		var l [2]byte
		binary.BigEndian.PutUint16(
			l[:],
			ctaphid.InitPacketSize+ctaphid.ContPacketSize,
		)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			129,
		}, l[:]...)

		packet = append(packet, data...)

		s := Do(ctaphid.NewTransaction(packet))(t)

		Is(129, s.Command, t)
		Is(false, s.Closed(), t)

		dataCont := bytes.Repeat([]byte{42}, ctaphid.ContPacketSize)

		packet = append([]byte{
			0x1, 0x2, 0x3, 0x4,
			3,
		}, dataCont...)

		Err("expected 0, found 3", s.Continue(packet), t)
	})

	t.Run("bad channel id", func(t *testing.T) {
		data := bytes.Repeat([]byte{42}, ctaphid.InitPacketSize)

		var l [2]byte
		binary.BigEndian.PutUint16(
			l[:],
			ctaphid.InitPacketSize+ctaphid.ContPacketSize,
		)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x3,
			129,
		}, l[:]...)

		packet = append(packet, data...)

		s := Do(ctaphid.NewTransaction(packet))(t)

		Is(129, s.Command, t)
		Is(false, s.Closed(), t)

		dataCont := bytes.Repeat([]byte{42}, ctaphid.ContPacketSize)

		packet = append([]byte{
			0x1, 0x2, 0x3, 0x4,
			0,
		}, dataCont...)

		Err("expected 0x1233, found 0x1234", s.Continue(packet), t)
	})
}

func TestEncodeMessage(t *testing.T) {
	cid := [4]byte{1, 2, 3, 4}
	data := bytes.Repeat([]byte{42}, ctaphid.InitPacketSize+ctaphid.ContPacketSize+1)

	packets, err := ctaphid.EncodeMessage(cid, ctaphid.CommandCBOR, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 3 {
		t.Fatalf("got %d packets, want 3", len(packets))
	}
	for _, packet := range packets {
		if len(packet) != ctaphid.MaxPacketSize {
			t.Fatalf("packet length = %d, want %d", len(packet), ctaphid.MaxPacketSize)
		}
		if !bytes.Equal(packet[:4], cid[:]) {
			t.Fatalf("packet CID = %x, want %x", packet[:4], cid)
		}
	}
	if packets[0][4] != byte(ctaphid.CommandCBOR) {
		t.Fatalf("command = 0x%x, want 0x%x", packets[0][4], ctaphid.CommandCBOR)
	}
	if !bytes.Equal(packets[2][6:], make([]byte, ctaphid.MaxPacketSize-6)) {
		t.Fatal("unused continuation bytes are not zero")
	}
}
