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
			1,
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

		Err("expected 1, found 3", s.Continue(packet), t)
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
			1,
		}, dataCont...)

		Err("expected 0x1233, found 0x1234", s.Continue(packet), t)
	})
}
