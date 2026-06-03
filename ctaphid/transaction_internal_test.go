package ctaphid

import (
	"bytes"
	"testing"

	. "github.com/empijei/tst"
)

func TestParseInitPacket(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		data := bytes.Repeat([]byte{42}, InitPacketSize)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			129,
			0x0,
			0x1,
		}, data...)

		ip := Do(parseInitPacket(bytes.NewReader(packet)))(t)

		Is(channelID{0x1, 0x2, 0x3, 0x4}, ip.ChannelID, t)
		Is(129, ip.Command, t)
		Is(1, ip.PayloadLength, t)
		Is(data, ip.Data[:], t)
	})

	t.Run("too much data", func(t *testing.T) {
		data := bytes.Repeat([]byte{42}, InitPacketSize+1)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			129,
			0x0,
			0x1,
		}, data...)

		ip, err := parseInitPacket(bytes.NewReader(packet))
		Err("max size of 64", err, t)
		Is(initPacket{}, ip, t)
	})

	t.Run("too little data", func(t *testing.T) {
		data := bytes.Repeat([]byte{42}, InitPacketSize-1)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			129,
			0x0,
			0x1,
		}, data...)

		ip, err := parseInitPacket(bytes.NewReader(packet))
		Err("EOF", err, t)
		Is(initPacket{}, ip, t)
	})

	t.Run("refuse commands formatted as sequence numbers", func(t *testing.T) {
		data := bytes.Repeat([]byte{42}, InitPacketSize-1)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			3,
			0x0,
			0x1,
		}, data...)

		ip, err := parseInitPacket(bytes.NewReader(packet))
		Err("not an init packet", err, t)
		Is(initPacket{}, ip, t)
	})
}

func TestParseContPacket(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		data := bytes.Repeat([]byte{42}, ContPacketSize)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			0x33,
		}, data...)

		ip := Do(parseContPacket(bytes.NewReader(packet)))(t)

		Is(channelID{0x1, 0x2, 0x3, 0x4}, ip.ChannelID, t)
		Is(0x33, ip.SequenceNumber, t)
		Is(data, ip.Data[:], t)
	})

	t.Run("too much data", func(t *testing.T) {
		data := bytes.Repeat([]byte{42}, ContPacketSize+1)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			0x33,
		}, data...)

		cp, err := parseContPacket(bytes.NewReader(packet))
		Err("max size of 64", err, t)
		Is(contPacket{}, cp, t)
	})

	t.Run("too little data", func(t *testing.T) {
		data := bytes.Repeat([]byte{42}, ContPacketSize-1)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			0x33,
		}, data...)

		cp, err := parseContPacket(bytes.NewReader(packet))
		Err("EOF", err, t)
		Is(contPacket{}, cp, t)
	})

	t.Run("refuse sequence that is formatted as command", func(t *testing.T) {
		data := bytes.Repeat([]byte{42}, ContPacketSize-1)

		packet := append([]byte{
			0x1, 0x2, 0x3, 0x4,
			129,
		}, data...)

		cp, err := parseContPacket(bytes.NewReader(packet))
		Err("not a continuation packet", err, t)
		Is(contPacket{}, cp, t)
	})
}
