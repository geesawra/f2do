package apdu

import (
	"fmt"
	"io"
)

// Session contains APDU data being read from the wire.
type Session struct {
}

type header struct {
	CLA    byte
	INS    byte
	P1, P2 byte
}

func parseHeader(r io.Reader) (header, error) {
	var rh [4]byte
	if _, err := io.ReadFull(r, rh[:]); err != nil {
		return header{}, fmt.Errorf("read header: %w", err)
	}

	return header{
		CLA: rh[0],
		INS: rh[1],
		P1:  rh[2],
		P2:  rh[3],
	}, nil
}

type rawCommand struct {
	Header header
	Data   []byte
}

// parseRawCommand parses a raw Command APDU reading up to frameSize bytes from r.
func parseRawCommand(r io.Reader, frameSize uint8) (rawCommand, error) {
	h, err := parseHeader(r)
	if err != nil {
		return rawCommand{}, fmt.Errorf("parse command: %w", err)
	}

	data := make([]byte, frameSize)
	if _, err := io.ReadFull(r, data); err != nil {
		return rawCommand{}, fmt.Errorf("read command data: %w", err)
	}

	return rawCommand{
		Header: h,
		Data:   data,
	}, nil
}
