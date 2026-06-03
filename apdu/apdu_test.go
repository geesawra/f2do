package apdu

import (
	"bytes"
	"testing"

	. "github.com/empijei/tst"
	"github.com/google/go-cmp/cmp"
)

func TestHeader(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		raw := []byte{
			1,
			2,
			3,
			4,
		}

		h := Do(parseHeader(bytes.NewReader(raw)))(t)
		Is(header{1, 2, 3, 4}, h, t)
	})

	t.Run("not enough bytes", func(t *testing.T) {
		raw := []byte{
			1,
			2,
			3,
		}

		h, err := parseHeader(bytes.NewReader(raw))
		Is(header{}, h, t)
		Err("unexpected EOF", err, t)

	})
}

func TestRawCommand(t *testing.T) {
	const frameSize uint8 = 64

	t.Run("ok", func(t *testing.T) {
		raw := []byte{
			1,
			2,
			3,
			4,
			42, 43, 44,
		}

		raw = append(raw, bytes.Repeat([]byte{0}, int(frameSize)-3)...)

		rc := Do(parseRawCommand(bytes.NewReader(raw), frameSize))(t)
		Is(rawCommand{
			Header: header{
				CLA: 1,
				INS: 2,
				P1:  3,
				P2:  4,
			},
			Data: append([]byte{42, 43, 44}, bytes.Repeat([]byte{0}, int(frameSize)-3)...),
		}, rc, t, cmp.AllowUnexported(header{}))
	})

	t.Run("more than spec says", func(t *testing.T) {
		raw := []byte{
			1,
			2,
			3,
			4,
		}

		raw = append(raw, bytes.Repeat([]byte{42}, int(frameSize+1))...)

		rc := Do(parseRawCommand(bytes.NewReader(raw), frameSize))(t)
		Is(rawCommand{
			Header: header{
				CLA: 1,
				INS: 2,
				P1:  3,
				P2:  4,
			},
			Data: bytes.Repeat([]byte{42}, int(frameSize)),
		}, rc, t, cmp.AllowUnexported(header{}))
	})
}
