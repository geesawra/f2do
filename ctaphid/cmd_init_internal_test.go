package ctaphid

import (
	"bytes"
	"testing"

	. "github.com/empijei/tst"
	"github.com/geesawra/f2do/lib/tmap"
)

func staticRand(b []byte) (n int, err error) {
	b[0], b[1], b[2], b[3] = 0x01, 0x02, 0x03, 0x04
	return 4, nil
}

var staticChan = channelID{0x01, 0x02, 0x03, 0x04}

func TestHandleInit(t *testing.T) {
	t.Run("invalid nonce length", func(t *testing.T) {
		tx := Transaction{
			channelID: channelZero,
			data:      []byte{1, 2, 3},
			Command:   CommandInit,
		}

		resp := Do(handleInit(&tx, nil, staticRand))(t)
		Is(ErrInvalidLen, resp[7], t)
	})

	t.Run("broadcast channel", func(t *testing.T) {
		nonce := bytes.Repeat([]byte{0x42}, 8)
		tx := Transaction{
			channelID: channelZero,
			data:      nonce,
			Command:   CommandInit,
		}

		resp := Do(handleInit(&tx, nil, staticRand))(t)
		cid := resp[8:12]

		Is(resp[:8], nonce, t)
		Is(cid, staticChan[:], t)

		Is(2, resp[12], t)
		Is(6, resp[13], t)
		Is(7, resp[14], t)
		Is(42, resp[15], t)
		Is(0x04|0x08, resp[16], t)

		Is(17, len(resp), t)
	})

	t.Run("nonexisting channel", func(t *testing.T) {
		nonce := bytes.Repeat([]byte{0x42}, 8)
		tx := Transaction{
			channelID: channelID{0x01, 0x01, 0x01, 0x01},
			data:      nonce,
			Command:   CommandInit,
		}

		resp := Do(handleInit(&tx, &tmap.Map[channelID, *Transaction]{}, staticRand))(t)

		Is(ErrInvalidChannel, resp[7], t)
	})

	t.Run("existing channel", func(t *testing.T) {
		txs := tmap.New[channelID, *Transaction]()
		ch := channelID{0x01, 0x01, 0x01, 0x01}
		txs.Store(ch, &Transaction{
			channelID: ch,
			data:      []byte{1},
		})

		nonce := bytes.Repeat([]byte{0x42}, 8)

		tx := Transaction{
			channelID: ch,
			data:      nonce,
		}

		resp := Do(handleInit(&tx, txs, staticRand))(t)
		cid := resp[8:12]

		Is(resp[:8], nonce, t)
		Is(cid, ch[:], t)

		Is(2, resp[12], t)
		Is(6, resp[13], t)
		Is(7, resp[14], t)
		Is(42, resp[15], t)
		Is(0x04|0x08, resp[16], t)

		Is(17, len(resp), t)

		et, ok := txs.Load(ch)
		Be(ok, t)

		Is(0, len(et.data), t)
	})
}
