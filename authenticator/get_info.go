package authenticator

import (
	"bytes"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

var (
	aaguid   = cbor.ByteString(string([]byte{0x60, 0x44, 0x10, 0x5d, 0x01, 0x13, 0x4d, 0xeb, 0x97, 0x02, 0x8e, 0x8f, 0xe4, 0x1e, 0xf9, 0xe0}))
	versions = []string{"FIDO_2_1"}
)

type getInfoResp struct {
	Versions           []string        `cbor:"1,keyasint"`
	AAGUID             cbor.ByteString `cbor:"3,keyasint"`
	Options            map[string]bool `cbor:"4,keyasint"`
	PinUvAuthProtocols []uint8         `cbor:"5,keyasint"`
	Transports         []string        `cbor:"9,keyasint"`
	Extensions         []string        `cbor:"2,keyasint,omitempty"`
}

func getInfo() ([]byte, error) {
	em, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(fmt.Errorf("ctap2 cbor encoder creation: %w", err))
	}

	var ret bytes.Buffer

	enc := em.NewEncoder(&ret)

	if err := enc.Encode(getInfoResp{
		Versions: versions,
		AAGUID:   aaguid,
		Options: map[string]bool{
			"rk": true,
			// PIN state is not implemented by this authenticator yet.  Keep
			// the option accurate instead of advertising a usable PIN flow.
			"clientPin": false,
		},
		PinUvAuthProtocols: []uint8{2},
		Transports:         []string{"usb"},
		Extensions:         nil,
	}); err != nil {
		return nil, fmt.Errorf("encode getInfoResp: %w", err)
	}

	return ret.Bytes(), nil
}
