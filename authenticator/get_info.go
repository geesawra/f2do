package authenticator

import (
	"bytes"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

var (
	aaguid   = cbor.ByteString("6044105d-0113-4deb-9702-8e8fe41ef9e0")
	versions = []string{"FIDO_2_0", "FIDO_2_1"}
)

type getInfoResp struct {
	Versions   []string        `cbor:"1,keyasint"`
	AAGUID     cbor.ByteString `cbor:"3,keyasint"`
	Transports []string        `cbor:"9,keyasint"`
	Options    map[string]bool `cbor:"4,keyasint"`
	Extensions []string        `cbor:"2,keyasint"`
}

func getInfo() ([]byte, error) {
	em, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(fmt.Errorf("ctap2 cbor encoder creation: %w", err))
	}

	var ret bytes.Buffer

	enc := em.NewEncoder(&ret)

	if err := enc.Encode(getInfoResp{
		Versions:   versions,
		AAGUID:     aaguid,
		Transports: []string{"usb"},
		Extensions: []string{"hmac-secret"},
		Options: map[string]bool{
			"rk":        true,
			"clientPin": false, // should return true if pin is set!
			"credMgmt":  true,
		},
	}); err != nil {
		return nil, fmt.Errorf("encode getInfoResp: %w", err)
	}

	return ret.Bytes(), nil
}
