package authenticator

import (
	"bytes"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/ctaphid"
)

type credentialRequest struct {
	ClientDataHash   cbor.ByteString   `cbor:"1,keyasint"`
	RelyingParty     map[string]string `cbor:"2,keyasint"`
	User             map[string]any    `cbor:"3,keyasint"`
	PubKeyCredParams []map[string]any  `cbor:"4,keyasint"`
	Options          []map[string]bool `cbor:"7,keyasint"`
}

func (a *Authenticator) makeCredential(data []byte) (ret []byte, err error) {
	dec := cbor.NewDecoder(bytes.NewReader(data))

	var cr credentialRequest
	if err := dec.Decode(&cr); err != nil {
		a.l.Error(err)
		return nil, ctaphid.Error{Err: err, Byte: ctaphid.ErrInvalidPar}
	}

	a.l.Debugw("make credential request", "request", cr)

	return nil, ctaphid.Error{Err: nil, Byte: ctaphid.ErrInvalidCmd}
}
