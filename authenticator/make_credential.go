package authenticator

import (
	"bytes"
	"encoding/hex"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/ctaphid"
	"github.com/veraison/go-cose"
)

type relyingParty struct {
	ID   string `cbor:"id"`
	Name string `cbor:"name"`
}

type userEntity struct {
	ID          []byte `cbor:"id"`
	DisplayName string `cbor:"displayName"`
	Name        string `cbor:"name"`
}

type PubKeyCredParam struct {
	Algorithm cose.Algorithm `cbor:"alg"`
	Key       cose.KeyType   `cbor:"key"`
}

type credentialRequest struct {
	ClientDataHash   cbor.ByteString   `cbor:"1,keyasint"`
	RelyingParty     relyingParty      `cbor:"2,keyasint"`
	User             userEntity        `cbor:"3,keyasint"`
	PubKeyCredParams []PubKeyCredParam `cbor:"4,keyasint"`
	Options          map[string]bool   `cbor:"7,keyasint"`
}

func (a *Authenticator) makeCredential(data []byte) (ret []byte, err error) {
	a.l.Debugw("make credential request hex", "data", hex.EncodeToString(data))
	dec := cbor.NewDecoder(bytes.NewReader(data))

	var cr credentialRequest
	if err := dec.Decode(&cr); err != nil {
		return nil, ctaphid.Error{Err: err, Byte: ctaphid.ErrInvalidPar}
	}

	a.l.Debugw("make credential request", "request", cr)

	if !cr.Options["up"] {
		a.l.Debugw("relying party sent request with no user presence check enabled")
		return nil, ctaphid.Error{Byte: ctaphid.ErrInvalidOption}
	}

	return nil, ctaphid.Error{Err: nil, Byte: ctaphid.ErrInvalidCmd}
}
