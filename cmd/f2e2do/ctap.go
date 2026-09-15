package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/authenticator"
)

const (
	ctapOK = 0x00
)

// ctapClient adds CTAP2 command encoding and status handling to a HID client.
type ctapClient struct {
	hid *hidClient
}

// ctapStatusError reports an error from the CTAP message layer. It is kept
// distinct from CTAPHID framing errors so the testbed can identify failures at
// the correct layer.
type ctapStatusError struct {
	status byte
}

func (e ctapStatusError) Error() string {
	return fmt.Sprintf("CTAP status 0x%02x", e.status)
}

type authenticatorInfo struct {
	Versions           []string                       `cbor:"1,keyasint"`
	Extensions         []string                       `cbor:"2,keyasint"`
	AAGUID             []byte                         `cbor:"3,keyasint"`
	Options            map[string]bool                `cbor:"4,keyasint"`
	MaxMsgSize         uint64                         `cbor:"5,keyasint"`
	PinUvAuthProtocols []uint8                        `cbor:"6,keyasint"`
	Transports         []string                       `cbor:"9,keyasint"`
	Algorithms         []publicKeyCredentialParameter `cbor:"10,keyasint"`
	MinPINLength       uint8                          `cbor:"13,keyasint"`
}

type userEntity struct {
	ID          []byte `cbor:"id"`
	Name        string `cbor:"name"`
	DisplayName string `cbor:"displayName"`
}

type publicKeyCredentialParameter struct {
	Type string `cbor:"type"`
	Alg  int32  `cbor:"alg"`
}

type credentialDescriptor struct {
	Type       string   `cbor:"type"`
	ID         []byte   `cbor:"id"`
	Transports []string `cbor:"transports,omitempty"`
}

type makeCredentialResponse struct {
	Format   string         `cbor:"1,keyasint"`
	AuthData []byte         `cbor:"2,keyasint"`
	AttStmt  map[string]any `cbor:"3,keyasint"`
}

type getAssertionResponse struct {
	Credential          credentialDescriptor `cbor:"1,keyasint"`
	AuthData            []byte               `cbor:"2,keyasint"`
	Signature           []byte               `cbor:"3,keyasint"`
	User                userEntity           `cbor:"4,keyasint"`
	NumberOfCredentials *uint64              `cbor:"5,keyasint"`
}

type creationOptions struct {
	RP struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"rp"`
	User struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
	} `json:"user"`
	Challenge        string `json:"challenge"`
	PubKeyCredParams []struct {
		Type string `json:"type"`
		Alg  int32  `json:"alg"`
	} `json:"pubKeyCredParams"`
	ExcludeCredentials []struct {
		Type       string   `json:"type"`
		ID         string   `json:"id"`
		Transports []string `json:"transports"`
	} `json:"excludeCredentials"`
}

type requestOptions struct {
	Challenge string `json:"challenge"`
	RPID      string `json:"rpId"`
}

func (c *ctapClient) command(command byte, request any, response any) error {
	var encodedRequest []byte
	if request != nil {
		var err error
		encodedRequest, err = encodeCBOR(request)
		if err != nil {
			return fmt.Errorf("encode CTAP 0x%02x request: %w", command, err)
		}
	}

	payload, err := c.hid.cbor(command, encodedRequest)
	if err != nil {
		return err
	}
	if len(payload) == 0 {
		return errors.New("empty CTAP response")
	}
	if payload[0] != ctapOK {
		return ctapStatusError{status: payload[0]}
	}
	if response == nil || len(payload) == 1 {
		return nil
	}

	if err := decodeCBOR(payload[1:], response); err != nil {
		return fmt.Errorf("decode CTAP 0x%02x response: %w", command, err)
	}
	return nil
}

func encodeCBOR(value any) ([]byte, error) {
	mode, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		return nil, fmt.Errorf("create CTAP2 CBOR encoder: %w", err)
	}
	return mode.Marshal(value)
}

func decodeCBOR(data []byte, value any) error {
	mode, err := cbor.DecOptions{
		DupMapKey:   cbor.DupMapKeyEnforcedAPF,
		IndefLength: cbor.IndefLengthForbidden,
		TagsMd:      cbor.TagsForbidden,
	}.DecMode()
	if err != nil {
		return fmt.Errorf("create strict CTAP2 CBOR decoder: %w", err)
	}
	decoder := mode.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing CBOR data")
		}
		return fmt.Errorf("decode trailing CBOR data: %w", err)
	}
	return nil
}

func (c *ctapClient) getInfo() (authenticatorInfo, error) {
	var info authenticatorInfo
	if err := c.command(byte(authenticator.CommandGetInfo), nil, &info); err != nil {
		return authenticatorInfo{}, fmt.Errorf("authenticatorGetInfo: %w", err)
	}
	return info, nil
}

func parseCreationOptions(optionsJSON []byte) (creationOptions, error) {
	var options creationOptions
	if err := json.Unmarshal(optionsJSON, &options); err != nil {
		return creationOptions{}, fmt.Errorf("decode registration options: %w", err)
	}
	if options.RP.ID == "" || options.User.ID == "" || options.Challenge == "" {
		return creationOptions{}, errors.New("registration options omit RP, user, or challenge")
	}
	if len(options.PubKeyCredParams) == 0 {
		return creationOptions{}, errors.New("registration options contain no algorithms")
	}
	return options, nil
}

func parseRequestOptions(optionsJSON []byte) (requestOptions, error) {
	var options requestOptions
	if err := json.Unmarshal(optionsJSON, &options); err != nil {
		return requestOptions{}, fmt.Errorf("decode login options: %w", err)
	}
	if options.RPID == "" || options.Challenge == "" {
		return requestOptions{}, errors.New("login options omit RP ID or challenge")
	}
	return options, nil
}

func decodeBase64URL(value string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("decode base64url value: %w", err)
	}
	return decoded, nil
}

func encodeBase64URL(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}
