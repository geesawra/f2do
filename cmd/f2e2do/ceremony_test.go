package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"testing"
)

func TestMakeClientData(t *testing.T) {
	data, digest, err := makeClientData("webauthn.create", "challenge", "https://example.com")
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Type != "webauthn.create" || got.Challenge != "challenge" || got.Origin != "https://example.com" {
		t.Fatalf("client data = %+v", got)
	}
	if digest != sha256.Sum256(data) {
		t.Fatal("client data hash mismatch")
	}
}

func TestCredentialIDFromAuthData(t *testing.T) {
	credentialID := bytes.Repeat([]byte{0x33}, 16)
	authData := make([]byte, 32+1+4+16+2+len(credentialID))
	authData[32] = 0x40
	binary.BigEndian.PutUint16(authData[53:55], uint16(len(credentialID)))
	copy(authData[55:], credentialID)

	got, err := credentialIDFromAuthData(authData)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, credentialID) {
		t.Fatalf("credential ID = %x, want %x", got, credentialID)
	}

	authData[32] = 0
	if _, err := credentialIDFromAuthData(authData); err == nil {
		t.Fatal("credential data without AT flag was accepted")
	}
}

func TestValidateAuthenticatorInfo(t *testing.T) {
	valid := authenticatorInfo{
		Versions:           []string{"FIDO_2_1"},
		AAGUID:             bytes.Repeat([]byte{0x01}, 16),
		Options:            map[string]bool{"rk": true, "pinUvAuthToken": true},
		PinUvAuthProtocols: []uint8{pinProtocol2},
		Transports:         []string{"usb"},
		MinPINLength:       4,
	}
	if err := validateAuthenticatorInfo(valid); err != nil {
		t.Fatal(err)
	}

	cases := []authenticatorInfo{
		{Options: map[string]bool{"rk": true}, PinUvAuthProtocols: []uint8{pinProtocol2}},
		{Versions: []string{"FIDO_2_1"}, PinUvAuthProtocols: []uint8{pinProtocol2}},
		{Versions: []string{"FIDO_2_1"}, Options: map[string]bool{"rk": true}},
		{Versions: []string{"FIDO_2_0", "FIDO_2_1"}, AAGUID: bytes.Repeat([]byte{1}, 16), Options: map[string]bool{"rk": true}, PinUvAuthProtocols: []uint8{pinProtocol2}, Transports: []string{"usb"}},
		{Versions: []string{"FIDO_2_1"}, AAGUID: bytes.Repeat([]byte{1}, 16), Options: map[string]bool{"rk": true, "credMgmt": true}, PinUvAuthProtocols: []uint8{pinProtocol2}, Transports: []string{"usb"}},
	}
	for i, info := range cases {
		if err := validateAuthenticatorInfo(info); err == nil {
			t.Fatalf("case %d was accepted", i)
		}
	}
}

func TestDecodeCBORRejectsTrailingAndDuplicateData(t *testing.T) {
	var value map[uint64]uint64
	if err := decodeCBOR([]byte{0xa1, 0x01, 0x01, 0x00}, &value); err == nil {
		t.Fatal("trailing CBOR item was accepted")
	}
	if err := decodeCBOR([]byte{0xa2, 0x01, 0x01, 0x01, 0x02}, &value); err == nil {
		t.Fatal("duplicate CBOR map key was accepted")
	}

	if err := decodeCBOR([]byte{0xa1, 0x01, 0x01}, &value); err != nil {
		t.Fatal(err)
	}
}
