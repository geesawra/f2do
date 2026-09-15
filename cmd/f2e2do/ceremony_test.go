package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"filippo.io/passkey"
	"github.com/geesawra/f2do/authenticator"
	"github.com/geesawra/f2do/ctaphid"
	"github.com/geesawra/f2do/safe"
)

type credentialPublicKey struct {
	KTY uint8  `cbor:"1,keyasint"`
	Alg int32  `cbor:"3,keyasint"`
	Crv uint8  `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

// TestCeremonyProgressionThroughCTAPHID is the cumulative vertical slice for
// f2e2do. Extend this same stateful ceremony with later CTAP steps as those
// commands are implemented.
func TestCeremonyProgressionThroughCTAPHID(t *testing.T) {
	store := safe.NewMemory()
	a, err := authenticator.New(store, nil, authenticator.WithUserPresence(authenticator.TimedUserPresence{}))
	if err != nil {
		t.Fatal(err)
	}
	arbitrator, err := ctaphid.NewArbitrator(a.Process)
	if err != nil {
		t.Fatal(err)
	}
	hid, err := newHIDClient(&authenticatorHIDLoopback{arbitrator: arbitrator})
	if err != nil {
		t.Fatal(err)
	}
	ctap := &ctapClient{hid: hid}
	rp, err := passkey.NewRelyingParty(&passkey.Options{
		RPID:   "example.com",
		Origin: "https://example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	runner := &ceremonyRunner{
		ctap:     ctap,
		pinAuth:  newPINClient(ctap),
		rp:       rp,
		pinValue: "1234",
		rpID:     "example.com",
		origin:   "https://example.com",
		user:     passkey.User{ID: "f2e2do-user", Name: "f2e2do@example.com"},
	}

	for round := 1; round <= 2; round++ {
		t.Run(fmt.Sprintf("round %d", round), func(t *testing.T) {
			passkeyRecord, err := runner.runRegistration()
			if err != nil {
				t.Fatal(err)
			}
			if passkeyRecord == "" {
				t.Fatal("relying party returned an empty passkey record")
			}
			pinState, err := store.PINState()
			if err != nil {
				t.Fatal(err)
			}
			if !pinState.Set || pinState.Retries != safe.DefaultPINRetries {
				t.Fatalf("PIN state after registration = %+v", pinState)
			}
			uv, err := passkey.UserVerificationAvailable(passkeyRecord)
			if err != nil {
				t.Fatal(err)
			}
			if !uv {
				t.Fatal("verified passkey record does not advertise user verification")
			}

			stored, err := store.FindDiscoverableCredential("example.com")
			if err != nil {
				t.Fatal(err)
			}
			if stored.RPID != "example.com" || string(stored.UserID) != "f2e2do-user" ||
				stored.UserName != "f2e2do@example.com" || stored.UserDisplayName != "f2e2do@example.com" {
				t.Fatalf("stored credential metadata = %+v", stored)
			}

			authData := authenticatorDataFromPasskeyRecord(t, passkeyRecord)
			rpIDHash := sha256.Sum256([]byte("example.com"))
			if !bytes.Equal(authData[:32], rpIDHash[:]) {
				t.Fatalf("registration RP ID hash = %x, want %x", authData[:32], rpIDHash)
			}
			if authData[32] != 0x45 {
				t.Fatalf("registration flags = 0x%02x, want UP|UV|AT", authData[32])
			}
			if counter := binary.BigEndian.Uint32(authData[33:37]); counter != 0 {
				t.Fatalf("registration signature counter = %d, want 0", counter)
			}
			credentialID, err := credentialIDFromAuthData(authData)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(credentialID, stored.ID) {
				t.Fatalf("passkey credential ID = %x, stored ID = %x", credentialID, stored.ID)
			}
			credentialEnd := 32 + 1 + 4 + 16 + 2 + len(credentialID)
			var key credentialPublicKey
			if err := decodeCBOR(authData[credentialEnd:], &key); err != nil {
				t.Fatalf("decode registration COSE key: %v", err)
			}
			encodedPublicKey, err := stored.PublicKey.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			if len(encodedPublicKey) != 65 || encodedPublicKey[0] != 0x04 {
				t.Fatalf("stored public key encoding = %x", encodedPublicKey)
			}
			wantX := encodedPublicKey[1:33]
			wantY := encodedPublicKey[33:]
			if key.KTY != 2 || key.Alg != -7 || key.Crv != 1 || !bytes.Equal(key.X, wantX) || !bytes.Equal(key.Y, wantY) {
				t.Fatalf("registration COSE key = %+v, stored key = (%x, %x)", key, wantX, wantY)
			}

			// MakeCredential consumes the protocol-two token permissions after user
			// presence, so the login half of the ceremony starts with a fresh token.
			if _, err := runner.pinAuth.tokenForPIN(runner.pinValue, runner.rpID); err != nil {
				t.Fatalf("refresh PIN/UV token: %v", err)
			}
			loginRequest, loginOptionsJSON, err := runner.rp.NewLogin()
			if err != nil {
				t.Fatal(err)
			}
			loginOptions, err := parseRequestOptions(loginOptionsJSON)
			if err != nil {
				t.Fatal(err)
			}
			loginCredential, err := runner.login(loginOptions)
			if err != nil {
				t.Fatal(err)
			}
			loginResponse, err := passkey.ParseResponse(loginCredential)
			if err != nil {
				t.Fatal(err)
			}
			result, err := runner.rp.Login(loginResponse, loginRequest, []string{passkeyRecord})
			if err != nil {
				t.Fatalf("verify login: %v", err)
			}
			if result.Matched != 0 || !result.UserVerified {
				t.Fatalf("login result = %+v, want matched credential 0 with user verification", result)
			}

			if err := ctap.command(byte(authenticator.CommandReset), nil, nil); err != nil {
				t.Fatalf("reset authenticator: %v", err)
			}
			pinState, err = store.PINState()
			if err != nil {
				t.Fatal(err)
			}
			if pinState.Set || pinState.Retries != safe.DefaultPINRetries {
				t.Fatalf("PIN state after reset = %+v", pinState)
			}
			if _, err := store.FindCredential(stored.ID); !errors.Is(err, safe.ErrCredentialNotFound) {
				t.Fatalf("credential after reset error = %v, want ErrCredentialNotFound", err)
			}
			info, err := ctap.getInfo()
			if err != nil {
				t.Fatalf("GetInfo after reset: %v", err)
			}
			if info.Options["clientPin"] {
				t.Fatal("GetInfo reports a PIN after reset")
			}
		})
	}
}

func authenticatorDataFromPasskeyRecord(t *testing.T, record string) []byte {
	t.Helper()
	separator := strings.LastIndexByte(record, '$')
	if separator < 0 || separator == len(record)-1 {
		t.Fatalf("invalid passkey record %q", record)
	}
	authData, err := base64.RawStdEncoding.DecodeString(record[separator+1:])
	if err != nil {
		t.Fatalf("decode passkey record authenticator data: %v", err)
	}
	return authData
}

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
		Algorithms:         []publicKeyCredentialParameter{{Type: "public-key", Alg: -7}},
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
		{Versions: []string{"FIDO_2_1"}, AAGUID: bytes.Repeat([]byte{1}, 16), Options: map[string]bool{"rk": true, "pinUvAuthToken": true}, PinUvAuthProtocols: []uint8{pinProtocol2}, Transports: []string{"usb"}, MinPINLength: 4},
		{Versions: []string{"FIDO_2_1"}, AAGUID: bytes.Repeat([]byte{1}, 16), Options: map[string]bool{"rk": true, "pinUvAuthToken": true}, PinUvAuthProtocols: []uint8{pinProtocol2}, Transports: []string{"usb"}, Algorithms: []publicKeyCredentialParameter{{Type: "public-key", Alg: -257}}, MinPINLength: 4},
		{Versions: []string{"FIDO_2_1"}, AAGUID: bytes.Repeat([]byte{1}, 16), Options: map[string]bool{"rk": true, "pinUvAuthToken": true}, PinUvAuthProtocols: []uint8{pinProtocol2}, Transports: []string{"usb"}, Algorithms: []publicKeyCredentialParameter{{Type: "public-key", Alg: -7}, {Type: "public-key", Alg: -257}}, MinPINLength: 4},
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
