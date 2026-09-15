package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"io"
	"reflect"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/authenticator"
	"github.com/geesawra/f2do/ctaphid"
	"github.com/geesawra/f2do/safe"
)

func TestPINClientAgainstAuthenticatorThroughCTAPHID(t *testing.T) {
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
	pin := newPINClient(ctap)

	before, err := ctap.getInfo()
	if err != nil {
		t.Fatal(err)
	}
	if before.Options["clientPin"] {
		t.Fatal("GetInfo reported a configured PIN before setPIN")
	}
	if !before.Options["pinUvAuthToken"] || before.MinPINLength != 4 {
		t.Fatalf("GetInfo PIN capabilities = %+v", before)
	}
	retries, err := pin.getRetries()
	if err != nil {
		t.Fatal(err)
	}
	if retries != safe.DefaultPINRetries {
		t.Fatalf("PIN retries = %d, want %d", retries, safe.DefaultPINRetries)
	}

	if err := pin.setPIN("1234"); err != nil {
		t.Fatal(err)
	}
	after, err := ctap.getInfo()
	if err != nil {
		t.Fatal(err)
	}
	if !after.Options["clientPin"] {
		t.Fatal("GetInfo did not report the configured PIN")
	}

	token, err := pin.tokenForPIN("1234", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != sha256.Size {
		t.Fatalf("PIN/UV token length = %d, want %d", len(token), sha256.Size)
	}
	clientDataHash := sha256.Sum256([]byte("f2e2do ClientPIN integration"))
	pinUvAuthParam, err := pin.authenticateClientDataHash(clientDataHash[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AuthorizePINToken(clientDataHash[:], pinUvAuthParam, safe.PermissionMakeCredential, "example.com", false); err != nil {
		t.Fatalf("authorize f2e2do token: %v", err)
	}
	if err := store.AuthorizePINToken(clientDataHash[:], pinUvAuthParam, safe.PermissionMakeCredential, "other.example", false); !errors.Is(err, safe.ErrTokenRPBinding) {
		t.Fatalf("authorize token for another RP: %v, want ErrTokenRPBinding", err)
	}
}

type authenticatorHIDLoopback struct {
	arbitrator *ctaphid.Arbitrator
	responses  bytes.Buffer
}

func (l *authenticatorHIDLoopback) Write(packet []byte) (int, error) {
	responses, err := l.arbitrator.Process(append([]byte(nil), packet...))
	if err != nil {
		return 0, err
	}
	for _, response := range responses {
		if _, err := l.responses.Write(response); err != nil {
			return 0, err
		}
	}
	return len(packet), nil
}

func (l *authenticatorHIDLoopback) Read(p []byte) (int, error) {
	if l.responses.Len() == 0 {
		return 0, io.EOF
	}
	return l.responses.Read(p)
}

func TestPINClientEncryptionRoundTrip(t *testing.T) {
	client := &pinClient{shared: bytes.Repeat([]byte{0x42}, 64)}
	plaintext := bytes.Repeat([]byte{0x17}, 32)

	ciphertext, err := client.encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if len(ciphertext) != 16+len(plaintext) {
		t.Fatalf("ciphertext length = %d, want %d", len(ciphertext), 16+len(plaintext))
	}
	decrypted, err := client.decrypt(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted value = %x, want %x", decrypted, plaintext)
	}
}

func TestPINClientAuthentication(t *testing.T) {
	client := &pinClient{
		shared: bytes.Repeat([]byte{0x11}, 64),
		token:  bytes.Repeat([]byte{0x22}, 32),
	}
	message := []byte("client data hash")

	got := client.authenticate(message)
	h := hmac.New(sha256.New, bytes.Repeat([]byte{0x11}, 32))
	_, _ = h.Write(message)
	if !hmac.Equal(got, h.Sum(nil)) {
		t.Fatal("PIN shared-secret authentication mismatch")
	}

	got = client.authenticateWithToken(message)
	h = hmac.New(sha256.New, bytes.Repeat([]byte{0x22}, 32))
	_, _ = h.Write(message)
	if !hmac.Equal(got, h.Sum(nil)) {
		t.Fatal("PIN token authentication mismatch")
	}
}

func TestClientPINRequestWireKeys(t *testing.T) {
	setPINBytes, err := encodeCBOR(setPINRequest{
		Protocol:       pinProtocol2,
		Command:        clientPINSetPIN,
		PlatformKey:    map[int]any{1: 2},
		PinUvAuthParam: []byte{0x04},
		NewPinEnc:      []byte{0x05},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertCBORKeys(t, setPINBytes, []uint64{1, 2, 3, 4, 5})

	tokenBytes, err := encodeCBOR(getPINTokenRequest{
		Protocol:      pinProtocol2,
		Command:       clientPINGETokenWithPIN,
		PlatformKey:   map[int]any{1: 2},
		PinHashEnc:    []byte{0x06},
		Permissions:   permissionMakeCredential | permissionGetAssertion,
		PermissionsRP: "example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	assertCBORKeys(t, tokenBytes, []uint64{1, 2, 3, 6, 9, 10})

	var raw map[uint64]cbor.RawMessage
	if err := cbor.Unmarshal(setPINBytes, &raw); err != nil {
		t.Fatal(err)
	}
	var pinAuth []byte
	if err := cbor.Unmarshal(raw[4], &pinAuth); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pinAuth, []byte{0x04}) {
		t.Fatalf("setPIN pinUvAuthParam = %x", pinAuth)
	}
	if _, ok := raw[6]; ok {
		t.Fatal("setPIN emitted pinUvAuthParam under key 6")
	}

	raw = nil
	if err := cbor.Unmarshal(tokenBytes, &raw); err != nil {
		t.Fatal(err)
	}
	var pinHash []byte
	if err := cbor.Unmarshal(raw[6], &pinHash); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pinHash, []byte{0x06}) {
		t.Fatalf("token pinHashEnc = %x", pinHash)
	}
	if _, ok := raw[4]; ok {
		t.Fatal("token request emitted pinHashEnc under key 4")
	}
}

func TestClientPINKeyAgreementResponseEnvelope(t *testing.T) {
	encoded, err := encodeCBOR(map[int]any{
		1: map[int]any{
			1:  2,
			3:  -25,
			-1: 1,
			-2: bytes.Repeat([]byte{0x11}, 32),
			-3: bytes.Repeat([]byte{0x22}, 32),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var response getKeyAgreementResponse
	if err := decodeCBOR(encoded, &response); err != nil {
		t.Fatal(err)
	}
	if response.Key.KTY != 2 || response.Key.Alg != -25 || response.Key.Crv != 1 || len(response.Key.X) != 32 || len(response.Key.Y) != 32 {
		t.Fatalf("decoded agreement response = %+v", response.Key)
	}
}

func assertCBORKeys(t *testing.T, encoded []byte, want []uint64) {
	t.Helper()
	var raw map[uint64]cbor.RawMessage
	if err := cbor.Unmarshal(encoded, &raw); err != nil {
		t.Fatal(err)
	}
	got := make([]uint64, 0, len(raw))
	for key := range raw {
		got = append(got, key)
	}
	// The canonical encoder orders keys, but compare as sets so this test
	// checks the protocol map rather than an implementation detail.
	slices.Sort(got)
	slices.Sort(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CBOR keys = %v, want %v", got, want)
	}
}

func TestPINClientRejectsInvalidPINShapes(t *testing.T) {
	client := &pinClient{}
	for _, pin := range []string{"abc", "a\x00bcd", "\xff\xff\xff\xff"} {
		if err := client.setPIN(pin); err == nil {
			t.Fatalf("PIN %q was accepted", pin)
		}
	}
}
