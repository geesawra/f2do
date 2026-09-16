package safe

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"strings"
	"testing"
)

func TestArmoryRecordRoundTrip(t *testing.T) {
	state := newArmoryPersistentState()
	state.pinSet = true
	copy(state.pinHash[:], bytes.Repeat([]byte{0x42}, PINHashSize))
	state.credentials[0] = armoryCredentialRecord{
		used:            true,
		id:              [credentialIDSize]byte{1, 2, 3},
		rpID:            "example.com",
		userID:          []byte("user"),
		userName:        "alice",
		userDisplayName: "Alice",
		counter:         7,
	}

	encoded, err := encodeArmoryRecord(state)
	if err != nil {
		t.Fatalf("encodeArmoryRecord() error = %v", err)
	}
	decoded, err := decodeArmoryRecord(encoded)
	if err != nil {
		t.Fatalf("decodeArmoryRecord() error = %v", err)
	}
	if decoded.pinSet != state.pinSet ||
		decoded.pinHash != state.pinHash ||
		decoded.retries != state.retries ||
		decoded.credentials[0].rpID != state.credentials[0].rpID ||
		!bytes.Equal(decoded.credentials[0].userID, state.credentials[0].userID) ||
		decoded.credentials[0].counter != state.credentials[0].counter {
		t.Fatalf("decoded state does not match original: %#v", decoded)
	}
}

func TestArmoryRecordRejectsCorruption(t *testing.T) {
	encoded, err := encodeArmoryRecord(newArmoryPersistentState())
	if err != nil {
		t.Fatalf("encodeArmoryRecord() error = %v", err)
	}
	encoded[armoryRecordHeaderSize] ^= 1
	if _, err := decodeArmoryRecord(encoded); err == nil {
		t.Fatal("decodeArmoryRecord() accepted a corrupt payload")
	}
}

func TestArmoryRecordRecognizesMissingState(t *testing.T) {
	if _, err := decodeArmoryRecord(make([]byte, armoryRecordSize)); err != errArmoryRecordMissing {
		t.Fatalf("decodeArmoryRecord() error = %v, want %v", err, errArmoryRecordMissing)
	}
}

func TestArmoryRecordFitsMaximumState(t *testing.T) {
	state := newArmoryPersistentState()
	state.pinSet = true
	copy(state.pinHash[:], bytes.Repeat([]byte{0x42}, PINHashSize))
	for i := range state.credentials {
		var id [credentialIDSize]byte
		id[0] = byte(i + 1)
		state.credentials[i] = armoryCredentialRecord{
			used:            true,
			id:              id,
			rpID:            string(rune('a'+i)) + strings.Repeat("r", armoryMaxRPID-1),
			userID:          bytes.Repeat([]byte{byte(i + 1)}, armoryMaxUserID),
			userName:        strings.Repeat("n", armoryMaxUserName),
			userDisplayName: strings.Repeat("d", armoryMaxDisplayName),
			counter:         ^uint32(0),
		}
	}

	encoded, err := encodeArmoryRecord(state)
	if err != nil {
		t.Fatalf("encodeArmoryRecord() error = %v", err)
	}
	if _, err := decodeArmoryRecord(encoded); err != nil {
		t.Fatalf("decodeArmoryRecord() error = %v", err)
	}
}

func TestArmoryDerivationIsDeterministicAndDomainSeparated(t *testing.T) {
	seed := bytes.Repeat([]byte{0xa5}, 32)
	firstID := bytes.Repeat([]byte{1}, credentialIDSize)
	secondID := bytes.Repeat([]byte{2}, credentialIDSize)

	first, err := deriveArmoryPrivateKey(seed, firstID)
	if err != nil {
		t.Fatalf("deriveArmoryPrivateKey() error = %v", err)
	}
	repeat, err := deriveArmoryPrivateKey(seed, firstID)
	if err != nil {
		t.Fatalf("deriveArmoryPrivateKey() repeat error = %v", err)
	}
	other, err := deriveArmoryPrivateKey(seed, secondID)
	if err != nil {
		t.Fatalf("deriveArmoryPrivateKey() other error = %v", err)
	}
	firstPublic, err := first.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("encode first public key: %v", err)
	}
	repeatPublic, err := repeat.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("encode repeated public key: %v", err)
	}
	otherPublic, err := other.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("encode other public key: %v", err)
	}
	if !bytes.Equal(firstPublic, repeatPublic) {
		t.Fatal("derivation was not deterministic")
	}
	if bytes.Equal(firstPublic, otherPublic) {
		t.Fatal("credential IDs were not domain separated")
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), firstPublic); err != nil {
		t.Fatalf("derived public key is invalid: %v", err)
	}
}
