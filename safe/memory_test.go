package safe

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestMemoryPINStateAndInputOwnership(t *testing.T) {
	m := NewMemory()
	status, err := m.PINState()
	if err != nil {
		t.Fatal(err)
	}
	if status.Set || status.Retries != DefaultPINRetries {
		t.Fatalf("initial PIN status = %+v", status)
	}

	pin := []byte("1234")
	if err := m.SetPIN(pin); err != nil {
		t.Fatal(err)
	}
	for i := range pin {
		pin[i] = 'x'
	}
	if err := m.VerifyPIN([]byte("1234")); err != nil {
		t.Fatalf("stored PIN was aliased to input: %v", err)
	}

	status, err = m.PINState()
	if err != nil {
		t.Fatal(err)
	}
	if !status.Set || status.Retries != DefaultPINRetries {
		t.Fatalf("configured PIN status = %+v", status)
	}
	if !errors.Is(m.SetPIN([]byte("5678")), ErrPINSet) {
		t.Fatal("second PIN was accepted")
	}
}

func TestMemoryPINRetriesAndReset(t *testing.T) {
	m := NewMemory()
	if err := m.SetPIN([]byte("1234")); err != nil {
		t.Fatal(err)
	}

	for want := DefaultPINRetries - 1; want > 0; want-- {
		if !errors.Is(m.VerifyPIN([]byte("bad")), ErrWrongPIN) {
			t.Fatal("wrong PIN did not return ErrWrongPIN")
		}
		status, err := m.PINState()
		if err != nil {
			t.Fatal(err)
		}
		if status.Retries != want {
			t.Fatalf("retries = %d, want %d", status.Retries, want)
		}
	}
	if !errors.Is(m.VerifyPIN([]byte("bad")), ErrWrongPIN) {
		t.Fatal("last wrong PIN did not return ErrWrongPIN")
	}
	if !errors.Is(m.VerifyPIN([]byte("1234")), ErrPINBlocked) {
		t.Fatal("blocked PIN was accepted")
	}

	if err := m.Reset(); err != nil {
		t.Fatal(err)
	}
	status, err := m.PINState()
	if err != nil {
		t.Fatal(err)
	}
	if status.Set || status.Retries != DefaultPINRetries {
		t.Fatalf("reset PIN status = %+v", status)
	}
}

func TestMemoryPINTokenPermissionsBindingAndExpiry(t *testing.T) {
	m := NewMemory()
	if err := m.SetPIN([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }

	token, err := m.IssuePINToken(PermissionMakeCredential, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ValidatePINToken(token, PermissionMakeCredential, "example.com"); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(m.ValidatePINToken(token, PermissionGetAssertion, "example.com"), ErrTokenPermission) {
		t.Fatal("token was accepted for an unauthorized permission")
	}
	if !errors.Is(m.ValidatePINToken(token, PermissionMakeCredential, "other.example"), ErrTokenRPBinding) {
		t.Fatal("token was accepted for another RP")
	}

	now = now.Add(tokenLifetime)
	if !errors.Is(m.ValidatePINToken(token, PermissionMakeCredential, "example.com"), ErrTokenExpired) {
		t.Fatal("expired token was accepted")
	}

	now = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	token, err = m.IssuePINToken(PermissionMakeCredential, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Reset(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(m.ValidatePINToken(token, PermissionMakeCredential, "example.com"), ErrTokenInvalid) {
		t.Fatal("token survived reset")
	}
}

func TestMemoryCredentialSigningAndIsolation(t *testing.T) {
	m := NewMemory()
	params := CredentialParams{
		RPID:            "example.com",
		UserID:          []byte("user-id"),
		UserName:        "user@example.com",
		UserDisplayName: "Test User",
	}
	credential, err := m.CreateCredential(params)
	if err != nil {
		t.Fatal(err)
	}
	if credential.PublicKey.Curve == nil || credential.PublicKey.X == nil || credential.PublicKey.Y == nil {
		t.Fatal("credential did not return an ES256 public key")
	}
	if !credential.PublicKey.Curve.IsOnCurve(credential.PublicKey.X, credential.PublicKey.Y) {
		t.Fatal("credential returned an invalid public key")
	}
	if _, err := m.CreateCredential(params); !errors.Is(err, ErrCredentialExists) {
		t.Fatal("second credential for the same RP was accepted")
	}

	digest := sha256.Sum256([]byte("message"))
	counter, err := m.IncrementSignatureCounter(credential.ID)
	if err != nil {
		t.Fatal(err)
	}
	if counter != 1 {
		t.Fatalf("counter = %d, want 1", counter)
	}
	signature, err := m.Sign(credential.ID, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(&credential.PublicKey, digest[:], signature) {
		t.Fatal("credential signature did not verify")
	}

	credential.ID[0] ^= 0xff
	credential.UserID[0] ^= 0xff
	credential.PublicKey.X.SetInt64(0)
	found, err := m.FindDiscoverableCredential("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(found.UserID, []byte("user-id")) || found.PublicKey.X.Sign() == 0 {
		t.Fatal("returned credential aliases Safe state")
	}

	if err := m.Reset(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.FindCredential(credential.ID); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("credential survived reset: %v", err)
	}
}

func TestMemorySignatureCounterIsAtomic(t *testing.T) {
	m := NewMemory()
	credential, err := m.CreateCredential(CredentialParams{RPID: "example.com", UserID: []byte("user")})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 32
	counts := make(chan uint32, workers)
	var group sync.WaitGroup
	group.Add(workers)
	for range workers {
		go func() {
			defer group.Done()
			counter, err := m.IncrementSignatureCounter(credential.ID)
			if err != nil {
				t.Errorf("increment counter: %v", err)
				return
			}
			counts <- counter
		}()
	}
	group.Wait()
	close(counts)

	seen := make(map[uint32]bool, workers)
	for counter := range counts {
		if seen[counter] {
			t.Fatalf("counter %d was returned twice", counter)
		}
		seen[counter] = true
	}
	if len(seen) != workers {
		t.Fatalf("got %d unique counters, want %d", len(seen), workers)
	}
}
