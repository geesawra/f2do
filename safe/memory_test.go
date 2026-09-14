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
	if _, err := m.AuthenticatePIN(pinHash("1234"), PermissionMakeCredential, "example.com"); err != nil {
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
		if _, err := m.AuthenticatePIN(pinHash("bad"), PermissionMakeCredential, "example.com"); !errors.Is(err, ErrWrongPIN) {
			t.Fatalf("wrong PIN error = %v, want ErrWrongPIN", err)
		}
		status, err := m.PINState()
		if err != nil {
			t.Fatal(err)
		}
		if status.Retries != want {
			t.Fatalf("retries = %d, want %d", status.Retries, want)
		}
	}
	if _, err := m.AuthenticatePIN(pinHash("bad"), PermissionMakeCredential, "example.com"); !errors.Is(err, ErrWrongPIN) {
		t.Fatalf("last wrong PIN error = %v, want ErrWrongPIN", err)
	}
	if _, err := m.AuthenticatePIN(pinHash("1234"), PermissionMakeCredential, "example.com"); !errors.Is(err, ErrPINBlocked) {
		t.Fatalf("blocked PIN error = %v, want ErrPINBlocked", err)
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
	if _, err := m.AuthenticatePIN(pinHash("1234"), PermissionMakeCredential, "example.com"); !errors.Is(err, ErrNoPIN) {
		t.Fatalf("authentication after reset error = %v, want ErrNoPIN", err)
	}
}

func TestMemoryPINAuthenticationAndAuthorization(t *testing.T) {
	m := NewMemory()
	if _, err := m.AuthenticatePIN(pinHash("1234"), PermissionMakeCredential, "example.com"); !errors.Is(err, ErrNoPIN) {
		t.Fatalf("authentication without PIN error = %v, want ErrNoPIN", err)
	}
	if err := m.SetPIN([]byte("1234")); err != nil {
		t.Fatal(err)
	}

	if _, err := m.AuthenticatePIN([]byte("short"), PermissionMakeCredential, "example.com"); !errors.Is(err, ErrInvalidPINHash) {
		t.Fatalf("short PIN hash error = %v, want ErrInvalidPINHash", err)
	}
	if _, err := m.AuthenticatePIN(pinHash("1234"), 0, "example.com"); !errors.Is(err, ErrTokenPermission) {
		t.Fatalf("zero permissions error = %v, want ErrTokenPermission", err)
	}
	if _, err := m.AuthenticatePIN(pinHash("1234"), TokenPermission(0x80), "example.com"); !errors.Is(err, ErrTokenPermission) {
		t.Fatalf("unknown permissions error = %v, want ErrTokenPermission", err)
	}
	if _, err := m.AuthenticatePIN(pinHash("1234"), PermissionMakeCredential, ""); !errors.Is(err, ErrTokenRPBinding) {
		t.Fatalf("missing RP binding error = %v, want ErrTokenRPBinding", err)
	}
	if token, err := m.AuthenticatePIN(pinHash("wrong"), PermissionMakeCredential, "example.com"); !errors.Is(err, ErrWrongPIN) || token != nil {
		t.Fatalf("wrong PIN returned token %x and error %v", token, err)
	}

	token, err := m.AuthenticatePIN(pinHash("1234"), PermissionMakeCredential, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != tokenSize {
		t.Fatalf("token length = %d, want %d", len(token), tokenSize)
	}
	status, err := m.PINState()
	if err != nil {
		t.Fatal(err)
	}
	if status.Retries != DefaultPINRetries {
		t.Fatalf("retries after correct PIN = %d, want %d", status.Retries, DefaultPINRetries)
	}

	if err := m.UsePINToken(token, PermissionMakeCredential, "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := m.UsePINToken(token, PermissionGetAssertion, "example.com"); !errors.Is(err, ErrTokenPermission) {
		t.Fatalf("unauthorized permission error = %v, want ErrTokenPermission", err)
	}
	if err := m.UsePINToken(token, PermissionMakeCredential, "other.example"); !errors.Is(err, ErrTokenRPBinding) {
		t.Fatalf("wrong RP error = %v, want ErrTokenRPBinding", err)
	}
	if err := m.UsePINToken(token, 0, "example.com"); !errors.Is(err, ErrTokenPermission) {
		t.Fatalf("zero use permission error = %v, want ErrTokenPermission", err)
	}
	if err := m.UsePINToken(bytes.Repeat([]byte{0xff}, tokenSize), PermissionMakeCredential, "example.com"); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("unknown token error = %v, want ErrTokenInvalid", err)
	}
}

func TestMemoryPINTokenLifecycle(t *testing.T) {
	m := NewMemory()
	if err := m.SetPIN([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	now := start
	m.now = func() time.Time { return now }

	oldToken, err := m.AuthenticatePIN(pinHash("1234"), PermissionMakeCredential, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	newToken, err := m.AuthenticatePIN(pinHash("1234"), PermissionMakeCredential, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.UsePINToken(oldToken, PermissionMakeCredential, "example.com"); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("replaced token error = %v, want ErrTokenInvalid", err)
	}
	if err := m.UsePINToken(newToken, PermissionMakeCredential, "example.com"); err != nil {
		t.Fatal(err)
	}

	now = start
	unusedToken, err := m.AuthenticatePIN(pinHash("1234"), PermissionMakeCredential, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	now = start.Add(tokenInitialUseLimit)
	if err := m.UsePINToken(unusedToken, PermissionMakeCredential, "example.com"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("unused token deadline error = %v, want ErrTokenExpired", err)
	}

	now = start
	usedToken, err := m.AuthenticatePIN(pinHash("1234"), PermissionMakeCredential, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	now = start.Add(tokenInitialUseLimit - time.Nanosecond)
	if err := m.UsePINToken(usedToken, PermissionMakeCredential, "example.com"); err != nil {
		t.Fatalf("first token use failed: %v", err)
	}
	now = start.Add(tokenMaxUsageLifetime - time.Nanosecond)
	if err := m.UsePINToken(usedToken, PermissionMakeCredential, "example.com"); err != nil {
		t.Fatalf("used token expired early: %v", err)
	}
	now = start.Add(tokenMaxUsageLifetime)
	if err := m.UsePINToken(usedToken, PermissionMakeCredential, "example.com"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("maximum token lifetime error = %v, want ErrTokenExpired", err)
	}

	now = start
	resetToken, err := m.AuthenticatePIN(pinHash("1234"), PermissionMakeCredential, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Reset(); err != nil {
		t.Fatal(err)
	}
	if err := m.UsePINToken(resetToken, PermissionMakeCredential, "example.com"); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("token after reset error = %v, want ErrTokenInvalid", err)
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
	id := cloneBytes(credential.ID)
	if credential.PublicKey.Curve == nil || credential.PublicKey.X == nil || credential.PublicKey.Y == nil {
		t.Fatal("credential did not return an ES256 public key")
	}
	if !credential.PublicKey.Curve.IsOnCurve(credential.PublicKey.X, credential.PublicKey.Y) {
		t.Fatal("credential returned an invalid public key")
	}
	if _, err := m.CreateCredential(params); !errors.Is(err, ErrCredentialExists) {
		t.Fatalf("duplicate RP error = %v, want ErrCredentialExists", err)
	}

	digest := sha256.Sum256([]byte("message"))
	counter, err := m.IncrementSignatureCounter(id)
	if err != nil {
		t.Fatal(err)
	}
	if counter != 1 {
		t.Fatalf("counter = %d, want 1", counter)
	}
	signature, err := m.Sign(id, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(&credential.PublicKey, digest[:], signature) {
		t.Fatal("credential signature did not verify")
	}
	if _, err := m.Sign(id, digest[:sha256.Size-1]); !errors.Is(err, ErrInvalidDigest) {
		t.Fatalf("short digest error = %v, want ErrInvalidDigest", err)
	}
	unknownID := bytes.Repeat([]byte{0xff}, credentialIDSize)
	if _, err := m.FindCredential(unknownID); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("unknown credential lookup error = %v, want ErrCredentialNotFound", err)
	}
	if _, err := m.Sign(unknownID, digest[:]); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("unknown credential signing error = %v, want ErrCredentialNotFound", err)
	}

	credential.ID[0] ^= 0xff
	credential.UserID[0] ^= 0xff
	credential.PublicKey.X.SetInt64(0)
	found, err := m.FindDiscoverableCredential("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(found.ID, id) || !bytes.Equal(found.UserID, []byte("user-id")) || found.PublicKey.X.Sign() == 0 {
		t.Fatal("returned credential aliases Safe state")
	}

	if err := m.Reset(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.FindCredential(id); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("credential after reset error = %v, want ErrCredentialNotFound", err)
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

func TestMemorySignatureCounterOverflow(t *testing.T) {
	m := NewMemory()
	credential, err := m.CreateCredential(CredentialParams{RPID: "example.com", UserID: []byte("user")})
	if err != nil {
		t.Fatal(err)
	}
	m.credentials[string(credential.ID)].counter = ^uint32(0)

	if _, err := m.IncrementSignatureCounter(credential.ID); !errors.Is(err, ErrCounterOverflow) {
		t.Fatalf("counter overflow error = %v, want ErrCounterOverflow", err)
	}
}

func TestMemoryZeroValue(t *testing.T) {
	var m Memory
	if err := m.SetPIN([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AuthenticatePIN(pinHash("1234"), PermissionMakeCredential, "example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateCredential(CredentialParams{RPID: "example.com", UserID: []byte("user")}); err != nil {
		t.Fatal(err)
	}
}

func pinHash(pin string) []byte {
	digest := sha256.Sum256([]byte(pin))
	return cloneBytes(digest[:PINHashSize])
}
