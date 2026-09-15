package authenticator

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/ctaphid"
	"github.com/geesawra/f2do/safe"
)

func TestResetClearsAuthenticatorState(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	setTestPIN(t, a, "1234")
	credential := createAssertionCredential(t, store, "example.com")
	if counter, err := store.IncrementSignatureCounter(credential.ID); err != nil || counter != 1 {
		t.Fatalf("increment signature counter = (%d, %v), want (1, nil)", counter, err)
	}

	token := issueTestPINToken(t, store, safe.PermissionGetAssertion, "example.com")
	message := bytes.Repeat([]byte{0x51}, sha256.Size)
	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write(message)
	authParam := mac.Sum(nil)
	if err := store.AuthorizePINToken(message, authParam, safe.PermissionGetAssertion, "example.com", false); err != nil {
		t.Fatalf("authorize token before reset: %v", err)
	}

	if got := failedPINAttempt(t, a); got != statusPINInvalid {
		t.Fatalf("first failed PIN status = 0x%02x, want 0x%02x", got, statusPINInvalid)
	}
	if got := failedPINAttempt(t, a); got != statusPINInvalid {
		t.Fatalf("second failed PIN status = 0x%02x, want 0x%02x", got, statusPINInvalid)
	}
	if got := failedPINAttempt(t, a); got != statusPINAuthBlocked {
		t.Fatalf("third failed PIN status = 0x%02x, want 0x%02x", got, statusPINAuthBlocked)
	}
	if !a.pinBlocked || a.pinFailures != 3 {
		t.Fatalf("temporary PIN state = (blocked %t, failures %d), want (true, 3)", a.pinBlocked, a.pinFailures)
	}
	if err := store.AuthorizePINToken(message, authParam, safe.PermissionGetAssertion, "example.com", false); err != nil {
		t.Fatalf("authorize active token immediately before reset: %v", err)
	}

	staleClient := establishTestProtocol2(t, a)
	staleSetPIN := validSetPINRequest(t, staleClient, "5678")
	oldAgreementKey := append([]byte(nil), a.protocol2.private.PublicKey().Bytes()...)

	response, status := processRawReset(a, nil)
	if status != 0 || len(response) != 0 {
		t.Fatalf("reset = (%x, 0x%02x), want empty success", response, status)
	}

	pinState, err := store.PINState()
	if err != nil {
		t.Fatal(err)
	}
	if pinState.Set || pinState.Retries != safe.DefaultPINRetries {
		t.Fatalf("PIN state after reset = %+v", pinState)
	}
	if err := store.AuthorizePINToken(message, authParam, safe.PermissionGetAssertion, "example.com", false); !errors.Is(err, safe.ErrTokenInvalid) {
		t.Fatalf("token after reset error = %v, want ErrTokenInvalid", err)
	}
	if _, err := store.FindCredential(credential.ID); !errors.Is(err, safe.ErrCredentialNotFound) {
		t.Fatalf("credential after reset error = %v, want ErrCredentialNotFound", err)
	}
	if _, err := store.IncrementSignatureCounter(credential.ID); !errors.Is(err, safe.ErrCredentialNotFound) {
		t.Fatalf("counter after reset error = %v, want ErrCredentialNotFound", err)
	}
	if bytes.Equal(oldAgreementKey, a.protocol2.private.PublicKey().Bytes()) {
		t.Fatal("reset retained the PIN/UV key agreement key")
	}
	if a.pinBlocked || a.pinFailures != 0 {
		t.Fatalf("temporary PIN state after reset = (blocked %t, failures %d)", a.pinBlocked, a.pinFailures)
	}

	infoData, err := a.Process([]byte{byte(CommandGetInfo)})
	if err != nil {
		t.Fatal(err)
	}
	var info getInfoResp
	if err := cbor.Unmarshal(infoData, &info); err != nil {
		t.Fatal(err)
	}
	if info.Options["clientPin"] {
		t.Fatal("GetInfo reports a PIN after reset")
	}

	if _, status := processTestCommand(t, a, staleSetPIN); status != statusPINAuthInvalid {
		t.Fatalf("stale key agreement status = 0x%02x, want 0x%02x", status, statusPINAuthInvalid)
	}
	setTestPIN(t, a, "5678")
	if state, err := store.PINState(); err != nil || !state.Set {
		t.Fatalf("fresh PIN after reset = (%+v, %v), want configured", state, err)
	}
}

func TestResetRejectsPayloadWithoutChangingState(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	setTestPIN(t, a, "1234")
	credential := createAssertionCredential(t, store, "example.com")
	oldAgreementKey := append([]byte(nil), a.protocol2.private.PublicKey().Bytes()...)

	if _, status := processRawReset(a, []byte{0xa0}); status != statusInvalidLength {
		t.Fatalf("reset status = 0x%02x, want 0x%02x", status, statusInvalidLength)
	}
	if state, err := store.PINState(); err != nil || !state.Set {
		t.Fatalf("PIN state after rejected reset = (%+v, %v), want configured", state, err)
	}
	if _, err := store.FindCredential(credential.ID); err != nil {
		t.Fatalf("credential after rejected reset: %v", err)
	}
	if !bytes.Equal(oldAgreementKey, a.protocol2.private.PublicKey().Bytes()) {
		t.Fatal("rejected reset rotated the key agreement key")
	}
}

func TestResetSafeFailurePreservesAuthenticatorState(t *testing.T) {
	store := safe.NewMemory()
	resetErr := errors.New("reset unavailable")
	a := newTestAuthenticator(t, &resetErrorSafe{Safe: store, err: resetErr})
	setTestPIN(t, a, "1234")
	credential := createAssertionCredential(t, store, "example.com")
	a.pinFailures = 2
	a.pinBlocked = true
	oldAgreementKey := append([]byte(nil), a.protocol2.private.PublicKey().Bytes()...)

	response, err := a.Process([]byte{byte(CommandReset)})
	if response != nil || !errors.Is(err, resetErr) {
		t.Fatalf("reset = (%x, %v), want wrapped reset error", response, err)
	}
	if state, stateErr := store.PINState(); stateErr != nil || !state.Set {
		t.Fatalf("PIN state after failed reset = (%+v, %v), want configured", state, stateErr)
	}
	if _, findErr := store.FindCredential(credential.ID); findErr != nil {
		t.Fatalf("credential after failed reset: %v", findErr)
	}
	if !bytes.Equal(oldAgreementKey, a.protocol2.private.PublicKey().Bytes()) {
		t.Fatal("failed reset rotated the key agreement key")
	}
	if !a.pinBlocked || a.pinFailures != 2 {
		t.Fatalf("temporary PIN state after failed reset = (blocked %t, failures %d)", a.pinBlocked, a.pinFailures)
	}
}

func processRawReset(a *Authenticator, request []byte) ([]byte, byte) {
	payload := append([]byte{byte(CommandReset)}, request...)
	response, err := a.Process(payload)
	if err == nil {
		return response, 0
	}
	var protocolError ctaphid.Error
	if errors.As(err, &protocolError) {
		return response, protocolError.Byte
	}
	return response, 0xff
}

type resetErrorSafe struct {
	safe.Safe
	err error
}

func (s *resetErrorSafe) Reset() error {
	return s.err
}
