package authenticator

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/ctaphid"
	"github.com/geesawra/f2do/safe"
)

type testCredentialPublicKey struct {
	KTY uint64 `cbor:"1,keyasint"`
	Alg int64  `cbor:"3,keyasint"`
	Crv uint64 `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

func TestMakeCredentialPINAuthorizedSuccess(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	if err := store.SetPIN([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	hash := bytes.Repeat([]byte{0x42}, sha256.Size)
	token := issueTestPINToken(t, store, safe.PermissionMakeCredential|safe.PermissionGetAssertion, "example.com")
	request := validMakeCredentialRequest(hash, "example.com", []byte("user-id"))
	request[7] = map[string]any{"rk": true, "up": true, "uv": true}
	authorizeMakeCredentialRequest(request, token, hash)

	encoded, status := processMakeCredentialRequest(t, a, request)
	if status != 0 {
		t.Fatalf("MakeCredential status = 0x%02x", status)
	}
	assertCanonicalCBOR(t, encoded)

	var response makeCredentialResponse
	if err := cbor.Unmarshal(encoded, &response); err != nil {
		t.Fatal(err)
	}
	if response.Format != "none" || response.AttStmt == nil || len(response.AttStmt) != 0 {
		t.Fatalf("attestation response = %+v", response)
	}

	stored, err := store.FindDiscoverableCredential("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if string(stored.UserID) != "user-id" || stored.UserName != "user@example.com" || stored.UserDisplayName != "Test User" {
		t.Fatalf("stored credential = %+v", stored)
	}
	assertAttestedCredentialData(t, response.AuthData, stored, "example.com", 0x45)

	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write(hash)
	if err := store.AuthorizePINToken(hash, mac.Sum(nil), safe.PermissionGetAssertion, "example.com", false); !errors.Is(err, safe.ErrTokenPermission) {
		t.Fatalf("permission after MakeCredential = %v, want ErrTokenPermission", err)
	}
}

func TestMakeCredentialWithoutConfiguredPIN(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	hash := bytes.Repeat([]byte{0x24}, sha256.Size)
	request := validMakeCredentialRequest(hash, "example.com", nil)
	request[7] = map[string]any{"rk": true}
	request[7].(map[string]any)["futureOption"] = uint64(17)
	request[99] = map[string]any{"ignored": true}
	request[2].(map[string]any)["icon"] = uint64(17)
	request[3].(map[string]any)["icon"] = false

	encoded, status := processMakeCredentialRequest(t, a, request)
	if status != 0 {
		t.Fatalf("MakeCredential status = 0x%02x", status)
	}
	var response makeCredentialResponse
	if err := cbor.Unmarshal(encoded, &response); err != nil {
		t.Fatal(err)
	}
	stored, err := store.FindDiscoverableCredential("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(stored.UserID) != 0 {
		t.Fatalf("empty user ID was not retained: %#v", stored.UserID)
	}
	assertAttestedCredentialData(t, response.AuthData, stored, "example.com", 0x41)
}

func TestMakeCredentialRequestValidation(t *testing.T) {
	hash := bytes.Repeat([]byte{0x33}, sha256.Size)
	tests := []struct {
		name   string
		change func(map[int]any)
		want   byte
	}{
		{name: "missing clientDataHash", change: func(r map[int]any) { delete(r, 1) }, want: statusMissingParameter},
		{name: "missing rp", change: func(r map[int]any) { delete(r, 2) }, want: statusMissingParameter},
		{name: "missing user", change: func(r map[int]any) { delete(r, 3) }, want: statusMissingParameter},
		{name: "missing parameters", change: func(r map[int]any) { delete(r, 4) }, want: statusMissingParameter},
		{name: "clientDataHash type", change: func(r map[int]any) { r[1] = "hash" }, want: statusCBORUnexpectedType},
		{name: "clientDataHash length", change: func(r map[int]any) { r[1] = make([]byte, 31) }, want: statusInvalidParameter},
		{name: "rp type", change: func(r map[int]any) { r[2] = []any{} }, want: statusCBORUnexpectedType},
		{name: "rp missing id", change: func(r map[int]any) { r[2] = map[string]any{"name": "RP"} }, want: statusCBORUnexpectedType},
		{name: "rp id type", change: func(r map[int]any) { r[2] = map[string]any{"id": []byte("example.com")} }, want: statusCBORUnexpectedType},
		{name: "rp empty id", change: func(r map[int]any) { r[2] = map[string]any{"id": ""} }, want: statusInvalidParameter},
		{name: "user type", change: func(r map[int]any) { r[3] = "user" }, want: statusCBORUnexpectedType},
		{name: "user missing id", change: func(r map[int]any) { r[3] = map[string]any{"name": "user"} }, want: statusCBORUnexpectedType},
		{name: "user id type", change: func(r map[int]any) { r[3] = map[string]any{"id": "user"} }, want: statusCBORUnexpectedType},
		{name: "parameters type", change: func(r map[int]any) { r[4] = map[string]any{} }, want: statusCBORUnexpectedType},
		{name: "parameter type", change: func(r map[int]any) { r[4] = []any{"ES256"} }, want: statusCBORUnexpectedType},
		{name: "parameter missing member", change: func(r map[int]any) { r[4] = []any{map[string]any{"type": "public-key"}} }, want: statusCBORUnexpectedType},
		{name: "parameter member type", change: func(r map[int]any) { r[4] = []any{map[string]any{"type": "public-key", "alg": "-7"}} }, want: statusCBORUnexpectedType},
		{name: "unsupported algorithm", change: func(r map[int]any) { r[4] = []any{map[string]any{"type": "public-key", "alg": -257}} }, want: statusUnsupportedAlgorithm},
		{name: "rk absent", change: func(r map[int]any) { r[7] = map[string]any{"up": true} }, want: statusInvalidOption},
		{name: "rk false", change: func(r map[int]any) { r[7] = map[string]any{"rk": false} }, want: statusInvalidOption},
		{name: "up false", change: func(r map[int]any) { r[7] = map[string]any{"rk": true, "up": false} }, want: statusInvalidOption},
		{name: "uv true", change: func(r map[int]any) { r[7] = map[string]any{"rk": true, "uv": true} }, want: statusInvalidOption},
		{name: "enterprise attestation", change: func(r map[int]any) { r[10] = uint64(1) }, want: statusInvalidParameter},
		{name: "exclude list type", change: func(r map[int]any) { r[5] = map[string]any{} }, want: statusCBORUnexpectedType},
		{name: "exclude member missing", change: func(r map[int]any) { r[5] = []any{map[string]any{"type": "public-key"}} }, want: statusCBORUnexpectedType},
		{name: "exclude member type", change: func(r map[int]any) { r[5] = []any{map[string]any{"type": "public-key", "id": "credential"}} }, want: statusCBORUnexpectedType},
		{name: "exclude transport type", change: func(r map[int]any) {
			r[5] = []any{map[string]any{"type": "public-key", "id": []byte("credential"), "transports": "usb"}}
		}, want: statusCBORUnexpectedType},
		{name: "extensions type", change: func(r map[int]any) { r[6] = []any{} }, want: statusCBORUnexpectedType},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			a := newTestAuthenticator(t, safe.NewMemory())
			request := validMakeCredentialRequest(hash, "example.com", []byte("user"))
			test.change(request)
			_, status := processMakeCredentialRequest(t, a, request)
			if status != test.want {
				t.Fatalf("status = 0x%02x, want 0x%02x", status, test.want)
			}
		})
	}
}

func TestMakeCredentialValidatesEveryAlgorithm(t *testing.T) {
	hash := bytes.Repeat([]byte{0x38}, sha256.Size)

	t.Run("selects ES256 after unsupported entry", func(t *testing.T) {
		a := newTestAuthenticator(t, safe.NewMemory())
		request := validMakeCredentialRequest(hash, "example.com", []byte("user"))
		request[4] = []any{
			map[string]any{"type": "public-key", "alg": -257},
			map[string]any{"type": "public-key", "alg": -7},
		}
		if _, status := processMakeCredentialRequest(t, a, request); status != 0 {
			t.Fatalf("status = 0x%02x", status)
		}
	})

	t.Run("validates entries after ES256", func(t *testing.T) {
		a := newTestAuthenticator(t, safe.NewMemory())
		request := validMakeCredentialRequest(hash, "example.com", []byte("user"))
		request[4] = []any{
			map[string]any{"type": "public-key", "alg": -7},
			map[string]any{"type": "public-key", "alg": "invalid"},
		}
		if _, status := processMakeCredentialRequest(t, a, request); status != statusCBORUnexpectedType {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusCBORUnexpectedType)
		}
	})
}

func TestMakeCredentialStrictCBOR(t *testing.T) {
	a := newTestAuthenticator(t, safe.NewMemory())
	tests := []struct {
		name string
		raw  []byte
		want byte
	}{
		{name: "trailing", raw: []byte{0xa0, 0xa0}, want: statusInvalidCBOR},
		{name: "duplicate", raw: []byte{0xa2, 0x01, 0x40, 0x01, 0x40}, want: statusInvalidCBOR},
		{name: "tag", raw: []byte{0xc1, 0xa0}, want: statusInvalidCBOR},
		{name: "indefinite", raw: []byte{0xbf, 0xff}, want: statusInvalidCBOR},
		{name: "noncanonical", raw: []byte{0xa1, 0x18, 0x01, 0x40}, want: statusInvalidCBOR},
		{name: "nested noncanonical", raw: []byte{0xa1, 0x01, 0xa1, 0x18, 0x01, 0x00}, want: statusInvalidCBOR},
		{name: "nonmap", raw: []byte{0x80}, want: statusCBORUnexpectedType},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, status := processRawMakeCredential(a, test.raw)
			if status != test.want {
				t.Fatalf("status = 0x%02x, want 0x%02x", status, test.want)
			}
		})
	}
}

func TestMakeCredentialIgnoresUnknownTopLevelKeyTypes(t *testing.T) {
	a := newTestAuthenticator(t, safe.NewMemory())
	request := make(map[any]any)
	for key, value := range validMakeCredentialRequest(bytes.Repeat([]byte{0x3a}, sha256.Size), "example.com", []byte("user")) {
		request[key] = value
	}
	request["future"] = float32(1.5)
	request[int64(-1)] = "ignored"

	if _, status := processMakeCredentialRequest(t, a, request); status != 0 {
		t.Fatalf("status = 0x%02x", status)
	}
}

func TestMakeCredentialPINRequirements(t *testing.T) {
	hash := bytes.Repeat([]byte{0x44}, sha256.Size)

	t.Run("configured PIN requires authorization", func(t *testing.T) {
		store := safe.NewMemory()
		a := newTestAuthenticator(t, store)
		if err := store.SetPIN([]byte("1234")); err != nil {
			t.Fatal(err)
		}
		_, status := processMakeCredentialRequest(t, a, validMakeCredentialRequest(hash, "example.com", []byte("user")))
		if status != statusPUATRequired {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusPUATRequired)
		}
	})

	t.Run("zero parameter without PIN", func(t *testing.T) {
		a := newTestAuthenticator(t, safe.NewMemory())
		request := validMakeCredentialRequest(hash, "example.com", []byte("user"))
		request[8] = []byte{}
		_, status := processMakeCredentialRequest(t, a, request)
		if status != statusPINNotSet {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusPINNotSet)
		}
	})

	t.Run("zero parameter precedes RP semantics", func(t *testing.T) {
		a := newTestAuthenticator(t, safe.NewMemory())
		request := validMakeCredentialRequest(hash, "", []byte("user"))
		request[8] = []byte{}
		_, status := processMakeCredentialRequest(t, a, request)
		if status != statusPINNotSet {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusPINNotSet)
		}
	})

	t.Run("zero parameter with PIN", func(t *testing.T) {
		store := safe.NewMemory()
		a := newTestAuthenticator(t, store)
		if err := store.SetPIN([]byte("1234")); err != nil {
			t.Fatal(err)
		}
		request := validMakeCredentialRequest(hash, "example.com", []byte("user"))
		request[8] = []byte{}
		_, status := processMakeCredentialRequest(t, a, request)
		if status != statusPINInvalid {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusPINInvalid)
		}
	})

	t.Run("zero parameter precedes hash semantics", func(t *testing.T) {
		store := safe.NewMemory()
		a := newTestAuthenticator(t, store)
		if err := store.SetPIN([]byte("1234")); err != nil {
			t.Fatal(err)
		}
		request := validMakeCredentialRequest(make([]byte, sha256.Size-1), "example.com", []byte("user"))
		request[8] = []byte{}
		_, status := processMakeCredentialRequest(t, a, request)
		if status != statusPINInvalid {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusPINInvalid)
		}
	})

	t.Run("authorization requires protocol", func(t *testing.T) {
		a := newTestAuthenticator(t, safe.NewMemory())
		request := validMakeCredentialRequest(hash, "example.com", []byte("user"))
		request[8] = bytes.Repeat([]byte{1}, sha256.Size)
		_, status := processMakeCredentialRequest(t, a, request)
		if status != statusMissingParameter {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusMissingParameter)
		}
	})

	t.Run("protocol requirement precedes RP semantics", func(t *testing.T) {
		a := newTestAuthenticator(t, safe.NewMemory())
		request := validMakeCredentialRequest(hash, "", []byte("user"))
		request[8] = bytes.Repeat([]byte{1}, sha256.Size)
		_, status := processMakeCredentialRequest(t, a, request)
		if status != statusMissingParameter {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusMissingParameter)
		}
	})

	t.Run("unsupported protocol", func(t *testing.T) {
		a := newTestAuthenticator(t, safe.NewMemory())
		request := validMakeCredentialRequest(hash, "example.com", []byte("user"))
		request[8] = bytes.Repeat([]byte{1}, sha256.Size)
		request[9] = uint64(1)
		_, status := processMakeCredentialRequest(t, a, request)
		if status != statusInvalidParameter {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusInvalidParameter)
		}
	})
}

func TestMakeCredentialPINAuthorizationFailures(t *testing.T) {
	hash := bytes.Repeat([]byte{0x49}, sha256.Size)
	tests := []struct {
		name        string
		permissions safe.TokenPermission
		tokenRPID   string
		requestRPID string
		mutateAuth  func([]byte) []byte
	}{
		{
			name:        "invalid HMAC",
			permissions: safe.PermissionMakeCredential,
			tokenRPID:   "example.com",
			requestRPID: "example.com",
			mutateAuth:  func([]byte) []byte { return bytes.Repeat([]byte{0xff}, sha256.Size) },
		},
		{
			name:        "malformed HMAC",
			permissions: safe.PermissionMakeCredential,
			tokenRPID:   "example.com",
			requestRPID: "example.com",
			mutateAuth:  func([]byte) []byte { return []byte{0x01} },
		},
		{
			name:        "missing permission",
			permissions: safe.PermissionGetAssertion,
			tokenRPID:   "example.com",
			requestRPID: "example.com",
		},
		{
			name:        "RP mismatch",
			permissions: safe.PermissionMakeCredential,
			tokenRPID:   "other.example",
			requestRPID: "example.com",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := safe.NewMemory()
			a := newTestAuthenticator(t, store)
			if err := store.SetPIN([]byte("1234")); err != nil {
				t.Fatal(err)
			}
			token := issueTestPINToken(t, store, test.permissions, test.tokenRPID)
			request := validMakeCredentialRequest(hash, test.requestRPID, []byte("user"))
			authorizeMakeCredentialRequest(request, token, hash)
			if test.mutateAuth != nil {
				request[8] = test.mutateAuth(request[8].([]byte))
			}
			if _, status := processMakeCredentialRequest(t, a, request); status != statusPINAuthInvalid {
				t.Fatalf("status = 0x%02x, want 0x%02x", status, statusPINAuthInvalid)
			}
		})
	}

	t.Run("expired token", func(t *testing.T) {
		store := &authorizeErrorSafe{Safe: safe.NewMemory(), err: safe.ErrTokenExpired}
		a := newTestAuthenticator(t, store)
		request := validMakeCredentialRequest(hash, "example.com", []byte("user"))
		request[8] = bytes.Repeat([]byte{0x01}, sha256.Size)
		request[9] = pinUVAuthProtocol2
		if _, status := processMakeCredentialRequest(t, a, request); status != statusPINAuthInvalid {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusPINAuthInvalid)
		}
	})
}

func TestMakeCredentialErrorPrecedence(t *testing.T) {
	hash := bytes.Repeat([]byte{0x55}, sha256.Size)

	newAuthorized := func(t *testing.T) (*Authenticator, *safe.Memory, map[int]any) {
		t.Helper()
		store := safe.NewMemory()
		a := newTestAuthenticator(t, store)
		if err := store.SetPIN([]byte("1234")); err != nil {
			t.Fatal(err)
		}
		token := issueTestPINToken(t, store, safe.PermissionMakeCredential, "example.com")
		request := validMakeCredentialRequest(hash, "example.com", []byte("user"))
		authorizeMakeCredentialRequest(request, token, hash)
		request[8] = bytes.Repeat([]byte{0xff}, sha256.Size)
		return a, store, request
	}

	t.Run("algorithm before authentication", func(t *testing.T) {
		a, _, request := newAuthorized(t)
		request[4] = []any{map[string]any{"type": "public-key", "alg": -257}}
		if _, status := processMakeCredentialRequest(t, a, request); status != statusUnsupportedAlgorithm {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusUnsupportedAlgorithm)
		}
	})

	t.Run("options before authentication", func(t *testing.T) {
		a, _, request := newAuthorized(t)
		request[7] = map[string]any{"rk": true, "up": false}
		if _, status := processMakeCredentialRequest(t, a, request); status != statusInvalidOption {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusInvalidOption)
		}
	})

	t.Run("authentication before exclusion", func(t *testing.T) {
		a, store, request := newAuthorized(t)
		credential, err := store.CreateCredential(safe.CredentialParams{RPID: "example.com", UserID: []byte("user")})
		if err != nil {
			t.Fatal(err)
		}
		request[5] = []any{map[string]any{"type": "public-key", "id": credential.ID}}
		if _, status := processMakeCredentialRequest(t, a, request); status != statusPINAuthInvalid {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusPINAuthInvalid)
		}
	})
}

func TestMakeCredentialExcludeListAndTokenConsumption(t *testing.T) {
	hash := bytes.Repeat([]byte{0x66}, sha256.Size)
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	existing, err := store.CreateCredential(safe.CredentialParams{RPID: "example.com", UserID: []byte("user")})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPIN([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	token := issueTestPINToken(t, store, safe.PermissionMakeCredential|safe.PermissionGetAssertion, "example.com")
	request := validMakeCredentialRequest(hash, "example.com", []byte("user"))
	authorizeMakeCredentialRequest(request, token, hash)
	request[5] = []any{map[string]any{"type": "public-key", "id": existing.ID}}

	if _, status := processMakeCredentialRequest(t, a, request); status != statusCredentialExcluded {
		t.Fatalf("status = 0x%02x, want 0x%02x", status, statusCredentialExcluded)
	}
	found, err := store.FindDiscoverableCredential("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(found.ID, existing.ID) {
		t.Fatal("excluded credential was replaced")
	}
	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write(hash)
	if err := store.AuthorizePINToken(hash, mac.Sum(nil), safe.PermissionGetAssertion, "example.com", false); err != nil {
		t.Fatalf("excludeList consumed token permissions: %v", err)
	}
}

func TestMakeCredentialExcludeListRPIsolation(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	existing, err := store.CreateCredential(safe.CredentialParams{RPID: "first.example", UserID: []byte("first")})
	if err != nil {
		t.Fatal(err)
	}
	request := validMakeCredentialRequest(bytes.Repeat([]byte{0x71}, sha256.Size), "second.example", []byte("second"))
	request[5] = []any{
		map[string]any{"type": "public-key", "id": existing.ID},
		map[string]any{"type": "unknown", "id": existing.ID},
		map[string]any{"type": "public-key", "id": []byte("unknown")},
	}
	if _, status := processMakeCredentialRequest(t, a, request); status != 0 {
		t.Fatalf("status = 0x%02x", status)
	}
	if _, err := store.FindDiscoverableCredential("first.example"); err != nil {
		t.Fatalf("first RP credential was removed: %v", err)
	}
	if _, err := store.FindDiscoverableCredential("second.example"); err != nil {
		t.Fatalf("second RP credential was not created: %v", err)
	}
}

func TestMakeCredentialStorageFailureConsumesToken(t *testing.T) {
	store := safe.NewMemory()
	if _, err := store.CreateCredential(safe.CredentialParams{RPID: "example.com", UserID: []byte("first")}); err != nil {
		t.Fatal(err)
	}
	a := newTestAuthenticator(t, store)
	a.store = &createCredentialErrorSafe{Safe: store, err: safe.ErrStorageFull}
	if err := store.SetPIN([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	hash := bytes.Repeat([]byte{0x77}, sha256.Size)
	token := issueTestPINToken(t, store, safe.PermissionMakeCredential|safe.PermissionGetAssertion, "example.com")
	request := validMakeCredentialRequest(hash, "example.com", []byte("second"))
	authorizeMakeCredentialRequest(request, token, hash)

	if _, status := processMakeCredentialRequest(t, a, request); status != statusKeyStoreFull {
		t.Fatalf("status = 0x%02x, want 0x%02x", status, statusKeyStoreFull)
	}
	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write(hash)
	if err := store.AuthorizePINToken(hash, mac.Sum(nil), safe.PermissionGetAssertion, "example.com", false); !errors.Is(err, safe.ErrTokenPermission) {
		t.Fatalf("permission after storage failure = %v, want ErrTokenPermission", err)
	}
}

func TestMakeCredentialStorageFullErrorMapsToKeyStoreFull(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	a.store = &createCredentialErrorSafe{
		Safe: store,
		err:  safe.ErrStorageFull,
	}

	if _, status := processMakeCredentialRequest(t, a, validMakeCredentialRequest(
		bytes.Repeat([]byte{0x78}, sha256.Size),
		"example.com",
		[]byte("user"),
	)); status != statusKeyStoreFull {
		t.Fatalf("status = 0x%02x, want 0x%02x", status, statusKeyStoreFull)
	}
}

func TestMakeCredentialCOSECoordinatesArePadded(t *testing.T) {
	curve := elliptic.P256()
	var publicKey ecdsa.PublicKey
	for scalar := uint64(1); ; scalar++ {
		var raw [32]byte
		binary.BigEndian.PutUint64(raw[len(raw)-8:], scalar)
		privateKey, err := ecdsa.ParseRawPrivateKey(curve, raw[:])
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := privateKey.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		if encoded[1] == 0 || encoded[33] == 0 {
			publicKey = privateKey.PublicKey
			break
		}
	}
	credential := safe.Credential{
		ID:        bytes.Repeat([]byte{0x99}, 32),
		RPID:      "example.com",
		PublicKey: publicKey,
	}
	authData, err := makeAttestedCredentialData("example.com", credential, true)
	if err != nil {
		t.Fatal(err)
	}
	keyOffset := sha256.Size + 1 + 4 + len(aaguid) + 2 + len(credential.ID)
	var key testCredentialPublicKey
	if err := cbor.Unmarshal(authData[keyOffset:], &key); err != nil {
		t.Fatal(err)
	}
	if len(key.X) != 32 || len(key.Y) != 32 {
		t.Fatalf("coordinate lengths = (%d, %d), want (32, 32)", len(key.X), len(key.Y))
	}
	wantX, wantY := testPublicKeyCoordinates(t, &publicKey)
	if !bytes.Equal(key.X, wantX) || !bytes.Equal(key.Y, wantY) {
		t.Fatal("COSE coordinates do not match public key")
	}
	assertCanonicalCBOR(t, authData[keyOffset:])
}

func validMakeCredentialRequest(clientDataHash []byte, rpID string, userID []byte) map[int]any {
	hashCopy := make([]byte, len(clientDataHash))
	copy(hashCopy, clientDataHash)
	userIDCopy := make([]byte, len(userID))
	copy(userIDCopy, userID)
	return map[int]any{
		1: hashCopy,
		2: map[string]any{"id": rpID, "name": "Example RP"},
		3: map[string]any{
			"id":          userIDCopy,
			"name":        "user@example.com",
			"displayName": "Test User",
		},
		4: []any{map[string]any{"type": "public-key", "alg": -7}},
		7: map[string]any{"rk": true, "up": true},
	}
}

func authorizeMakeCredentialRequest(request map[int]any, token, clientDataHash []byte) {
	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write(clientDataHash)
	request[8] = mac.Sum(nil)
	request[9] = pinUVAuthProtocol2
}

func issueTestPINToken(t *testing.T, store *safe.Memory, permissions safe.TokenPermission, rpID string) []byte {
	t.Helper()
	digest := sha256.Sum256([]byte("1234"))
	token, err := store.AuthenticatePIN(digest[:safe.PINHashSize], permissions, rpID)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func processMakeCredentialRequest(t *testing.T, a *Authenticator, request any) ([]byte, byte) {
	t.Helper()
	return processRawMakeCredential(a, testMarshal(t, request))
}

func processRawMakeCredential(a *Authenticator, request []byte) ([]byte, byte) {
	payload := append([]byte{byte(CommandMakeCredential)}, request...)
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

func assertAttestedCredentialData(t *testing.T, authData []byte, credential safe.Credential, rpID string, flags byte) {
	t.Helper()
	const fixedLength = sha256.Size + 1 + 4 + 16 + 2
	if len(authData) < fixedLength+len(credential.ID) {
		t.Fatalf("authenticator data is only %d bytes", len(authData))
	}
	rpIDHash := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(authData[:sha256.Size], rpIDHash[:]) {
		t.Fatalf("RP ID hash = %x, want %x", authData[:sha256.Size], rpIDHash)
	}
	if authData[sha256.Size] != flags {
		t.Fatalf("flags = 0x%02x, want 0x%02x", authData[sha256.Size], flags)
	}
	if counter := binary.BigEndian.Uint32(authData[sha256.Size+1 : sha256.Size+5]); counter != 0 {
		t.Fatalf("signature counter = %d, want 0", counter)
	}
	aaguidOffset := sha256.Size + 1 + 4
	if !bytes.Equal(authData[aaguidOffset:aaguidOffset+16], []byte(aaguid)) {
		t.Fatalf("AAGUID = %x, want %x", authData[aaguidOffset:aaguidOffset+16], []byte(aaguid))
	}
	credentialLengthOffset := aaguidOffset + 16
	credentialLength := int(binary.BigEndian.Uint16(authData[credentialLengthOffset : credentialLengthOffset+2]))
	credentialOffset := credentialLengthOffset + 2
	if credentialLength != len(credential.ID) || !bytes.Equal(authData[credentialOffset:credentialOffset+credentialLength], credential.ID) {
		t.Fatalf("attested credential ID = %x, want %x", authData[credentialOffset:credentialOffset+credentialLength], credential.ID)
	}

	var key testCredentialPublicKey
	encodedKey := authData[credentialOffset+credentialLength:]
	if err := cbor.Unmarshal(encodedKey, &key); err != nil {
		t.Fatal(err)
	}
	wantX, wantY := testPublicKeyCoordinates(t, &credential.PublicKey)
	if key.KTY != 2 || key.Alg != -7 || key.Crv != 1 || !bytes.Equal(key.X, wantX) || !bytes.Equal(key.Y, wantY) {
		t.Fatalf("COSE key = %+v, want ES256 (%x, %x)", key, wantX, wantY)
	}
	assertCanonicalCBOR(t, encodedKey)
}

func testPublicKeyCoordinates(t *testing.T, key *ecdsa.PublicKey) ([]byte, []byte) {
	t.Helper()
	encoded, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) != 65 || encoded[0] != 0x04 {
		t.Fatalf("unexpected P-256 public key encoding %x", encoded)
	}
	return append([]byte(nil), encoded[1:33]...), append([]byte(nil), encoded[33:65]...)
}

func assertCanonicalCBOR(t *testing.T, encoded []byte) {
	t.Helper()
	var value any
	if err := cbor.Unmarshal(encoded, &value); err != nil {
		t.Fatal(err)
	}
	encoder, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := encoder.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, canonical) {
		t.Fatalf("CBOR is not canonical:\n got %x\nwant %x", encoded, canonical)
	}
}

type authorizeErrorSafe struct {
	safe.Safe
	err error
}

func (s *authorizeErrorSafe) AuthorizePINToken([]byte, []byte, safe.TokenPermission, string, bool) error {
	return s.err
}

type createCredentialErrorSafe struct {
	safe.Safe
	err error
}

func (s *createCredentialErrorSafe) CreateCredential(safe.CredentialParams) (safe.Credential, error) {
	return safe.Credential{}, s.err
}
