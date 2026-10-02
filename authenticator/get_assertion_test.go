package authenticator

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/ctaphid"
	"github.com/geesawra/f2do/safe"
)

func TestGetAssertionPINAuthorizedDiscoverableSuccess(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	if err := store.SetPIN([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	olderCredential := createAssertionCredential(t, store, "example.com")
	credential, err := store.CreateCredential(safe.CredentialParams{
		RPID:            "example.com",
		UserID:          []byte("second-user"),
		UserName:        "second@example.com",
		UserDisplayName: "Second User",
	})
	if err != nil {
		t.Fatal(err)
	}
	hash := bytes.Repeat([]byte{0x42}, sha256.Size)
	token := issueTestPINToken(t, store, safe.PermissionGetAssertion, "example.com")
	request := validGetAssertionRequest(hash, "example.com")
	authorizeGetAssertionRequest(request, token, hash)

	encoded, status := processGetAssertionRequest(t, a, request)
	if status != 0 {
		t.Fatalf("GetAssertion status = 0x%02x", status)
	}
	assertCanonicalCBOR(t, encoded)
	response := decodeGetAssertionResponse(t, encoded)
	assertAssertionResponse(t, response, credential, hash, "example.com", authDataFlagUserPresent|authDataFlagUserVerified, 1)
	if response.NumberOfCredentials != 2 {
		t.Fatalf("numberOfCredentials = %d, want 2", response.NumberOfCredentials)
	}
	if response.User == nil || !bytes.Equal(response.User.ID.Bytes(), credential.UserID) ||
		response.User.Name != credential.UserName || response.User.DisplayName != credential.UserDisplayName {
		t.Fatalf("user = %+v, want full verified user metadata", response.User)
	}
	assertAssertionResponseKeys(t, encoded, true, 2)

	nextEncoded, err := a.Process([]byte{byte(CommandGetNextAssertion)})
	if err != nil {
		t.Fatalf("GetNextAssertion: %v", err)
	}
	nextResponse := decodeGetAssertionResponse(t, nextEncoded)
	assertAssertionResponse(t, nextResponse, olderCredential, hash, "example.com", authDataFlagUserPresent|authDataFlagUserVerified, 1)
	if nextResponse.NumberOfCredentials != 0 {
		t.Fatalf("next numberOfCredentials = %d, want omitted", nextResponse.NumberOfCredentials)
	}
	assertAssertionResponseKeys(t, nextEncoded, true)

	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write(hash)
	if err := store.AuthorizePINToken(hash, mac.Sum(nil), safe.PermissionGetAssertion, "example.com", false); !errors.Is(err, safe.ErrTokenPermission) {
		t.Fatalf("permission after UP assertion = %v, want ErrTokenPermission", err)
	}

	// A configured PIN does not force UV in this profile. The second assertion
	// also demonstrates that the signature counter advances per assertion.
	encoded, status = processGetAssertionRequest(t, a, validGetAssertionRequest(hash, "example.com"))
	if status != 0 {
		t.Fatalf("unauthorized GetAssertion status = 0x%02x", status)
	}
	response = decodeGetAssertionResponse(t, encoded)
	assertAssertionResponse(t, response, credential, hash, "example.com", authDataFlagUserPresent, 2)
	if response.User == nil || !bytes.Equal(response.User.ID.Bytes(), credential.UserID) || response.User.Name != "" || response.User.DisplayName != "" {
		t.Fatalf("unverified user = %+v, want user ID only", response.User)
	}
	var envelope map[uint64]cbor.RawMessage
	if err := cbor.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	var user map[string]cbor.RawMessage
	if err := cbor.Unmarshal(envelope[4], &user); err != nil {
		t.Fatal(err)
	}
	if len(user) != 1 || user["id"] == nil {
		t.Fatalf("unverified user map = %v, want only id", user)
	}
}

func TestGetAssertionEmptyUserIDIsByteString(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	if _, err := store.CreateCredential(safe.CredentialParams{RPID: "example.com", UserID: []byte{}}); err != nil {
		t.Fatal(err)
	}
	encoded, status := processGetAssertionRequest(t, a, validGetAssertionRequest(bytes.Repeat([]byte{0x43}, sha256.Size), "example.com"))
	if status != 0 {
		t.Fatalf("status = 0x%02x", status)
	}
	var envelope map[uint64]cbor.RawMessage
	if err := cbor.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	var user map[string]cbor.RawMessage
	if err := cbor.Unmarshal(envelope[4], &user); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(user["id"], []byte{0x40}) {
		t.Fatalf("encoded empty user ID = %x, want empty CBOR byte string", user["id"])
	}
}

func TestGetAssertionAllowListSuccess(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	credential := createAssertionCredential(t, store, "example.com")
	hash := bytes.Repeat([]byte{0x24}, sha256.Size)
	request := validGetAssertionRequest(hash, "example.com")
	request[3] = []any{
		map[string]any{"type": "future-type", "id": credential.ID},
		map[string]any{"type": "public-key", "id": credential.ID, "transports": []string{"usb", "future"}},
	}
	request[4] = map[string]any{"futureExtension": []any{uint64(1)}}
	request[5] = map[string]any{"futureOption": uint64(17)}

	encoded, status := processGetAssertionRequest(t, a, request)
	if status != 0 {
		t.Fatalf("GetAssertion status = 0x%02x", status)
	}
	response := decodeGetAssertionResponse(t, encoded)
	assertAssertionResponse(t, response, credential, hash, "example.com", authDataFlagUserPresent, 1)
	if response.User != nil {
		t.Fatalf("allow-list response user = %+v, want omitted", response.User)
	}
	assertAssertionResponseKeys(t, encoded, false)
}

func TestGetAssertionRequestValidation(t *testing.T) {
	hash := bytes.Repeat([]byte{0x33}, sha256.Size)
	tests := []struct {
		name   string
		change func(map[int]any)
		want   byte
	}{
		{name: "missing RP ID", change: func(r map[int]any) { delete(r, 1) }, want: statusMissingParameter},
		{name: "missing client data hash", change: func(r map[int]any) { delete(r, 2) }, want: statusMissingParameter},
		{name: "RP ID type", change: func(r map[int]any) { r[1] = []byte("example.com") }, want: statusCBORUnexpectedType},
		{name: "empty RP ID", change: func(r map[int]any) { r[1] = "" }, want: statusInvalidParameter},
		{name: "client data hash type", change: func(r map[int]any) { r[2] = "hash" }, want: statusCBORUnexpectedType},
		{name: "client data hash length", change: func(r map[int]any) { r[2] = make([]byte, sha256.Size-1) }, want: statusInvalidParameter},
		{name: "allow list type", change: func(r map[int]any) { r[3] = map[string]any{} }, want: statusCBORUnexpectedType},
		{name: "allow-list descriptor type", change: func(r map[int]any) { r[3] = []any{"credential"} }, want: statusCBORUnexpectedType},
		{name: "allow-list member missing", change: func(r map[int]any) { r[3] = []any{map[string]any{"type": "public-key"}} }, want: statusCBORUnexpectedType},
		{name: "allow-list ID type", change: func(r map[int]any) {
			r[3] = []any{map[string]any{"type": "public-key", "id": "credential"}}
		}, want: statusCBORUnexpectedType},
		{name: "allow-list transports type", change: func(r map[int]any) {
			r[3] = []any{map[string]any{"type": "public-key", "id": []byte("credential"), "transports": "usb"}}
		}, want: statusCBORUnexpectedType},
		{name: "allow-list transport member type", change: func(r map[int]any) {
			r[3] = []any{map[string]any{"type": "public-key", "id": []byte("credential"), "transports": []any{uint64(1)}}}
		}, want: statusCBORUnexpectedType},
		{name: "extensions type", change: func(r map[int]any) { r[4] = []any{} }, want: statusCBORUnexpectedType},
		{name: "options type", change: func(r map[int]any) { r[5] = []any{} }, want: statusCBORUnexpectedType},
		{name: "up type", change: func(r map[int]any) { r[5] = map[string]any{"up": uint64(1)} }, want: statusCBORUnexpectedType},
		{name: "uv type", change: func(r map[int]any) { r[5] = map[string]any{"uv": "true"} }, want: statusCBORUnexpectedType},
		{name: "built-in UV", change: func(r map[int]any) { r[5] = map[string]any{"uv": true} }, want: statusInvalidOption},
		{name: "rk unsupported", change: func(r map[int]any) { r[5] = map[string]any{"rk": false} }, want: statusUnsupportedOption},
		{name: "PIN parameter type", change: func(r map[int]any) { r[6] = "authentication" }, want: statusCBORUnexpectedType},
		{name: "PIN protocol missing", change: func(r map[int]any) { r[6] = bytes.Repeat([]byte{1}, sha256.Size) }, want: statusMissingParameter},
		{name: "PIN protocol unsupported", change: func(r map[int]any) {
			r[6] = bytes.Repeat([]byte{1}, sha256.Size)
			r[7] = uint64(1)
		}, want: statusInvalidParameter},
		{name: "PIN protocol type", change: func(r map[int]any) {
			r[6] = bytes.Repeat([]byte{1}, sha256.Size)
			r[7] = "two"
		}, want: statusCBORUnexpectedType},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := safe.NewMemory()
			a := newTestAuthenticator(t, store)
			credential := createAssertionCredential(t, store, "example.com")
			request := validGetAssertionRequest(hash, "example.com")
			request[3] = []any{map[string]any{"type": "public-key", "id": credential.ID}}
			test.change(request)
			_, status := processGetAssertionRequest(t, a, request)
			if status != test.want {
				t.Fatalf("status = 0x%02x, want 0x%02x", status, test.want)
			}
		})
	}
}

func TestGetAssertionValidatesEveryAllowListDescriptor(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	credential := createAssertionCredential(t, store, "example.com")
	request := validGetAssertionRequest(bytes.Repeat([]byte{0x38}, sha256.Size), "example.com")
	request[3] = []any{
		map[string]any{"type": "public-key", "id": credential.ID},
		map[string]any{"type": "public-key", "id": "invalid"},
	}
	if _, status := processGetAssertionRequest(t, a, request); status != statusCBORUnexpectedType {
		t.Fatalf("status = 0x%02x, want 0x%02x", status, statusCBORUnexpectedType)
	}
}

func TestGetAssertionStrictCBOR(t *testing.T) {
	a := newTestAuthenticator(t, safe.NewMemory())
	tests := []struct {
		name string
		raw  []byte
		want byte
	}{
		{name: "trailing", raw: []byte{0xa0, 0xa0}, want: statusInvalidCBOR},
		{name: "duplicate", raw: []byte{0xa2, 0x01, 0x60, 0x01, 0x60}, want: statusInvalidCBOR},
		{name: "tag", raw: []byte{0xc1, 0xa0}, want: statusInvalidCBOR},
		{name: "indefinite", raw: []byte{0xbf, 0xff}, want: statusInvalidCBOR},
		{name: "noncanonical", raw: []byte{0xa1, 0x18, 0x01, 0x60}, want: statusInvalidCBOR},
		{name: "nonmap", raw: []byte{0x80}, want: statusCBORUnexpectedType},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, status := processRawGetAssertion(a, test.raw)
			if status != test.want {
				t.Fatalf("status = 0x%02x, want 0x%02x", status, test.want)
			}
		})
	}
}

func TestGetAssertionIgnoresUnknownTopLevelKeyTypes(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	createAssertionCredential(t, store, "example.com")
	request := map[any]any{
		1:         "example.com",
		2:         bytes.Repeat([]byte{0x3a}, sha256.Size),
		"future":  float32(1.5),
		int64(-1): "ignored",
	}
	if _, status := processGetAssertionRequest(t, a, request); status != 0 {
		t.Fatalf("status = 0x%02x", status)
	}
}

func TestGetAssertionZeroLengthPINProbe(t *testing.T) {
	hash := bytes.Repeat([]byte{0x44}, sha256.Size)

	t.Run("PIN not set", func(t *testing.T) {
		a := newTestAuthenticator(t, safe.NewMemory())
		request := validGetAssertionRequest(hash, "example.com")
		request[6] = []byte{}
		if _, status := processGetAssertionRequest(t, a, request); status != statusPINNotSet {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusPINNotSet)
		}
	})

	t.Run("PIN set", func(t *testing.T) {
		store := safe.NewMemory()
		a := newTestAuthenticator(t, store)
		if err := store.SetPIN([]byte("1234")); err != nil {
			t.Fatal(err)
		}
		request := validGetAssertionRequest(hash, "example.com")
		request[6] = []byte{}
		if _, status := processGetAssertionRequest(t, a, request); status != statusPINInvalid {
			t.Fatalf("status = 0x%02x, want 0x%02x", status, statusPINInvalid)
		}
	})
}

func TestGetAssertionNoCredentials(t *testing.T) {
	hash := bytes.Repeat([]byte{0x45}, sha256.Size)
	tests := []struct {
		name  string
		setup func(*testing.T, *safe.Memory) map[int]any
	}{
		{name: "no discoverable credential", setup: func(t *testing.T, store *safe.Memory) map[int]any {
			return validGetAssertionRequest(hash, "example.com")
		}},
		{name: "empty allow list", setup: func(t *testing.T, store *safe.Memory) map[int]any {
			createAssertionCredential(t, store, "example.com")
			request := validGetAssertionRequest(hash, "example.com")
			request[3] = []any{}
			return request
		}},
		{name: "unknown credential", setup: func(t *testing.T, store *safe.Memory) map[int]any {
			request := validGetAssertionRequest(hash, "example.com")
			request[3] = []any{map[string]any{"type": "public-key", "id": bytes.Repeat([]byte{0xff}, 32)}}
			return request
		}},
		{name: "wrong RP binding", setup: func(t *testing.T, store *safe.Memory) map[int]any {
			credential := createAssertionCredential(t, store, "other.example")
			request := validGetAssertionRequest(hash, "example.com")
			request[3] = []any{map[string]any{"type": "public-key", "id": credential.ID}}
			return request
		}},
		{name: "unsupported credential type", setup: func(t *testing.T, store *safe.Memory) map[int]any {
			credential := createAssertionCredential(t, store, "example.com")
			request := validGetAssertionRequest(hash, "example.com")
			request[3] = []any{map[string]any{"type": "future-type", "id": credential.ID}}
			return request
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := safe.NewMemory()
			a := newTestAuthenticator(t, store)
			if _, status := processGetAssertionRequest(t, a, test.setup(t, store)); status != statusNoCredentials {
				t.Fatalf("status = 0x%02x, want 0x%02x", status, statusNoCredentials)
			}
		})
	}
}

func TestGetAssertionPreflightFlagsAndTokenConsumption(t *testing.T) {
	hash := bytes.Repeat([]byte{0x46}, sha256.Size)
	tests := []struct {
		name         string
		withPIN      bool
		up           bool
		wantFlags    byte
		wantConsumed bool
	}{
		{name: "unverified UP", up: true, wantFlags: authDataFlagUserPresent},
		{name: "unverified preflight", up: false, wantFlags: 0},
		{name: "verified UP", withPIN: true, up: true, wantFlags: authDataFlagUserPresent | authDataFlagUserVerified, wantConsumed: true},
		{name: "verified preflight", withPIN: true, up: false, wantFlags: authDataFlagUserVerified},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := safe.NewMemory()
			a := newTestAuthenticator(t, store)
			credential := createAssertionCredential(t, store, "example.com")
			request := validGetAssertionRequest(hash, "example.com")
			request[5] = map[string]any{"up": test.up}
			var token []byte
			if test.withPIN {
				if err := store.SetPIN([]byte("1234")); err != nil {
					t.Fatal(err)
				}
				token = issueTestPINToken(t, store, safe.PermissionGetAssertion, "example.com")
				authorizeGetAssertionRequest(request, token, hash)
				request[5] = map[string]any{"up": test.up, "uv": true}
			}

			encoded, status := processGetAssertionRequest(t, a, request)
			if status != 0 {
				t.Fatalf("status = 0x%02x", status)
			}
			response := decodeGetAssertionResponse(t, encoded)
			assertAssertionResponse(t, response, credential, hash, "example.com", test.wantFlags, 1)

			if test.withPIN {
				mac := hmac.New(sha256.New, token)
				_, _ = mac.Write(hash)
				err := store.AuthorizePINToken(hash, mac.Sum(nil), safe.PermissionGetAssertion, "example.com", false)
				if test.wantConsumed && !errors.Is(err, safe.ErrTokenPermission) {
					t.Fatalf("consumed token error = %v, want ErrTokenPermission", err)
				}
				if !test.wantConsumed && err != nil {
					t.Fatalf("preflight consumed token: %v", err)
				}
			}
		})
	}
}

func TestGetAssertionPINAuthorizationFailures(t *testing.T) {
	hash := bytes.Repeat([]byte{0x47}, sha256.Size)
	tests := []struct {
		name        string
		permissions safe.TokenPermission
		tokenRP     string
		mutateAuth  bool
	}{
		{name: "missing GA permission", permissions: safe.PermissionMakeCredential, tokenRP: "example.com"},
		{name: "wrong RP binding", permissions: safe.PermissionGetAssertion, tokenRP: "other.example"},
		{name: "invalid authentication", permissions: safe.PermissionGetAssertion, tokenRP: "example.com", mutateAuth: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := safe.NewMemory()
			a := newTestAuthenticator(t, store)
			if err := store.SetPIN([]byte("1234")); err != nil {
				t.Fatal(err)
			}
			createAssertionCredential(t, store, "example.com")
			token := issueTestPINToken(t, store, test.permissions, test.tokenRP)
			request := validGetAssertionRequest(hash, "example.com")
			authorizeGetAssertionRequest(request, token, hash)
			if test.mutateAuth {
				request[6].([]byte)[0] ^= 0xff
			}
			if _, status := processGetAssertionRequest(t, a, request); status != statusPINAuthInvalid {
				t.Fatalf("status = 0x%02x, want 0x%02x", status, statusPINAuthInvalid)
			}
		})
	}
}

func createAssertionCredential(t *testing.T, store *safe.Memory, rpID string) safe.Credential {
	t.Helper()
	credential, err := store.CreateCredential(safe.CredentialParams{
		RPID:            rpID,
		UserID:          []byte("user-id"),
		UserName:        "user@example.com",
		UserDisplayName: "Test User",
	})
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

func validGetAssertionRequest(clientDataHash []byte, rpID string) map[int]any {
	return map[int]any{
		1: rpID,
		2: clientDataHash,
	}
}

func authorizeGetAssertionRequest(request map[int]any, token, clientDataHash []byte) {
	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write(clientDataHash)
	request[6] = mac.Sum(nil)
	request[7] = pinUVAuthProtocol2
}

func processGetAssertionRequest(t *testing.T, a *Authenticator, request any) ([]byte, byte) {
	t.Helper()
	return processRawGetAssertion(a, testMarshal(t, request))
}

func processRawGetAssertion(a *Authenticator, request []byte) ([]byte, byte) {
	payload := append([]byte{byte(CommandGetAssertion)}, request...)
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

func decodeGetAssertionResponse(t *testing.T, encoded []byte) getAssertionResponse {
	t.Helper()
	var response getAssertionResponse
	if err := cbor.Unmarshal(encoded, &response); err != nil {
		t.Fatal(err)
	}
	return response
}

func assertAssertionResponse(
	t *testing.T,
	response getAssertionResponse,
	credential safe.Credential,
	clientDataHash []byte,
	rpID string,
	wantFlags byte,
	wantCounter uint32,
) {
	t.Helper()
	if response.Credential.Type != publicKeyCredentialType || !bytes.Equal(response.Credential.ID, credential.ID) {
		t.Fatalf("credential = %+v, want ID %x", response.Credential, credential.ID)
	}
	if len(response.AuthData) != sha256.Size+1+4 {
		t.Fatalf("authenticator data length = %d, want 37", len(response.AuthData))
	}
	rpIDHash := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(response.AuthData[:sha256.Size], rpIDHash[:]) {
		t.Fatalf("RP ID hash = %x, want %x", response.AuthData[:sha256.Size], rpIDHash)
	}
	if response.AuthData[sha256.Size] != wantFlags {
		t.Fatalf("flags = 0x%02x, want 0x%02x", response.AuthData[sha256.Size], wantFlags)
	}
	if counter := binary.BigEndian.Uint32(response.AuthData[sha256.Size+1:]); counter != wantCounter {
		t.Fatalf("counter = %d, want %d", counter, wantCounter)
	}
	signed := append(append([]byte(nil), response.AuthData...), clientDataHash...)
	digest := sha256.Sum256(signed)
	if !ecdsa.VerifyASN1(&credential.PublicKey, digest[:], response.Signature) {
		t.Fatal("assertion signature did not verify")
	}
}

func assertAssertionResponseKeys(t *testing.T, encoded []byte, wantUser bool, wantCount ...uint64) {
	t.Helper()
	var envelope map[uint64]cbor.RawMessage
	if err := cbor.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope[1] == nil || envelope[2] == nil || envelope[3] == nil {
		t.Fatalf("response omits required member: %v", envelope)
	}
	if (envelope[4] != nil) != wantUser {
		t.Fatalf("user presence = %t, want %t", envelope[4] != nil, wantUser)
	}
	if len(wantCount) == 0 {
		if envelope[5] != nil {
			t.Fatal("response contains numberOfCredentials")
		}
		return
	}
	var count uint64
	if err := cbor.Unmarshal(envelope[5], &count); err != nil {
		t.Fatalf("decode numberOfCredentials: %v", err)
	}
	if count != wantCount[0] {
		t.Fatalf("numberOfCredentials = %d, want %d", count, wantCount[0])
	}
}
