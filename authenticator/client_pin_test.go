package authenticator

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/ctaphid"
	"github.com/geesawra/f2do/safe"
)

type testAgreementKey struct {
	KTY uint64 `cbor:"1,keyasint"`
	Alg int64  `cbor:"3,keyasint"`
	Crv uint64 `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

type testProtocol2Client struct {
	private *ecdh.PrivateKey
	shared  []byte
}

func TestClientPINKeyAgreementCOSEEncoding(t *testing.T) {
	a := newTestAuthenticator(t, safe.NewMemory())
	response, status := processTestCommand(t, a, map[int]any{1: pinUVAuthProtocol2, 2: clientPINGetKeyAgreement})
	if status != 0 {
		t.Fatalf("get key agreement status = 0x%02x", status)
	}
	var envelope map[uint64]cbor.RawMessage
	if err := cbor.Unmarshal(response, &envelope); err != nil {
		t.Fatal(err)
	}
	if len(envelope) != 1 {
		t.Fatalf("key agreement response fields = %d, want 1", len(envelope))
	}
	var key map[int64]cbor.RawMessage
	if err := cbor.Unmarshal(envelope[1], &key); err != nil {
		t.Fatal(err)
	}
	if len(key) != 5 {
		t.Fatalf("COSE key fields = %d, want 5", len(key))
	}
	for _, label := range []int64{1, 3, -1, -2, -3} {
		if _, ok := key[label]; !ok {
			t.Fatalf("COSE key omitted label %d", label)
		}
	}
	var decoded testAgreementKey
	if err := cbor.Unmarshal(envelope[1], &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.KTY != 2 || decoded.Alg != -25 || decoded.Crv != 1 || len(decoded.X) != 32 || len(decoded.Y) != 32 {
		t.Fatalf("COSE key = %+v", decoded)
	}
}

func TestClientPINProtocol2RoundTrip(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)

	retriesResponse, status := processTestCommand(t, a, map[int]any{2: clientPINGetRetries})
	if status != 0 {
		t.Fatalf("get retries status = 0x%02x", status)
	}
	var retries map[uint64]uint64
	if err := cbor.Unmarshal(retriesResponse, &retries); err != nil {
		t.Fatal(err)
	}
	if retries[3] != uint64(safe.DefaultPINRetries) {
		t.Fatalf("PIN retries = %d, want %d", retries[3], safe.DefaultPINRetries)
	}

	setTestPIN(t, a, "1234")
	state, err := store.PINState()
	if err != nil {
		t.Fatal(err)
	}
	if !state.Set {
		t.Fatal("PIN was not stored")
	}

	infoData, err := a.Process([]byte{byte(CommandGetInfo)})
	if err != nil {
		t.Fatal(err)
	}
	var info getInfoResp
	if err := cbor.Unmarshal(infoData, &info); err != nil {
		t.Fatal(err)
	}
	if !info.Options["clientPin"] || !info.Options["pinUvAuthToken"] || info.MinPINLength != minimumPINLength {
		t.Fatalf("GetInfo after PIN setup = %+v", info)
	}

	token := getTestToken(t, a, "1234", permissionMakeCredential|permissionGetAssertion, "example.com")
	message := bytes.Repeat([]byte{0x5a}, sha256.Size)
	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write(message)
	if err := store.AuthorizePINToken(message, mac.Sum(nil), safe.PermissionMakeCredential, "example.com", false); err != nil {
		t.Fatalf("authorize makeCredential: %v", err)
	}
	if err := store.AuthorizePINToken(message, mac.Sum(nil), safe.PermissionGetAssertion, "example.com", false); err != nil {
		t.Fatalf("authorize getAssertion: %v", err)
	}

	_ = newTestAuthenticator(t, store)
	if err := store.AuthorizePINToken(message, mac.Sum(nil), safe.PermissionMakeCredential, "example.com", false); !errors.Is(err, safe.ErrTokenInvalid) {
		t.Fatalf("token after power cycle error = %v, want ErrTokenInvalid", err)
	}
	state, err = store.PINState()
	if err != nil {
		t.Fatal(err)
	}
	if !state.Set || state.Retries != safe.DefaultPINRetries {
		t.Fatalf("PIN state after power cycle = %+v", state)
	}
}

func TestClientPINProtocol2Crypto(t *testing.T) {
	privateBytes := make([]byte, 32)
	privateBytes[31] = 1
	private, err := ecdh.P256().NewPrivateKey(privateBytes)
	if err != nil {
		t.Fatal(err)
	}
	peerBytes := make([]byte, 32)
	peerBytes[31] = 2
	peerPrivate, err := ecdh.P256().NewPrivateKey(peerBytes)
	if err != nil {
		t.Fatal(err)
	}
	protocol := &pinUvAuthProtocol2{private: private}
	peer := agreementFromPublicKey(peerPrivate.PublicKey())
	shared, err := protocol.decapsulate(peer)
	if err != nil {
		t.Fatal(err)
	}
	z, err := peerPrivate.ECDH(private.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	wantHMAC, err := hkdf.Key(sha256.New, z, make([]byte, sha256.Size), "CTAP2 HMAC key", sha256.Size)
	if err != nil {
		t.Fatal(err)
	}
	wantAES, err := hkdf.Key(sha256.New, z, make([]byte, sha256.Size), "CTAP2 AES key", sha256.Size)
	if err != nil {
		t.Fatal(err)
	}
	wantShared := append(wantHMAC, wantAES...)
	if !bytes.Equal(shared, wantShared) {
		t.Fatal("protocol 2 shared secret mismatch")
	}

	plaintext := bytes.Repeat([]byte{0x42}, 32)
	first, err := protocol.encrypt(shared, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	second, err := protocol.encrypt(shared, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != aes.BlockSize+len(plaintext) || bytes.Equal(first, second) {
		t.Fatal("protocol 2 encryption did not include a fresh random IV")
	}
	decrypted, err := protocol.decrypt(shared, first)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatal("protocol 2 encryption round trip mismatch")
	}
	if _, err := protocol.decapsulate(keyAgreementKey{KTY: 2, Alg: -25, Crv: 1, X: make([]byte, 32), Y: make([]byte, 32)}); err == nil {
		t.Fatal("off-curve key agreement point was accepted")
	}
}

func TestClientPINRequestValidation(t *testing.T) {
	a := newTestAuthenticator(t, safe.NewMemory())
	canonical := testMarshal(t, map[int]any{2: clientPINGetRetries})
	cases := []struct {
		name string
		data []byte
		want byte
	}{
		{name: "empty", data: nil, want: statusInvalidCBOR},
		{name: "trailing", data: append(canonical, 0x00), want: statusInvalidCBOR},
		{name: "duplicate", data: []byte{0xa2, 0x02, 0x01, 0x02, 0x02}, want: statusInvalidCBOR},
		{name: "tag", data: []byte{0xd9, 0xd9, 0xf7, 0xa1, 0x02, 0x01}, want: statusInvalidCBOR},
		{name: "indefinite map", data: []byte{0xbf, 0x02, 0x01, 0xff}, want: statusInvalidCBOR},
		{name: "noncanonical order", data: []byte{0xa2, 0x02, 0x01, 0x01, 0x02}, want: statusInvalidCBOR},
		{name: "noncanonical integer", data: []byte{0xa1, 0x18, 0x02, 0x01}, want: statusInvalidCBOR},
		{name: "top-level array", data: []byte{0x80}, want: statusCBORUnexpectedType},
		{name: "missing subcommand", data: testMarshal(t, map[int]any{}), want: statusMissingParameter},
		{name: "wrong subcommand type", data: testMarshal(t, map[int]any{2: "one"}), want: statusCBORUnexpectedType},
		{name: "unknown subcommand", data: testMarshal(t, map[int]any{2: 0xff}), want: statusInvalidSubcommand},
		{name: "get key missing protocol", data: testMarshal(t, map[int]any{2: clientPINGetKeyAgreement}), want: statusMissingParameter},
		{name: "unsupported protocol", data: testMarshal(t, map[int]any{1: 1, 2: clientPINGetKeyAgreement}), want: statusInvalidParameter},
		{name: "set PIN missing before unsupported protocol", data: testMarshal(t, map[int]any{1: 1, 2: clientPINSetPIN}), want: statusMissingParameter},
		{name: "token missing before unsupported protocol", data: testMarshal(t, map[int]any{1: 1, 2: clientPINGetTokenWithPINAndPermissions, 9: permissionMakeCredential}), want: statusMissingParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, status := processRawTestCommand(a, tc.data)
			if status != tc.want {
				t.Fatalf("status = 0x%02x, want 0x%02x", status, tc.want)
			}
		})
	}

	response, status := processTestCommand(t, a, map[int]any{2: clientPINGetRetries, 99: "ignored"})
	if status != 0 || len(response) == 0 {
		t.Fatalf("unknown top-level parameter status = 0x%02x, response = %x", status, response)
	}
}

func TestClientPINSetPINValidation(t *testing.T) {
	tests := []struct {
		name   string
		pin    []byte
		mutate func(map[int]any)
		want   byte
	}{
		{name: "short PIN", pin: []byte("abc"), want: statusPINPolicyViolation},
		{name: "invalid UTF-8", pin: []byte{0xff, 0xff, 0xff, 0xff}, want: statusPINPolicyViolation},
		{name: "wrong authentication", pin: []byte("1234"), mutate: func(request map[int]any) { request[4] = make([]byte, sha256.Size) }, want: statusPINAuthInvalid},
		{name: "wrong plaintext length", pin: []byte("1234"), mutate: func(request map[int]any) { request[5] = bytes.Repeat([]byte{0x11}, 32); request[4] = nil }, want: statusInvalidParameter},
		{name: "PIN over 63 bytes", pin: bytes.Repeat([]byte{'a'}, 64), want: statusPINPolicyViolation},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestAuthenticator(t, safe.NewMemory())
			client := establishTestProtocol2(t, a)
			padded := make([]byte, 64)
			copy(padded, tc.pin)
			encrypted := testEncrypt(t, client.shared, padded)
			request := map[int]any{
				1: pinUVAuthProtocol2,
				2: clientPINSetPIN,
				3: client.platformKey(),
				4: testAuthenticate(client.shared, encrypted),
				5: encrypted,
			}
			if tc.mutate != nil {
				tc.mutate(request)
				if request[4] == nil {
					request[4] = testAuthenticate(client.shared, request[5].([]byte))
				}
			}
			_, status := processTestCommand(t, a, request)
			if status != tc.want {
				t.Fatalf("status = 0x%02x, want 0x%02x", status, tc.want)
			}
		})
	}

	a := newTestAuthenticator(t, safe.NewMemory())
	client := establishTestProtocol2(t, a)
	request := validSetPINRequest(t, client, "1234")
	key := request[3].(map[int]any)
	key[4] = true
	_, status := processTestCommand(t, a, request)
	if status != statusInvalidParameter {
		t.Fatalf("extra key agreement member status = 0x%02x, want 0x%02x", status, statusInvalidParameter)
	}

	a = newTestAuthenticator(t, safe.NewMemory())
	client = establishTestProtocol2(t, a)
	request = validSetPINRequest(t, client, "1234")
	request[3] = "not a COSE key"
	_, status = processTestCommand(t, a, request)
	if status != statusCBORUnexpectedType {
		t.Fatalf("wrong key agreement type status = 0x%02x, want 0x%02x", status, statusCBORUnexpectedType)
	}

	a = newTestAuthenticator(t, safe.NewMemory())
	client = establishTestProtocol2(t, a)
	request = validSetPINRequest(t, client, "1234")
	request[3] = map[int]any{1: 2, 3: -25, -1: 1, -2: make([]byte, 32), -3: make([]byte, 32)}
	_, status = processTestCommand(t, a, request)
	if status != statusInvalidParameter {
		t.Fatalf("off-curve key agreement status = 0x%02x, want 0x%02x", status, statusInvalidParameter)
	}

	a = newTestAuthenticator(t, safe.NewMemory())
	setTestPIN(t, a, "1234")
	client = establishTestProtocol2(t, a)
	_, status = processTestCommand(t, a, validSetPINRequest(t, client, "5678"))
	if status != statusPINAuthInvalid {
		t.Fatalf("second setPIN status = 0x%02x, want 0x%02x", status, statusPINAuthInvalid)
	}
}

func TestClientPINTokenPermissions(t *testing.T) {
	tests := []struct {
		name        string
		permissions uint64
		includeRPID bool
		want        byte
	}{
		{name: "zero", permissions: 0, includeRPID: true, want: statusInvalidParameter},
		{name: "unsupported defined", permissions: permissionCredentialMgmt, want: statusUnauthorizedPermission},
		{name: "missing RP", permissions: permissionMakeCredential, want: statusMissingParameter},
		{name: "missing RP before unsupported permission", permissions: permissionMakeCredential | permissionCredentialMgmt, want: statusMissingParameter},
		{name: "undefined ignored", permissions: 0x40, want: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := newTestAuthenticator(t, safe.NewMemory())
			setTestPIN(t, a, "1234")
			client := establishTestProtocol2(t, a)
			request := validTokenRequest(t, client, "1234", tc.permissions)
			if tc.includeRPID {
				request[10] = "example.com"
			}
			_, status := processTestCommand(t, a, request)
			if status != tc.want {
				t.Fatalf("status = 0x%02x, want 0x%02x", status, tc.want)
			}
		})
	}

	a := newTestAuthenticator(t, safe.NewMemory())
	client := establishTestProtocol2(t, a)
	request := validTokenRequest(t, client, "1234", permissionMakeCredential)
	request[10] = "example.com"
	_, status := processTestCommand(t, a, request)
	if status != statusPINNotSet {
		t.Fatalf("token without configured PIN status = 0x%02x, want 0x%02x", status, statusPINNotSet)
	}
}

func TestClientPINRetryAndPowerCycleBehavior(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	setTestPIN(t, a, "1234")

	keyBefore, status := processTestCommand(t, a, map[int]any{1: pinUVAuthProtocol2, 2: clientPINGetKeyAgreement})
	if status != 0 {
		t.Fatalf("get key before failed PIN status = 0x%02x", status)
	}
	if got := failedPINAttempt(t, a); got != statusPINInvalid {
		t.Fatalf("attempt 1 status = 0x%02x, want 0x%02x", got, statusPINInvalid)
	}
	keyAfter, status := processTestCommand(t, a, map[int]any{1: pinUVAuthProtocol2, 2: clientPINGetKeyAgreement})
	if status != 0 {
		t.Fatalf("get key after failed PIN status = 0x%02x", status)
	}
	if bytes.Equal(keyBefore, keyAfter) {
		t.Fatal("PIN key agreement key did not rotate after an incorrect PIN")
	}
	for attempt, want := range []byte{statusPINInvalid, statusPINAuthBlocked} {
		if got := failedPINAttempt(t, a); got != want {
			t.Fatalf("attempt %d status = 0x%02x, want 0x%02x", attempt+2, got, want)
		}
	}
	state, err := store.PINState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Retries != 5 {
		t.Fatalf("retries after temporary block = %d, want 5", state.Retries)
	}
	if got := failedPINAttempt(t, a); got != statusPINAuthBlocked {
		t.Fatalf("attempt while temporarily blocked = 0x%02x, want 0x%02x", got, statusPINAuthBlocked)
	}
	state, _ = store.PINState()
	if state.Retries != 5 {
		t.Fatalf("temporarily blocked attempt decremented retries to %d", state.Retries)
	}
	retriesData, status := processTestCommand(t, a, map[int]any{2: clientPINGetRetries})
	if status != 0 {
		t.Fatalf("get retries status = 0x%02x", status)
	}
	var retries struct {
		Retries    uint8 `cbor:"3,keyasint"`
		PowerCycle bool  `cbor:"4,keyasint"`
	}
	if err := cbor.Unmarshal(retriesData, &retries); err != nil {
		t.Fatal(err)
	}
	if retries.Retries != 5 || !retries.PowerCycle {
		t.Fatalf("get retries response = %+v", retries)
	}

	a = newTestAuthenticator(t, store)
	for attempt, want := range []byte{statusPINInvalid, statusPINInvalid, statusPINAuthBlocked} {
		if got := failedPINAttempt(t, a); got != want {
			t.Fatalf("post-cycle attempt %d status = 0x%02x, want 0x%02x", attempt+1, got, want)
		}
	}
	a = newTestAuthenticator(t, store)
	if got := failedPINAttempt(t, a); got != statusPINInvalid {
		t.Fatalf("seventh attempt status = 0x%02x, want 0x%02x", got, statusPINInvalid)
	}
	if got := failedPINAttempt(t, a); got != statusPINBlocked {
		t.Fatalf("eighth attempt status = 0x%02x, want 0x%02x", got, statusPINBlocked)
	}
	a = newTestAuthenticator(t, store)
	client := establishTestProtocol2(t, a)
	request := validTokenRequest(t, client, "1234", permissionMakeCredential)
	request[10] = "example.com"
	_, status = processTestCommand(t, a, request)
	if status != statusPINBlocked {
		t.Fatalf("correct PIN after permanent block status = 0x%02x, want 0x%02x", status, statusPINBlocked)
	}
}

func TestClientPINMalformedEncryptedHashCountsAsAttempt(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	setTestPIN(t, a, "1234")
	client := establishTestProtocol2(t, a)
	request := validTokenRequest(t, client, "1234", permissionMakeCredential)
	request[6] = []byte{0x01}
	request[10] = "example.com"
	_, status := processTestCommand(t, a, request)
	if status != statusPINInvalid {
		t.Fatalf("malformed encrypted PIN hash status = 0x%02x, want 0x%02x", status, statusPINInvalid)
	}
	state, err := store.PINState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Retries != safe.DefaultPINRetries-1 {
		t.Fatalf("retries after malformed encrypted PIN hash = %d, want %d", state.Retries, safe.DefaultPINRetries-1)
	}
}

func TestClientPINCorrectAttemptResetsRetries(t *testing.T) {
	store := safe.NewMemory()
	a := newTestAuthenticator(t, store)
	setTestPIN(t, a, "1234")
	if got := failedPINAttempt(t, a); got != statusPINInvalid {
		t.Fatalf("first failed attempt status = 0x%02x", got)
	}
	if got := failedPINAttempt(t, a); got != statusPINInvalid {
		t.Fatalf("second failed attempt status = 0x%02x", got)
	}
	_ = getTestToken(t, a, "1234", permissionMakeCredential, "example.com")
	state, err := store.PINState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Retries != safe.DefaultPINRetries {
		t.Fatalf("retries after correct PIN = %d, want %d", state.Retries, safe.DefaultPINRetries)
	}
	if got := failedPINAttempt(t, a); got != statusPINInvalid {
		t.Fatalf("failure after correct PIN status = 0x%02x, want 0x%02x", got, statusPINInvalid)
	}
}

func newTestAuthenticator(t *testing.T, store safe.Safe) *Authenticator {
	t.Helper()
	a, err := New(store, nil, WithUserPresence(TimedUserPresence{}))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func setTestPIN(t *testing.T, a *Authenticator, pin string) {
	t.Helper()
	client := establishTestProtocol2(t, a)
	_, status := processTestCommand(t, a, validSetPINRequest(t, client, pin))
	if status != 0 {
		t.Fatalf("set PIN status = 0x%02x", status)
	}
}

func getTestToken(t *testing.T, a *Authenticator, pin string, permissions uint64, rpID string) []byte {
	t.Helper()
	client := establishTestProtocol2(t, a)
	request := validTokenRequest(t, client, pin, permissions)
	request[10] = rpID
	response, status := processTestCommand(t, a, request)
	if status != 0 {
		t.Fatalf("get PIN token status = 0x%02x", status)
	}
	var envelope struct {
		Token []byte `cbor:"2,keyasint"`
	}
	if err := cbor.Unmarshal(response, &envelope); err != nil {
		t.Fatal(err)
	}
	token := testDecrypt(t, client.shared, envelope.Token)
	if len(token) != sha256.Size {
		t.Fatalf("PIN/UV token length = %d, want %d", len(token), sha256.Size)
	}
	return token
}

func failedPINAttempt(t *testing.T, a *Authenticator) byte {
	t.Helper()
	client := establishTestProtocol2(t, a)
	request := validTokenRequest(t, client, "wrong", permissionMakeCredential)
	request[10] = "example.com"
	_, status := processTestCommand(t, a, request)
	return status
}

func establishTestProtocol2(t *testing.T, a *Authenticator) *testProtocol2Client {
	t.Helper()
	response, status := processTestCommand(t, a, map[int]any{1: pinUVAuthProtocol2, 2: clientPINGetKeyAgreement})
	if status != 0 {
		t.Fatalf("get key agreement status = 0x%02x", status)
	}
	var envelope struct {
		Key testAgreementKey `cbor:"1,keyasint"`
	}
	if err := cbor.Unmarshal(response, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Key.KTY != 2 || envelope.Key.Alg != -25 || envelope.Key.Crv != 1 ||
		len(envelope.Key.X) != 32 || len(envelope.Key.Y) != 32 {
		t.Fatalf("invalid authenticator key agreement response: %+v", envelope.Key)
	}
	encoded := make([]byte, 65)
	encoded[0] = 0x04
	copy(encoded[1:33], envelope.Key.X)
	copy(encoded[33:], envelope.Key.Y)
	peer, err := ecdh.P256().NewPublicKey(encoded)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	z, err := private.ECDH(peer)
	if err != nil {
		t.Fatal(err)
	}
	hmacKey, err := hkdf.Key(sha256.New, z, make([]byte, sha256.Size), "CTAP2 HMAC key", sha256.Size)
	if err != nil {
		t.Fatal(err)
	}
	aesKey, err := hkdf.Key(sha256.New, z, make([]byte, sha256.Size), "CTAP2 AES key", sha256.Size)
	if err != nil {
		t.Fatal(err)
	}
	return &testProtocol2Client{private: private, shared: append(hmacKey, aesKey...)}
}

func (c *testProtocol2Client) platformKey() map[int]any {
	encoded := c.private.PublicKey().Bytes()
	return map[int]any{
		1:  uint64(2),
		3:  int64(-25),
		-1: uint64(1),
		-2: encoded[1:33],
		-3: encoded[33:],
	}
}

func agreementFromPublicKey(public *ecdh.PublicKey) keyAgreementKey {
	encoded := public.Bytes()
	return keyAgreementKey{
		KTY: 2,
		Alg: -25,
		Crv: 1,
		X:   encoded[1:33],
		Y:   encoded[33:],
	}
}

func validSetPINRequest(t *testing.T, client *testProtocol2Client, pin string) map[int]any {
	t.Helper()
	padded := make([]byte, 64)
	copy(padded, []byte(pin))
	encrypted := testEncrypt(t, client.shared, padded)
	return map[int]any{
		1: pinUVAuthProtocol2,
		2: clientPINSetPIN,
		3: client.platformKey(),
		4: testAuthenticate(client.shared, encrypted),
		5: encrypted,
	}
}

func validTokenRequest(t *testing.T, client *testProtocol2Client, pin string, permissions uint64) map[int]any {
	t.Helper()
	digest := sha256.Sum256([]byte(pin))
	return map[int]any{
		1: pinUVAuthProtocol2,
		2: clientPINGetTokenWithPINAndPermissions,
		3: client.platformKey(),
		6: testEncrypt(t, client.shared, digest[:safe.PINHashSize]),
		9: permissions,
	}
}

func testAuthenticate(sharedSecret, message []byte) []byte {
	mac := hmac.New(sha256.New, sharedSecret[:sha256.Size])
	_, _ = mac.Write(message)
	return mac.Sum(nil)
}

func testEncrypt(t *testing.T, sharedSecret, plaintext []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(sharedSecret[sha256.Size:])
	if err != nil {
		t.Fatal(err)
	}
	iv := bytes.Repeat([]byte{0x5a}, aes.BlockSize)
	ciphertext := make([]byte, aes.BlockSize+len(plaintext))
	copy(ciphertext, iv)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext[aes.BlockSize:], plaintext)
	return ciphertext
}

func testDecrypt(t *testing.T, sharedSecret, ciphertext []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(sharedSecret[sha256.Size:])
	if err != nil {
		t.Fatal(err)
	}
	plaintext := make([]byte, len(ciphertext)-aes.BlockSize)
	cipher.NewCBCDecrypter(block, ciphertext[:aes.BlockSize]).CryptBlocks(plaintext, ciphertext[aes.BlockSize:])
	return plaintext
}

func processTestCommand(t *testing.T, a *Authenticator, request any) ([]byte, byte) {
	t.Helper()
	return processRawTestCommand(a, testMarshal(t, request))
}

func processRawTestCommand(a *Authenticator, request []byte) ([]byte, byte) {
	payload := append([]byte{byte(CommandClientPIN)}, request...)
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

func testMarshal(t *testing.T, value any) []byte {
	t.Helper()
	encoder, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := encoder.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
