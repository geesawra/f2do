// ClientPIN follows CTAP 2.1 sections 6.5.5 (command algorithms), 6.5.7
// (PIN/UV Auth Protocol Two), and 8 (canonical CBOR message encoding):
// https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html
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
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/ctaphid"
	"github.com/geesawra/f2do/safe"
)

const (
	pinUVAuthProtocol2 uint64 = 2
	minimumPINLength   uint8  = 4

	clientPINGetRetries                    uint64 = 0x01
	clientPINGetKeyAgreement               uint64 = 0x02
	clientPINSetPIN                        uint64 = 0x03
	clientPINGetTokenWithPINAndPermissions uint64 = 0x09

	permissionMakeCredential      uint64 = 0x01
	permissionGetAssertion        uint64 = 0x02
	permissionCredentialMgmt      uint64 = 0x04
	permissionBioEnrollment       uint64 = 0x08
	permissionLargeBlobWrite      uint64 = 0x10
	permissionAuthenticatorConfig uint64 = 0x20
)

const (
	supportedPermissions = permissionMakeCredential | permissionGetAssertion
	definedPermissions   = supportedPermissions | permissionCredentialMgmt | permissionBioEnrollment |
		permissionLargeBlobWrite | permissionAuthenticatorConfig
)

type pinUvAuthProtocol2 struct {
	private *ecdh.PrivateKey
}

type keyAgreementKey struct {
	KTY uint64
	Alg int64
	Crv uint64
	X   []byte
	Y   []byte
}

func newPINUVAuthProtocol2() (*pinUvAuthProtocol2, error) {
	protocol := new(pinUvAuthProtocol2)
	if err := protocol.regenerate(); err != nil {
		return nil, err
	}
	return protocol, nil
}

func (p *pinUvAuthProtocol2) regenerate() error {
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate P-256 key: %w", err)
	}
	p.private = private
	return nil
}

func (p *pinUvAuthProtocol2) publicKey() map[int]any {
	encoded := p.private.PublicKey().Bytes()
	return map[int]any{
		1:  uint64(2),
		3:  int64(-25),
		-1: uint64(1),
		-2: append([]byte(nil), encoded[1:33]...),
		-3: append([]byte(nil), encoded[33:]...),
	}
}

func (p *pinUvAuthProtocol2) decapsulate(peer keyAgreementKey) ([]byte, error) {
	if peer.KTY != 2 || peer.Alg != -25 || peer.Crv != 1 || len(peer.X) != 32 || len(peer.Y) != 32 {
		return nil, errors.New("invalid key agreement parameters")
	}
	encoded := make([]byte, 65)
	encoded[0] = 0x04
	copy(encoded[1:33], peer.X)
	copy(encoded[33:], peer.Y)
	public, err := ecdh.P256().NewPublicKey(encoded)
	if err != nil {
		return nil, fmt.Errorf("parse P-256 public key: %w", err)
	}
	z, err := p.private.ECDH(public)
	if err != nil {
		return nil, fmt.Errorf("P-256 ECDH: %w", err)
	}
	// CTAP 2.1 section 6.5.7 defines two independent HKDF-SHA-256
	// expansions, with 32 zero bytes as salt and these exact info strings.
	hmacKey, err := hkdf.Key(sha256.New, z, make([]byte, sha256.Size), "CTAP2 HMAC key", sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("derive HMAC key: %w", err)
	}
	aesKey, err := hkdf.Key(sha256.New, z, make([]byte, sha256.Size), "CTAP2 AES key", sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("derive AES key: %w", err)
	}
	return append(hmacKey, aesKey...), nil
}

func (p *pinUvAuthProtocol2) encrypt(sharedSecret, plaintext []byte) ([]byte, error) {
	if len(sharedSecret) != 2*sha256.Size || len(plaintext)%aes.BlockSize != 0 {
		return nil, errors.New("invalid protocol 2 encryption input")
	}
	block, err := aes.NewCipher(sharedSecret[sha256.Size:])
	if err != nil {
		return nil, err
	}
	// Protocol two encryption is AES-256-CBC without padding and prefixes a
	// fresh random IV to the ciphertext (CTAP 2.1 section 6.5.7).
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}
	ciphertext := make([]byte, aes.BlockSize+len(plaintext))
	copy(ciphertext, iv)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext[aes.BlockSize:], plaintext)
	return ciphertext, nil
}

func (p *pinUvAuthProtocol2) decrypt(sharedSecret, ciphertext []byte) ([]byte, error) {
	if len(sharedSecret) != 2*sha256.Size || len(ciphertext) < aes.BlockSize ||
		(len(ciphertext)-aes.BlockSize)%aes.BlockSize != 0 {
		return nil, errors.New("invalid protocol 2 ciphertext")
	}
	block, err := aes.NewCipher(sharedSecret[sha256.Size:])
	if err != nil {
		return nil, err
	}
	plaintext := make([]byte, len(ciphertext)-aes.BlockSize)
	cipher.NewCBCDecrypter(block, ciphertext[:aes.BlockSize]).CryptBlocks(plaintext, ciphertext[aes.BlockSize:])
	return plaintext, nil
}

func verifyProtocol2(sharedSecret, message, signature []byte) bool {
	if len(sharedSecret) != 2*sha256.Size || len(signature) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, sharedSecret[:sha256.Size])
	_, _ = mac.Write(message)
	return hmac.Equal(signature, mac.Sum(nil))
}

func (a *Authenticator) clientPIN(data []byte) ([]byte, error) {
	a.clientPINMu.Lock()
	defer a.clientPINMu.Unlock()

	request, err := decodeClientPINRequest(data)
	if err != nil {
		return nil, err
	}
	subcommand, err := requiredUint(request, 2)
	if err != nil {
		return nil, err
	}

	switch subcommand {
	case clientPINGetRetries:
		return a.getPINRetries(request)
	case clientPINGetKeyAgreement:
		return a.getPINKeyAgreement(request)
	case clientPINSetPIN:
		return a.setPIN(request)
	case clientPINGetTokenWithPINAndPermissions:
		return a.getPINToken(request)
	default:
		return nil, clientPINError(statusInvalidSubcommand, fmt.Errorf("unsupported ClientPIN subcommand 0x%x", subcommand))
	}
}

func (a *Authenticator) getPINRetries(request map[uint64]cbor.RawMessage) ([]byte, error) {
	if err := validateOptionalProtocol(request); err != nil {
		return nil, err
	}
	status, err := a.store.PINState()
	if err != nil {
		return nil, fmt.Errorf("read PIN state: %w", err)
	}
	response := map[int]any{3: status.Retries}
	if a.pinBlocked {
		response[4] = true
	}
	return encodeClientPINResponse(response)
}

func (a *Authenticator) getPINKeyAgreement(request map[uint64]cbor.RawMessage) ([]byte, error) {
	if err := requireParameters(request, 1); err != nil {
		return nil, err
	}
	if err := requireProtocol2(request); err != nil {
		return nil, err
	}
	return encodeClientPINResponse(map[int]any{1: a.protocol2.publicKey()})
}

func (a *Authenticator) setPIN(request map[uint64]cbor.RawMessage) ([]byte, error) {
	// Keep this sequence aligned with the authenticator algorithm in CTAP 2.1
	// section 6.5.5.5: required fields, protocol, existing state, key
	// agreement, authentication, decryption, then PIN policy.
	if err := requireParameters(request, 1, 3, 4, 5); err != nil {
		return nil, err
	}
	if err := requireProtocol2(request); err != nil {
		return nil, err
	}
	status, err := a.store.PINState()
	if err != nil {
		return nil, fmt.Errorf("read PIN state: %w", err)
	}
	if status.Set {
		return nil, clientPINError(statusPINAuthInvalid, safe.ErrPINSet)
	}
	peer, err := requiredKeyAgreement(request)
	if err != nil {
		return nil, err
	}
	pinUvAuthParam, err := requiredBytes(request, 4)
	if err != nil {
		return nil, err
	}
	newPINEncrypted, err := requiredBytes(request, 5)
	if err != nil {
		return nil, err
	}
	sharedSecret, err := a.protocol2.decapsulate(peer)
	if err != nil {
		return nil, clientPINError(statusInvalidParameter, err)
	}
	if !verifyProtocol2(sharedSecret, newPINEncrypted, pinUvAuthParam) {
		return nil, clientPINError(statusPINAuthInvalid, errors.New("invalid new PIN authentication parameter"))
	}
	paddedPIN, err := a.protocol2.decrypt(sharedSecret, newPINEncrypted)
	if err != nil {
		return nil, clientPINError(statusPINAuthInvalid, err)
	}
	if len(paddedPIN) != 64 {
		return nil, clientPINError(statusInvalidParameter, fmt.Errorf("decrypted new PIN is %d bytes", len(paddedPIN)))
	}
	pin := bytes.TrimRight(paddedPIN, "\x00")
	if !utf8.Valid(pin) || utf8.RuneCount(pin) < int(minimumPINLength) || len(pin) > 63 {
		return nil, clientPINError(statusPINPolicyViolation, errors.New("new PIN violates length or UTF-8 policy"))
	}
	if err := a.store.SetPIN(pin); err != nil {
		if errors.Is(err, safe.ErrPINSet) {
			return nil, clientPINError(statusPINAuthInvalid, err)
		}
		if errors.Is(err, safe.ErrInvalidPIN) {
			return nil, clientPINError(statusPINPolicyViolation, err)
		}
		return nil, fmt.Errorf("store PIN: %w", err)
	}
	return nil, nil
}

func (a *Authenticator) getPINToken(request map[uint64]cbor.RawMessage) ([]byte, error) {
	// CTAP 2.1 section 6.5.5.7.2 defines this ordering, including permission
	// checks before retry state and key agreement, and ignoring undefined bits.
	if err := requireParameters(request, 1, 3, 6, 9); err != nil {
		return nil, err
	}
	permissions, err := requiredUint(request, 9)
	if err != nil {
		return nil, err
	}
	if permissions&supportedPermissions != 0 {
		if err := requireParameters(request, 10); err != nil {
			return nil, err
		}
	}
	if err := requireProtocol2(request); err != nil {
		return nil, err
	}
	if permissions == 0 {
		return nil, clientPINError(statusInvalidParameter, errors.New("permissions is zero"))
	}
	if permissions&(definedPermissions&^supportedPermissions) != 0 {
		return nil, clientPINError(statusUnauthorizedPermission, errors.New("unsupported defined permission"))
	}
	rpID, rpIDPresent, err := optionalString(request, 10)
	if err != nil {
		return nil, err
	}
	if permissions&supportedPermissions != 0 && (!rpIDPresent || rpID == "") {
		return nil, clientPINError(statusMissingParameter, errors.New("rpId is required for mc or ga permission"))
	}
	status, err := a.store.PINState()
	if err != nil {
		return nil, fmt.Errorf("read PIN state: %w", err)
	}
	if status.Retries == 0 {
		return nil, clientPINError(statusPINBlocked, safe.ErrPINBlocked)
	}
	if a.pinBlocked {
		return nil, clientPINError(statusPINAuthBlocked, errors.New("PIN authentication requires a power cycle"))
	}
	peer, err := requiredKeyAgreement(request)
	if err != nil {
		return nil, err
	}
	pinHashEncrypted, err := requiredBytes(request, 6)
	if err != nil {
		return nil, err
	}
	sharedSecret, err := a.protocol2.decapsulate(peer)
	if err != nil {
		return nil, clientPINError(statusInvalidParameter, err)
	}
	pinHash, decryptErr := a.protocol2.decrypt(sharedSecret, pinHashEncrypted)
	if decryptErr != nil {
		pinHash = nil
	}
	token, err := a.store.AuthenticatePIN(pinHash, safe.TokenPermission(permissions&supportedPermissions), rpID)
	if err != nil {
		return nil, a.pinAuthenticationError(err)
	}
	defer zeroBytes(token)
	a.pinFailures = 0
	encryptedToken, err := a.protocol2.encrypt(sharedSecret, token)
	if err != nil {
		return nil, fmt.Errorf("encrypt PIN/UV token: %w", err)
	}
	return encodeClientPINResponse(map[int]any{2: encryptedToken})
}

func (a *Authenticator) pinAuthenticationError(authErr error) error {
	if !errors.Is(authErr, safe.ErrWrongPIN) {
		if errors.Is(authErr, safe.ErrPINBlocked) {
			return clientPINError(statusPINBlocked, authErr)
		}
		if errors.Is(authErr, safe.ErrNoPIN) {
			return clientPINError(statusPINNotSet, authErr)
		}
		return fmt.Errorf("authenticate PIN: %w", authErr)
	}

	// CTAP 2.1 section 6.5.5.7.2 requires key regeneration after a PIN
	// mismatch, permanent blocking at zero retries, and a temporary block on
	// the third consecutive mismatch.
	if err := a.protocol2.regenerate(); err != nil {
		return fmt.Errorf("regenerate PIN key agreement key: %w", err)
	}
	a.pinFailures++
	status, err := a.store.PINState()
	if err != nil {
		return fmt.Errorf("read PIN state after failed attempt: %w", err)
	}
	if status.Retries == 0 {
		return clientPINError(statusPINBlocked, safe.ErrPINBlocked)
	}
	if a.pinFailures >= 3 {
		a.pinBlocked = true
		return clientPINError(statusPINAuthBlocked, authErr)
	}
	return clientPINError(statusPINInvalid, authErr)
}

func decodeClientPINRequest(data []byte) (map[uint64]cbor.RawMessage, error) {
	// CTAP 2.1 section 8 requires canonical CBOR, no duplicate keys or tags,
	// definite lengths, and no more than four nested container levels.
	decoder, err := cbor.DecOptions{
		DupMapKey:       cbor.DupMapKeyEnforcedAPF,
		IndefLength:     cbor.IndefLengthForbidden,
		TagsMd:          cbor.TagsForbidden,
		MaxNestedLevels: 4,
	}.DecMode()
	if err != nil {
		panic(fmt.Errorf("create CTAP2 decoder: %w", err))
	}
	if err := decoder.Wellformed(data); err != nil {
		return nil, clientPINError(statusInvalidCBOR, err)
	}
	var value any
	if err := decoder.Unmarshal(data, &value); err != nil {
		return nil, clientPINError(statusInvalidCBOR, err)
	}
	encoder, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(fmt.Errorf("create CTAP2 encoder: %w", err))
	}
	canonical, err := encoder.Marshal(value)
	if err != nil || !bytes.Equal(canonical, data) {
		return nil, clientPINError(statusInvalidCBOR, errors.New("request does not use CTAP2 canonical CBOR"))
	}
	var request map[uint64]cbor.RawMessage
	if err := decoder.Unmarshal(data, &request); err != nil || request == nil {
		if err == nil {
			err = errors.New("ClientPIN request is not a map")
		}
		return nil, clientPINError(statusCBORUnexpectedType, err)
	}
	return request, nil
}

func requireProtocol2(request map[uint64]cbor.RawMessage) error {
	protocol, err := requiredUint(request, 1)
	if err != nil {
		return err
	}
	if protocol != pinUVAuthProtocol2 {
		return clientPINError(statusInvalidParameter, fmt.Errorf("unsupported PIN/UV auth protocol %d", protocol))
	}
	return nil
}

func requireParameters(request map[uint64]cbor.RawMessage, keys ...uint64) error {
	for _, key := range keys {
		if _, ok := request[key]; !ok {
			return clientPINError(statusMissingParameter, fmt.Errorf("missing parameter %d", key))
		}
	}
	return nil
}

func validateOptionalProtocol(request map[uint64]cbor.RawMessage) error {
	raw, ok := request[1]
	if !ok {
		return nil
	}
	var protocol uint64
	if err := cbor.Unmarshal(raw, &protocol); err != nil {
		return clientPINError(statusCBORUnexpectedType, fmt.Errorf("decode parameter 1: %w", err))
	}
	if protocol != pinUVAuthProtocol2 {
		return clientPINError(statusInvalidParameter, fmt.Errorf("unsupported PIN/UV auth protocol %d", protocol))
	}
	return nil
}

func requiredUint(request map[uint64]cbor.RawMessage, key uint64) (uint64, error) {
	raw, ok := request[key]
	if !ok {
		return 0, clientPINError(statusMissingParameter, fmt.Errorf("missing parameter %d", key))
	}
	var value uint64
	if err := cbor.Unmarshal(raw, &value); err != nil {
		return 0, clientPINError(statusCBORUnexpectedType, fmt.Errorf("decode parameter %d: %w", key, err))
	}
	return value, nil
}

func requiredBytes(request map[uint64]cbor.RawMessage, key uint64) ([]byte, error) {
	raw, ok := request[key]
	if !ok {
		return nil, clientPINError(statusMissingParameter, fmt.Errorf("missing parameter %d", key))
	}
	var value []byte
	if err := cbor.Unmarshal(raw, &value); err != nil {
		return nil, clientPINError(statusCBORUnexpectedType, fmt.Errorf("decode parameter %d: %w", key, err))
	}
	return value, nil
}

func optionalString(request map[uint64]cbor.RawMessage, key uint64) (string, bool, error) {
	raw, ok := request[key]
	if !ok {
		return "", false, nil
	}
	var value string
	if err := cbor.Unmarshal(raw, &value); err != nil {
		return "", true, clientPINError(statusCBORUnexpectedType, fmt.Errorf("decode parameter %d: %w", key, err))
	}
	return value, true, nil
}

func requiredKeyAgreement(request map[uint64]cbor.RawMessage) (keyAgreementKey, error) {
	raw, ok := request[3]
	if !ok {
		return keyAgreementKey{}, clientPINError(statusMissingParameter, errors.New("missing parameter 3"))
	}
	var fields map[int64]cbor.RawMessage
	if err := cbor.Unmarshal(raw, &fields); err != nil {
		return keyAgreementKey{}, clientPINError(statusCBORUnexpectedType, fmt.Errorf("decode key agreement: %w", err))
	}
	if len(fields) != 5 {
		return keyAgreementKey{}, clientPINError(statusInvalidParameter, errors.New("key agreement contains unexpected parameters"))
	}
	var key keyAgreementKey
	if err := decodeKeyField(fields, 1, &key.KTY); err != nil {
		return keyAgreementKey{}, err
	}
	if err := decodeKeyField(fields, 3, &key.Alg); err != nil {
		return keyAgreementKey{}, err
	}
	if err := decodeKeyField(fields, -1, &key.Crv); err != nil {
		return keyAgreementKey{}, err
	}
	if err := decodeKeyField(fields, -2, &key.X); err != nil {
		return keyAgreementKey{}, err
	}
	if err := decodeKeyField(fields, -3, &key.Y); err != nil {
		return keyAgreementKey{}, err
	}
	return key, nil
}

func decodeKeyField(fields map[int64]cbor.RawMessage, key int64, value any) error {
	raw, ok := fields[key]
	if !ok {
		return clientPINError(statusInvalidParameter, fmt.Errorf("key agreement is missing parameter %d", key))
	}
	if err := cbor.Unmarshal(raw, value); err != nil {
		return clientPINError(statusCBORUnexpectedType, fmt.Errorf("decode key agreement parameter %d: %w", key, err))
	}
	return nil
}

func encodeClientPINResponse(response any) ([]byte, error) {
	encoder, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(fmt.Errorf("create CTAP2 encoder: %w", err))
	}
	encoded, err := encoder.Marshal(response)
	if err != nil {
		return nil, fmt.Errorf("encode ClientPIN response: %w", err)
	}
	return encoded, nil
}

func clientPINError(status byte, err error) error {
	return ctaphid.Error{Err: err, Byte: status}
}

func zeroBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
