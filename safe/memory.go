package safe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"math/big"
	"sync"
	"time"
)

const (
	credentialIDSize = 32
	tokenSize        = 32
	tokenLifetime    = 2 * time.Minute
)

type pinToken struct {
	permissions TokenPermission
	rpID        string
	expiresAt   time.Time
}

type storedCredential struct {
	credential Credential
	privateKey *ecdsa.PrivateKey
	counter    uint32
}

// Memory implements Safe using process memory. It is intended for tests and
// local development, not for production persistence.
type Memory struct {
	mu sync.Mutex

	pin     []byte
	retries uint8
	tokens  map[[sha256.Size]byte]pinToken

	credentials map[string]*storedCredential
	now         func() time.Time
}

// NewMemory returns an empty, concurrency-safe in-memory Safe.
func NewMemory() *Memory {
	return &Memory{
		retries:     DefaultPINRetries,
		tokens:      make(map[[sha256.Size]byte]pinToken),
		credentials: make(map[string]*storedCredential),
		now:         time.Now,
	}
}

// PINState reports the current PIN configuration and retry count.
func (m *Memory) PINState() (PINStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return PINStatus{
		Set:     len(m.pin) > 0,
		Retries: m.retries,
	}, nil
}

// SetPIN configures the Safe's PIN and resets its retry count.
func (m *Memory) SetPIN(pin []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(pin) == 0 {
		return ErrInvalidPIN
	}
	if len(m.pin) > 0 {
		return ErrPINSet
	}

	m.pin = cloneBytes(pin)
	m.retries = DefaultPINRetries
	return nil
}

// VerifyPIN checks a PIN and atomically updates the retry count.
func (m *Memory) VerifyPIN(pin []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.pin) == 0 {
		return ErrNoPIN
	}
	if m.retries == 0 {
		return ErrPINBlocked
	}

	if subtle.ConstantTimeCompare(pin, m.pin) == 1 {
		m.retries = DefaultPINRetries
		return nil
	}

	m.retries--
	return ErrWrongPIN
}

// IssuePINToken creates an opaque token with an optional RP binding.
func (m *Memory) IssuePINToken(permissions TokenPermission, rpID string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.pin) == 0 {
		return nil, ErrNoPIN
	}
	if !validPermissions(permissions) {
		return nil, ErrTokenPermission
	}
	if m.tokens == nil {
		m.tokens = make(map[[sha256.Size]byte]pinToken)
	}

	for {
		token := make([]byte, tokenSize)
		if _, err := rand.Read(token); err != nil {
			return nil, err
		}
		digest := sha256.Sum256(token)
		if _, exists := m.tokens[digest]; exists {
			continue
		}
		m.tokens[digest] = pinToken{
			permissions: permissions,
			rpID:        rpID,
			expiresAt:   m.currentTime().Add(tokenLifetime),
		}
		return token, nil
	}
}

// ValidatePINToken checks an opaque token's expiry, permission, and RP
// binding.
func (m *Memory) ValidatePINToken(token []byte, permission TokenPermission, rpID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !validPermission(permission) {
		return ErrTokenPermission
	}
	digest := sha256.Sum256(token)
	entry, ok := m.tokens[digest]
	if !ok {
		return ErrTokenInvalid
	}
	if !m.currentTime().Before(entry.expiresAt) {
		delete(m.tokens, digest)
		return ErrTokenExpired
	}
	if entry.permissions&permission == 0 {
		return ErrTokenPermission
	}
	if entry.rpID != "" && entry.rpID != rpID {
		return ErrTokenRPBinding
	}
	return nil
}

// CreateCredential generates and stores a discoverable ES256 credential.
func (m *Memory) CreateCredential(params CredentialParams) (Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if params.RPID == "" || len(params.UserID) == 0 {
		return Credential{}, ErrInvalidCredential
	}
	for _, stored := range m.credentials {
		if stored.credential.RPID == params.RPID {
			return Credential{}, ErrCredentialExists
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Credential{}, err
	}
	if m.credentials == nil {
		m.credentials = make(map[string]*storedCredential)
	}

	var id [credentialIDSize]byte
	for {
		if _, err := rand.Read(id[:]); err != nil {
			return Credential{}, err
		}
		if _, exists := m.credentials[string(id[:])]; !exists {
			break
		}
	}

	credential := Credential{
		ID:              cloneBytes(id[:]),
		RPID:            params.RPID,
		UserID:          cloneBytes(params.UserID),
		UserName:        params.UserName,
		UserDisplayName: params.UserDisplayName,
		PublicKey:       clonePublicKey(key.PublicKey),
	}
	m.credentials[string(credential.ID)] = &storedCredential{
		credential: cloneCredential(credential),
		privateKey: key,
	}
	return cloneCredential(credential), nil
}

// FindCredential looks up a credential by ID and returns public metadata.
func (m *Memory) FindCredential(id []byte) (Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	stored, ok := m.credentials[string(id)]
	if !ok {
		return Credential{}, ErrCredentialNotFound
	}
	return cloneCredential(stored.credential), nil
}

// FindDiscoverableCredential returns the credential registered for an RP.
func (m *Memory) FindDiscoverableCredential(rpID string) (Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, stored := range m.credentials {
		if stored.credential.RPID == rpID {
			return cloneCredential(stored.credential), nil
		}
	}
	return Credential{}, ErrCredentialNotFound
}

// IncrementSignatureCounter atomically advances a credential's counter.
func (m *Memory) IncrementSignatureCounter(id []byte) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	stored, ok := m.credentials[string(id)]
	if !ok {
		return 0, ErrCredentialNotFound
	}
	if stored.counter == ^uint32(0) {
		return 0, ErrCounterOverflow
	}
	stored.counter++
	return stored.counter, nil
}

// Sign signs a SHA-256 digest with a credential's private key. The returned
// signature is ASN.1 encoded as required by ES256 WebAuthn signatures.
func (m *Memory) Sign(id []byte, digest []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(digest) != sha256.Size {
		return nil, ErrInvalidDigest
	}
	stored, ok := m.credentials[string(id)]
	if !ok {
		return nil, ErrCredentialNotFound
	}
	return ecdsa.SignASN1(rand.Reader, stored.privateKey, digest)
}

// Reset clears all PIN, token, credential, key, and counter state.
func (m *Memory) Reset() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for i := range m.pin {
		m.pin[i] = 0
	}
	for _, stored := range m.credentials {
		if stored.privateKey != nil && stored.privateKey.D != nil {
			stored.privateKey.D.SetInt64(0)
		}
	}

	m.pin = nil
	m.retries = DefaultPINRetries
	m.tokens = make(map[[sha256.Size]byte]pinToken)
	m.credentials = make(map[string]*storedCredential)
	return nil
}

func validPermission(permission TokenPermission) bool {
	return permission == PermissionMakeCredential || permission == PermissionGetAssertion
}

func (m *Memory) currentTime() time.Time {
	if m.now == nil {
		return time.Now()
	}
	return m.now()
}

func validPermissions(permissions TokenPermission) bool {
	known := PermissionMakeCredential | PermissionGetAssertion
	return permissions != 0 && permissions&^known == 0
}

func cloneBytes(value []byte) []byte {
	return append([]byte(nil), value...)
}

func clonePublicKey(key ecdsa.PublicKey) ecdsa.PublicKey {
	clone := key
	if key.X != nil {
		clone.X = new(big.Int).Set(key.X)
	}
	if key.Y != nil {
		clone.Y = new(big.Int).Set(key.Y)
	}
	return clone
}

func cloneCredential(credential Credential) Credential {
	clone := credential
	clone.ID = cloneBytes(credential.ID)
	clone.UserID = cloneBytes(credential.UserID)
	clone.PublicKey = clonePublicKey(credential.PublicKey)
	return clone
}

var _ Safe = (*Memory)(nil)
