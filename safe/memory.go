package safe

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"sort"
	"sync"
	"time"
)

const (
	credentialIDSize      = 32
	tokenSize             = 32
	tokenInitialUseLimit  = 30 * time.Second
	tokenMaxUsageLifetime = 10 * time.Minute
)

type pinToken struct {
	value              []byte
	permissions        TokenPermission
	rpID               string
	initialUseDeadline time.Time
	expiresAt          time.Time
	used               bool
}

type storedCredential struct {
	credential Credential
	privateKey *ecdsa.PrivateKey
	counter    uint32
	created    uint64
}

// Memory implements Safe using process memory. It is intended for tests and
// local development, not for production persistence.
type Memory struct {
	mu sync.Mutex

	pinHash []byte
	retries uint8
	token   *pinToken

	credentials map[string]*storedCredential
	nextCreated uint64
	now         func() time.Time
}

// NewMemory returns an empty, concurrency-safe in-memory Safe.
func NewMemory() *Memory {
	return &Memory{
		retries:     DefaultPINRetries,
		credentials: make(map[string]*storedCredential),
		now:         time.Now,
	}
}

// PINState reports the current PIN configuration and retry count.
func (m *Memory) PINState() (PINStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return PINStatus{
		Set:     len(m.pinHash) > 0,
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
	if len(m.pinHash) > 0 {
		return ErrPINSet
	}

	digest := sha256.Sum256(pin)
	m.pinHash = cloneBytes(digest[:PINHashSize])
	m.retries = DefaultPINRetries
	return nil
}

// AuthenticatePIN verifies a PIN hash and atomically issues a replacement
// token.
func (m *Memory) AuthenticatePIN(pinHash []byte, permissions TokenPermission, rpID string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.pinHash) == 0 {
		return nil, ErrNoPIN
	}
	if !validPermissions(permissions) {
		return nil, ErrTokenPermission
	}
	if permissions&(PermissionMakeCredential|PermissionGetAssertion) != 0 && rpID == "" {
		return nil, ErrTokenRPBinding
	}
	if m.retries == 0 {
		return nil, ErrPINBlocked
	}

	if len(pinHash) != PINHashSize || subtle.ConstantTimeCompare(pinHash, m.pinHash) != 1 {
		m.retries--
		return nil, ErrWrongPIN
	}

	token := make([]byte, tokenSize)
	if _, err := rand.Read(token); err != nil {
		return nil, err
	}

	m.retries = DefaultPINRetries
	now := m.currentTime()
	m.clearPINToken()
	m.token = &pinToken{
		value:              token,
		permissions:        permissions,
		rpID:               rpID,
		initialUseDeadline: now.Add(tokenInitialUseLimit),
		expiresAt:          now.Add(tokenMaxUsageLifetime),
	}
	return cloneBytes(token), nil
}

// InvalidatePINToken clears the current protocol token.
func (m *Memory) InvalidatePINToken() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.clearPINToken()
	return nil
}

// AuthorizePINToken verifies a protocol-two authentication parameter and
// applies the token's authorization state.
func (m *Memory) AuthorizePINToken(
	message, pinUvAuthParam []byte,
	permission TokenPermission,
	rpID string,
	userPresence bool,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.token == nil {
		return ErrTokenInvalid
	}
	now := m.currentTime()
	if !now.Before(m.token.expiresAt) || (!m.token.used && !now.Before(m.token.initialUseDeadline)) {
		m.clearPINToken()
		return ErrTokenExpired
	}
	mac := hmac.New(sha256.New, m.token.value)
	_, _ = mac.Write(message)
	if !hmac.Equal(pinUvAuthParam, mac.Sum(nil)) {
		return ErrTokenInvalid
	}
	if !validPermission(permission) || m.token.permissions&permission == 0 {
		return ErrTokenPermission
	}
	if m.token.rpID != "" && m.token.rpID != rpID {
		return ErrTokenRPBinding
	}

	m.token.used = true
	if userPresence {
		m.token.permissions = 0
	}
	return nil
}

// CreateCredential generates and stores a discoverable ES256 credential.
func (m *Memory) CreateCredential(params CredentialParams) (Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if params.RPID == "" {
		return Credential{}, ErrInvalidCredential
	}
	var replaced *storedCredential
	for _, stored := range m.credentials {
		if stored.credential.RPID == params.RPID && bytes.Equal(stored.credential.UserID, params.UserID) {
			replaced = stored
			break
		}
	}
	if m.nextCreated == ^uint64(0) {
		return Credential{}, ErrStorageFull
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
		PublicKey:       key.PublicKey,
	}
	storedCopy, err := cloneCredential(credential)
	if err != nil {
		return Credential{}, fmt.Errorf("copy credential for storage: %w", err)
	}
	returnCopy, err := cloneCredential(credential)
	if err != nil {
		return Credential{}, fmt.Errorf("copy credential for caller: %w", err)
	}
	if replaced != nil {
		delete(m.credentials, string(replaced.credential.ID))
		zeroPrivateKey(replaced.privateKey)
	}
	m.credentials[string(credential.ID)] = &storedCredential{
		credential: storedCopy,
		privateKey: key,
		created:    m.nextCreated + 1,
	}
	m.nextCreated++
	return returnCopy, nil
}

// FindCredential looks up a credential by ID and returns public metadata.
func (m *Memory) FindCredential(id []byte) (Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	stored, ok := m.credentials[string(id)]
	if !ok {
		return Credential{}, ErrCredentialNotFound
	}
	credential, err := cloneCredential(stored.credential)
	if err != nil {
		return Credential{}, fmt.Errorf("copy stored credential: %w", err)
	}
	return credential, nil
}

// FindDiscoverableCredential returns the newest credential for an RP.
func (m *Memory) FindDiscoverableCredential(rpID string) (Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var newest *storedCredential
	for _, stored := range m.credentials {
		if stored.credential.RPID == rpID && (newest == nil || stored.created > newest.created) {
			newest = stored
		}
	}
	if newest != nil {
		credential, err := cloneCredential(newest.credential)
		if err != nil {
			return Credential{}, fmt.Errorf("copy stored credential: %w", err)
		}
		return credential, nil
	}
	return Credential{}, ErrCredentialNotFound
}

// FindDiscoverableCredentials returns credentials for an RP in creation order,
// newest first, as required for multi-credential authenticatorGetAssertion.
func (m *Memory) FindDiscoverableCredentials(rpID string) ([]Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	stored := make([]*storedCredential, 0)
	for _, candidate := range m.credentials {
		if candidate.credential.RPID == rpID {
			stored = append(stored, candidate)
		}
	}
	if len(stored) == 0 {
		return nil, ErrCredentialNotFound
	}
	sort.Slice(stored, func(i, j int) bool {
		if stored[i].created != stored[j].created {
			return stored[i].created > stored[j].created
		}
		return bytes.Compare(stored[i].credential.ID, stored[j].credential.ID) < 0
	})

	credentials := make([]Credential, 0, len(stored))
	for _, candidate := range stored {
		credential, err := cloneCredential(candidate.credential)
		if err != nil {
			return nil, fmt.Errorf("copy stored credential: %w", err)
		}
		credentials = append(credentials, credential)
	}
	return credentials, nil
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

	for i := range m.pinHash {
		m.pinHash[i] = 0
	}
	for _, stored := range m.credentials {
		zeroPrivateKey(stored.privateKey)
	}

	m.pinHash = nil
	m.retries = DefaultPINRetries
	m.clearPINToken()
	m.credentials = make(map[string]*storedCredential)
	m.nextCreated = 0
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
	return permissions&^known == 0
}

func (m *Memory) clearPINToken() {
	if m.token == nil {
		return
	}
	for i := range m.token.value {
		m.token.value[i] = 0
	}
	m.token = nil
}

func cloneBytes(value []byte) []byte {
	return append([]byte(nil), value...)
}

func clonePublicKey(key ecdsa.PublicKey) (ecdsa.PublicKey, error) {
	encoded, err := key.Bytes()
	if err != nil {
		return ecdsa.PublicKey{}, fmt.Errorf("encode public key: %w", err)
	}
	clone, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), encoded)
	if err != nil {
		return ecdsa.PublicKey{}, fmt.Errorf("parse public key copy: %w", err)
	}
	return *clone, nil
}

func cloneCredential(credential Credential) (Credential, error) {
	clone := credential
	clone.ID = cloneBytes(credential.ID)
	clone.UserID = cloneBytes(credential.UserID)
	publicKey, err := clonePublicKey(credential.PublicKey)
	if err != nil {
		return Credential{}, err
	}
	clone.PublicKey = publicKey
	return clone, nil
}

func zeroPrivateKey(key *ecdsa.PrivateKey) {
	// Direct scalar clearing is a best-effort logical invalidation. Go's big.Int
	// API cannot guarantee that every backing limb has been overwritten.
	//nolint:staticcheck
	if key != nil && key.D != nil {
		key.D.SetInt64(0)
	}
}

var _ Safe = (*Memory)(nil)
