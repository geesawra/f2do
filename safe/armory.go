//go:build tamago

package safe

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/usbarmory/tamago/soc/nxp/imx6ul"
	"github.com/usbarmory/tamago/soc/nxp/usdhc"
	"go.uber.org/zap"
)

const (
	armoryCredentialSeed  = "f2do dcp credential v1"
	armoryRecordBlockSize = 512
)

type armorySafe struct {
	mu        sync.Mutex
	medium    *usdhc.USDHC
	recordLBA int
	state     armoryPersistentState
	token     *pinToken
	now       func() time.Time
}

// NewArmory initializes the DCP and the selected Armory storage medium, then
// loads the persistent Safe state at recordLBA. The logger receives target
// diagnostics, including the development-only warning for the DCP test key.
func NewArmory(logger *zap.SugaredLogger, recordLBA int) (Safe, error) {
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	if armoryMedium == nil {
		return nil, errors.New("select exactly one Armory storage tag: microsd or emmc")
	}
	if imx6ul.DCP == nil {
		return nil, errors.New("i.MX6 DCP is unavailable on this SoC")
	}

	imx6ul.DCP.Init()
	if !imx6ul.SNVS.Available() {
		logger.Warn("SNVS/unique OTPMK unavailable; DCP uses the non-unique development test key",
			zap.String("security", "development-only"),
		)
	}
	if err := armoryMedium.Detect(); err != nil {
		return nil, fmt.Errorf("detect %s: %w", armoryMediumName, err)
	}

	info := armoryMedium.Info()
	if info.BlockSize != armoryRecordBlockSize {
		return nil, fmt.Errorf("unsupported %s block size %d, want %d", armoryMediumName, info.BlockSize, armoryRecordBlockSize)
	}
	recordBlocks := armoryRecordSize / info.BlockSize
	if recordBlocks > info.Blocks || recordLBA > info.Blocks-recordBlocks {
		return nil, fmt.Errorf("%s is too small for the Safe record", armoryMediumName)
	}

	s := &armorySafe{
		medium:    armoryMedium,
		recordLBA: recordLBA,
		state:     newArmoryPersistentState(),
		now:       time.Now,
	}
	if err := s.load(); err != nil {
		if !errors.Is(err, errArmoryRecordMissing) {
			return nil, err
		}
		if err := s.persistLocked(s.state); err != nil {
			return nil, fmt.Errorf("initialize %s Safe record: %w", armoryMediumName, err)
		}
	}
	return s, nil
}

func (s *armorySafe) load() error {
	record := make([]byte, armoryRecordSize)
	if err := s.medium.ReadBlocks(s.recordLBA, record); err != nil {
		return fmt.Errorf("read Safe record: %w", err)
	}
	state, err := decodeArmoryRecord(record)
	if err != nil {
		return err
	}
	s.state = state
	return nil
}

func (s *armorySafe) persistLocked(state armoryPersistentState) error {
	record, err := encodeArmoryRecord(state)
	if err != nil {
		return err
	}
	if err := s.medium.WriteBlocks(s.recordLBA, record); err != nil {
		return fmt.Errorf("write Safe record: %w", err)
	}
	s.state = state
	return nil
}

// PINState reports the configured PIN and persisted retry count.
func (s *armorySafe) PINState() (PINStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return PINStatus{Set: s.state.pinSet, Retries: s.state.retries}, nil
}

// SetPIN configures the PIN and persists its retry state.
func (s *armorySafe) SetPIN(pin []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(pin) == 0 {
		return ErrInvalidPIN
	}
	if s.state.pinSet {
		return ErrPINSet
	}

	next := s.state
	digest := sha256.Sum256(pin)
	next.pinSet = true
	copy(next.pinHash[:], digest[:PINHashSize])
	next.retries = DefaultPINRetries
	return s.persistLocked(next)
}

// AuthenticatePIN verifies a PIN hash, persists retry state, and issues a
// replacement in-memory token.
func (s *armorySafe) AuthenticatePIN(pinHash []byte, permissions TokenPermission, rpID string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.state.pinSet {
		return nil, ErrNoPIN
	}
	if !validPermissions(permissions) {
		return nil, ErrTokenPermission
	}
	if permissions&(PermissionMakeCredential|PermissionGetAssertion) != 0 && rpID == "" {
		return nil, ErrTokenRPBinding
	}
	if s.state.retries == 0 {
		return nil, ErrPINBlocked
	}
	if len(pinHash) != PINHashSize || hmac.Equal(pinHash, s.state.pinHash[:]) == false {
		next := s.state
		next.retries--
		if err := s.persistLocked(next); err != nil {
			return nil, fmt.Errorf("persist PIN retry decrement: %w", err)
		}
		return nil, ErrWrongPIN
	}

	token := make([]byte, tokenSize)
	if _, err := rand.Read(token); err != nil {
		return nil, err
	}
	next := s.state
	next.retries = DefaultPINRetries
	if err := s.persistLocked(next); err != nil {
		return nil, fmt.Errorf("persist PIN retry reset: %w", err)
	}

	now := s.currentTime()
	s.clearPINToken()
	s.token = &pinToken{
		value:              token,
		permissions:        permissions,
		rpID:               rpID,
		initialUseDeadline: now.Add(tokenInitialUseLimit),
		expiresAt:          now.Add(tokenMaxUsageLifetime),
	}
	return cloneBytes(token), nil
}

// InvalidatePINToken clears the current in-memory protocol token.
func (s *armorySafe) InvalidatePINToken() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearPINToken()
	return nil
}

// AuthorizePINToken verifies a protocol-two authentication parameter and
// applies the token's in-memory authorization state.
func (s *armorySafe) AuthorizePINToken(message, pinUvAuthParam []byte, permission TokenPermission, rpID string, userPresence bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.token == nil {
		return ErrTokenInvalid
	}
	now := s.currentTime()
	if !now.Before(s.token.expiresAt) || (!s.token.used && !now.Before(s.token.initialUseDeadline)) {
		s.clearPINToken()
		return ErrTokenExpired
	}
	mac := hmac.New(sha256.New, s.token.value)
	_, _ = mac.Write(message)
	if !hmac.Equal(pinUvAuthParam, mac.Sum(nil)) {
		return ErrTokenInvalid
	}
	if !validPermission(permission) || s.token.permissions&permission == 0 {
		return ErrTokenPermission
	}
	if s.token.rpID != "" && s.token.rpID != rpID {
		return ErrTokenRPBinding
	}

	s.token.used = true
	if userPresence {
		s.token.permissions = 0
	}
	return nil
}

// CreateCredential derives and stores a discoverable ES256 credential.
func (s *armorySafe) CreateCredential(params CredentialParams) (Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if params.RPID == "" ||
		len(params.RPID) > armoryMaxRPID ||
		len(params.UserID) > armoryMaxUserID ||
		len(params.UserName) > armoryMaxUserName ||
		len(params.UserDisplayName) > armoryMaxDisplayName {
		return Credential{}, ErrInvalidCredential
	}

	replacement := -1
	free := -1
	newestOrder := uint64(0)
	for i := range s.state.credentials {
		credential := s.state.credentials[i]
		if !credential.used {
			if free < 0 {
				free = i
			}
			continue
		}
		if credential.created > newestOrder {
			newestOrder = credential.created
		}
		if credential.rpID == params.RPID && bytes.Equal(credential.userID, params.UserID) {
			replacement = i
		}
	}
	if replacement < 0 {
		replacement = free
	}
	if replacement < 0 {
		return Credential{}, ErrStorageFull
	}
	if newestOrder == ^uint64(0) {
		return Credential{}, ErrStorageFull
	}

	var id [credentialIDSize]byte
	for attempts := 0; attempts < 16; attempts++ {
		if _, err := rand.Read(id[:]); err != nil {
			return Credential{}, err
		}
		if s.findSlot(id[:]) < 0 {
			break
		}
		if attempts == 15 {
			return Credential{}, errors.New("unable to allocate credential ID")
		}
	}
	privateKey, err := s.derivePrivateKey(id[:])
	if err != nil {
		return Credential{}, err
	}
	defer zeroPrivateKey(privateKey)

	next := s.state
	next.credentials[replacement] = armoryCredentialRecord{
		used:            true,
		id:              id,
		rpID:            params.RPID,
		userID:          cloneBytes(params.UserID),
		userName:        params.UserName,
		userDisplayName: params.UserDisplayName,
		created:         newestOrder + 1,
	}
	if err := s.persistLocked(next); err != nil {
		return Credential{}, err
	}
	return cloneCredential(Credential{
		ID:              cloneBytes(id[:]),
		RPID:            params.RPID,
		UserID:          cloneBytes(params.UserID),
		UserName:        params.UserName,
		UserDisplayName: params.UserDisplayName,
		PublicKey:       privateKey.PublicKey,
	})
}

// FindCredential looks up a stored credential by ID.
func (s *armorySafe) FindCredential(id []byte) (Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	index := s.findSlot(id)
	if index < 0 {
		return Credential{}, ErrCredentialNotFound
	}
	return s.credentialLocked(index)
}

// FindDiscoverableCredential returns the newest credential for an RP.
func (s *armorySafe) FindDiscoverableCredential(rpID string) (Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	newest := -1
	for i := range s.state.credentials {
		credential := s.state.credentials[i]
		if credential.used && credential.rpID == rpID &&
			(newest < 0 || credential.created > s.state.credentials[newest].created) {
			newest = i
		}
	}
	if newest < 0 {
		return Credential{}, ErrCredentialNotFound
	}
	return s.credentialLocked(newest)
}

// FindDiscoverableCredentials returns all credentials for an RP, newest first.
func (s *armorySafe) FindDiscoverableCredentials(rpID string) ([]Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	indices := make([]int, 0, armoryMaxCredentials)
	for i := range s.state.credentials {
		credential := s.state.credentials[i]
		if credential.used && credential.rpID == rpID {
			indices = append(indices, i)
		}
	}
	if len(indices) == 0 {
		return nil, ErrCredentialNotFound
	}
	sort.SliceStable(indices, func(i, j int) bool {
		return s.state.credentials[indices[i]].created > s.state.credentials[indices[j]].created
	})

	credentials := make([]Credential, 0, len(indices))
	for _, index := range indices {
		credential, err := s.credentialLocked(index)
		if err != nil {
			return nil, err
		}
		credentials = append(credentials, credential)
	}
	return credentials, nil
}

// IncrementSignatureCounter atomically advances and persists a credential
// counter.
func (s *armorySafe) IncrementSignatureCounter(id []byte) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	index := s.findSlot(id)
	if index < 0 {
		return 0, ErrCredentialNotFound
	}
	if s.state.credentials[index].counter == ^uint32(0) {
		return 0, ErrCounterOverflow
	}
	next := s.state
	next.credentials[index].counter++
	if err := s.persistLocked(next); err != nil {
		return 0, err
	}
	return next.credentials[index].counter, nil
}

// Sign derives an active credential's transient private key and signs a
// SHA-256 digest with it.
func (s *armorySafe) Sign(id []byte, digest []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(digest) != sha256.Size {
		return nil, ErrInvalidDigest
	}
	index := s.findSlot(id)
	if index < 0 {
		return nil, ErrCredentialNotFound
	}
	privateKey, err := s.derivePrivateKey(s.state.credentials[index].id[:])
	if err != nil {
		return nil, err
	}
	defer zeroPrivateKey(privateKey)
	return ecdsa.SignASN1(rand.Reader, privateKey, digest)
}

// Reset clears the persisted PIN, credentials, counters, and in-memory token.
func (s *armorySafe) Reset() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.persistLocked(newArmoryPersistentState()); err != nil {
		return err
	}
	s.clearPINToken()
	return nil
}

func (s *armorySafe) findSlot(id []byte) int {
	for i := range s.state.credentials {
		if s.state.credentials[i].used && bytes.Equal(s.state.credentials[i].id[:], id) {
			return i
		}
	}
	return -1
}

func (s *armorySafe) credentialLocked(index int) (Credential, error) {
	record := s.state.credentials[index]
	privateKey, err := s.derivePrivateKey(record.id[:])
	if err != nil {
		return Credential{}, err
	}
	defer zeroPrivateKey(privateKey)
	return cloneCredential(Credential{
		ID:              cloneBytes(record.id[:]),
		RPID:            record.rpID,
		UserID:          cloneBytes(record.userID),
		UserName:        record.userName,
		UserDisplayName: record.userDisplayName,
		PublicKey:       privateKey.PublicKey,
	})
}

func (s *armorySafe) derivePrivateKey(id []byte) (*ecdsa.PrivateKey, error) {
	diversifier := make([]byte, len(armoryCredentialSeed)+len(id))
	copy(diversifier, armoryCredentialSeed)
	copy(diversifier[len(armoryCredentialSeed):], id)
	seed, err := imx6ul.DCP.DeriveKey(diversifier, make([]byte, 16), -1)
	if err != nil {
		return nil, fmt.Errorf("derive credential seed: %w", err)
	}
	defer func() {
		for i := range seed {
			seed[i] = 0
		}
	}()
	return deriveArmoryPrivateKey(seed, id)
}

func (s *armorySafe) currentTime() time.Time {
	if s.now == nil {
		return time.Now()
	}
	return s.now()
}

func (s *armorySafe) clearPINToken() {
	if s.token == nil {
		return
	}
	for i := range s.token.value {
		s.token.value[i] = 0
	}
	s.token = nil
}

var _ Safe = (*armorySafe)(nil)
