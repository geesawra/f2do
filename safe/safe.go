// Package safe defines the storage and cryptographic boundary for the
// authenticator.
package safe

import (
	"crypto/ecdsa"
	"errors"
)

var (
	// ErrWrongPIN indicates that a candidate PIN did not match.
	ErrWrongPIN = errors.New("wrong PIN")
	// ErrNoPIN indicates that no PIN has been configured.
	ErrNoPIN = errors.New("no PIN set")
	// ErrPINSet indicates that a PIN is already configured.
	ErrPINSet = errors.New("PIN set")
	// ErrPINBlocked indicates that no PIN retries remain.
	ErrPINBlocked = errors.New("PIN blocked")
	// ErrInvalidPIN indicates that a PIN value is empty or otherwise invalid
	// for the storage boundary.
	ErrInvalidPIN = errors.New("invalid PIN")
	// ErrTokenInvalid indicates that a PIN/UV token is unavailable or its
	// authentication parameter is invalid.
	ErrTokenInvalid = errors.New("invalid PIN/UV token")
	// ErrTokenExpired indicates that a PIN/UV token is no longer valid.
	ErrTokenExpired = errors.New("PIN/UV token expired")
	// ErrTokenPermission indicates that a token does not grant a requested
	// operation.
	ErrTokenPermission = errors.New("PIN/UV token lacks permission")
	// ErrTokenRPBinding indicates that an RP binding is missing or does not
	// match the token's binding.
	ErrTokenRPBinding = errors.New("invalid PIN/UV token RP binding")
	// ErrCredentialNotFound indicates that a credential lookup found nothing.
	ErrCredentialNotFound = errors.New("credential not found")
	// ErrCredentialExists is retained for compatibility. CreateCredential
	// replaces the credential for a matching RP and user ID, and stores
	// credentials for distinct user IDs independently.
	ErrCredentialExists = errors.New("credential already exists")
	// ErrStorageFull indicates that the Safe cannot store another credential.
	ErrStorageFull = errors.New("safe storage full")
	// ErrCounterOverflow indicates that a signature counter cannot be
	// incremented further.
	ErrCounterOverflow = errors.New("signature counter overflow")
	// ErrInvalidDigest indicates that a signing request did not contain a
	// SHA-256 digest.
	ErrInvalidDigest = errors.New("invalid signing digest")
	// ErrInvalidCredential indicates that credential metadata is incomplete.
	ErrInvalidCredential = errors.New("invalid credential")
)

const (
	// DefaultPINRetries is the initial and reset PIN retry count.
	DefaultPINRetries uint8 = 8
	// PINHashSize is the length of LEFT(SHA-256(PIN), 16), as used by CTAP.
	PINHashSize = 16
)

// PINStatus is the externally observable state of the authenticator PIN.
type PINStatus struct {
	Set     bool
	Retries uint8
}

// TokenPermission identifies an operation authorized by a PIN/UV token.
type TokenPermission uint8

const (
	// PermissionMakeCredential authorizes authenticatorMakeCredential.
	PermissionMakeCredential TokenPermission = 1 << iota
	// PermissionGetAssertion authorizes authenticatorGetAssertion.
	PermissionGetAssertion
)

// CredentialParams contains the metadata needed to create a discoverable
// ES256 credential. UserID may be empty because WebAuthn permits an empty user
// handle.
type CredentialParams struct {
	RPID            string
	UserID          []byte
	UserName        string
	UserDisplayName string
}

// Credential contains public credential metadata. Its private key is kept
// inside the Safe implementation and is never returned.
type Credential struct {
	ID              []byte
	RPID            string
	UserID          []byte
	UserName        string
	UserDisplayName string
	PublicKey       ecdsa.PublicKey
}

// PINStore manages PIN state and the opaque tokens derived from successful
// PIN authentication.
type PINStore interface {
	// PINState returns whether a PIN is configured and how many retries remain.
	PINState() (PINStatus, error)
	// SetPIN configures the PIN. It must not overwrite an existing PIN.
	SetPIN(pin []byte) error
	// AuthenticatePIN verifies LEFT(SHA-256(PIN), 16), updates retry state,
	// invalidates any previous token, and issues an RP-bound replacement token
	// atomically.
	AuthenticatePIN(pinHash []byte, permissions TokenPermission, rpID string) ([]byte, error)
	// InvalidatePINToken clears the current protocol token without changing PIN
	// configuration or retry state.
	InvalidatePINToken() error
	// AuthorizePINToken verifies a protocol-two authentication parameter and
	// atomically applies token lifetime, permission, RP-binding, and
	// user-presence consumption rules.
	AuthorizePINToken(message, pinUvAuthParam []byte, permission TokenPermission, rpID string, userPresence bool) error
}

// CredentialStore creates, finds, signs with, and counts discoverable
// credentials.
type CredentialStore interface {
	// CreateCredential generates and stores an ES256 credential. It replaces
	// an existing credential for the same RP and user account atomically. It
	// returns ErrStorageFull when the backend cannot store another credential.
	CreateCredential(params CredentialParams) (Credential, error)
	// FindCredential looks up a credential by credential ID.
	FindCredential(id []byte) (Credential, error)
	// FindDiscoverableCredential returns the newest discoverable credential
	// for an RP. It is retained for callers that only need one match.
	FindDiscoverableCredential(rpID string) (Credential, error)
	// FindDiscoverableCredentials returns all discoverable credentials for an
	// RP, newest first. It returns ErrCredentialNotFound if there are no matches.
	FindDiscoverableCredentials(rpID string) ([]Credential, error)
	// IncrementSignatureCounter atomically advances a credential counter.
	IncrementSignatureCounter(id []byte) (uint32, error)
	// Sign signs a SHA-256 digest with a credential's private key.
	Sign(id []byte, digest []byte) ([]byte, error)
}

// Resetter clears all authenticator state.
type Resetter interface {
	// Reset deletes the PIN, tokens, credentials, private keys, and counters.
	Reset() error
}

// Safe is the complete replaceable storage and cryptographic boundary used by
// the authenticator.
type Safe interface {
	PINStore
	CredentialStore
	Resetter
}
