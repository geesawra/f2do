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
	// ErrTokenInvalid indicates that a PIN/UV token is unknown or malformed.
	ErrTokenInvalid = errors.New("invalid PIN/UV token")
	// ErrTokenExpired indicates that a PIN/UV token is no longer valid.
	ErrTokenExpired = errors.New("PIN/UV token expired")
	// ErrTokenPermission indicates that a token does not grant a requested
	// operation.
	ErrTokenPermission = errors.New("PIN/UV token lacks permission")
	// ErrTokenRPBinding indicates that a token is bound to another RP.
	ErrTokenRPBinding = errors.New("PIN/UV token is bound to another RP")
	// ErrCredentialNotFound indicates that a credential lookup found nothing.
	ErrCredentialNotFound = errors.New("credential not found")
	// ErrCredentialExists indicates that the MVP credential constraint would
	// be violated.
	ErrCredentialExists = errors.New("credential already exists")
	// ErrCounterOverflow indicates that a signature counter cannot be
	// incremented further.
	ErrCounterOverflow = errors.New("signature counter overflow")
	// ErrInvalidDigest indicates that a signing request did not contain a
	// SHA-256 digest.
	ErrInvalidDigest = errors.New("invalid signing digest")
	// ErrInvalidCredential indicates that credential metadata is incomplete.
	ErrInvalidCredential = errors.New("invalid credential")
)

// DefaultPINRetries is the initial and reset PIN retry count.
const DefaultPINRetries uint8 = 8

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
// ES256 credential.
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
	// VerifyPIN checks a PIN and updates retry state atomically.
	VerifyPIN(pin []byte) error
	// IssuePINToken creates a token with the requested permissions and optional
	// RP binding.
	IssuePINToken(permissions TokenPermission, rpID string) ([]byte, error)
	// ValidatePINToken checks token validity, permission, and RP binding.
	ValidatePINToken(token []byte, permission TokenPermission, rpID string) error
}

// CredentialStore creates, finds, signs with, and counts discoverable
// credentials.
type CredentialStore interface {
	// CreateCredential generates and stores an ES256 credential.
	CreateCredential(params CredentialParams) (Credential, error)
	// FindCredential looks up a credential by credential ID.
	FindCredential(id []byte) (Credential, error)
	// FindDiscoverableCredential finds the MVP credential for an RP.
	FindDiscoverableCredential(rpID string) (Credential, error)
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
