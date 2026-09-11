package safe

import "errors"

// ErrWrongPIN is returned when a candidate PIN doesn't
// match the one for the Safe.
var ErrWrongPIN = errors.New("wrong PIN")

// ErrNoPIN is returned when no PIN is set in the Safe.
var ErrNoPIN = errors.New("no PIN set")

// ErrPINSet is returned when a PIN is set and SetPIN is called on
// Safe.
var ErrPINSet = errors.New("PIN set")

// Safe defines the methods used to store secret data and generate
// attestations based on a set of inputs.
type Safe interface {
	// CheckPIN checks if candidate matches the PIN stored in Safe.
	// If a PIN is not set, [ErrNoPIN] is returned.
	CheckPIN(candidate []byte) error

	// SetPIN sets candidate as the Safe's PIN.
	// If a PIN is set, [ErrPINSet] is returned.
	// SetPIN is not allowed to overwrite the currently set PIN,
	// a full [Safe.Reset] must be executed to do so.
	SetPIN(candidate []byte) error

	// PINSet returns true if there is a PIN set for the Safe.
	PINSet() bool

	// Reset resets the state of Safe, deleting all user data and the
	// PIN.
	// This is a destructive operation.
	Reset() error
}
