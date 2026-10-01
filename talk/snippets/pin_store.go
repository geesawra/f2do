// PINStore manages PIN state and the opaque tokens derived
// from successful PIN authentication.
type PINStore interface {
	// PINState reports whether a PIN is set and the retries left.
	PINState() (PINStatus, error)

	// SetPIN configures a PIN without overwriting one already set.
	SetPIN(pin []byte) error

	// AuthenticatePIN checks the hash, updates retries and issues a token.
	AuthenticatePIN(pinHash []byte, permissions TokenPermission, rpID string) ([]byte, error)

	// InvalidatePINToken clears the current protocol token.
	InvalidatePINToken() error

	// AuthorizePINToken checks lifetime, permission and RP binding.
	AuthorizePINToken(
		message, pinUvAuthParam []byte,
		permission TokenPermission, rpID string,
		userPresence bool) error
}
