// Safe is the complete replaceable storage and cryptographic
// boundary used by the authenticator.
type Safe interface {
	PINStore
	CredentialStore
	Resetter
}

// Resetter clears all authenticator state.
type Resetter interface {
	// Reset deletes the PIN, tokens, credentials, private keys, and counters.
	Reset() error
}
