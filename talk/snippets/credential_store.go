// CredentialStore creates, finds, signs with, and counts
// discoverable credentials.
type CredentialStore interface {
	// CreateCredential stores an ES256 credential.
	CreateCredential(params CredentialParams) (Credential, error)

	// FindCredential looks up a credential by ID.
	FindCredential(id []byte) (Credential, error)

	// FindDiscoverableCredentials finds RP credentials newest first.
	FindDiscoverableCredentials(rpID string) ([]Credential, error)

	// FindDiscoverableCredential returns the newest credential for an RP.
	FindDiscoverableCredential(rpID string) (Credential, error)

	// IncrementSignatureCounter atomically advances its counter.
	IncrementSignatureCounter(id []byte) (uint32, error)

	// Sign signs a SHA-256 digest with its private key.
	Sign(id []byte, digest []byte) ([]byte, error)
}
