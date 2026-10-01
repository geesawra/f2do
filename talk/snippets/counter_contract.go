// Selected methods from safe.CredentialStore.
type CredentialStore interface {
	IncrementSignatureCounter(id []byte) (uint32, error)
	Sign(id []byte, digest []byte) ([]byte, error)
	// Credential creation and lookup methods omitted.
}
