type CredentialStore interface {
	IncrementSignatureCounter(id []byte) (uint32, error)
	// Other methods omitted.
}
