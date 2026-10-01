type Memory struct {
	mu          sync.Mutex
	credentials map[string]*storedCredential
	// PIN, token and clock fields omitted
}

// IncrementSignatureCounter implements CredentialStore.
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
