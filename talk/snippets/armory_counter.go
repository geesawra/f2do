type armorySafe struct {
	mu        sync.Mutex
	medium    *usdhc.USDHC
	recordLBA int
	state     armoryPersistentState
	// token and clock fields omitted
}

// IncrementSignatureCounter implements CredentialStore.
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
