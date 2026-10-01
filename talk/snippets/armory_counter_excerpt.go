func (s *armorySafe) IncrementSignatureCounter(id []byte) (uint32, error) {
	// Locking, lookup and overflow checks omitted.
	next := s.state
	next.credentials[index].counter++
	if err := s.persistLocked(next); err != nil { /* ... */ }
	return next.credentials[index].counter, nil
}

// Inside persistLocked (error checks omitted):
record, err := encodeArmoryRecord(state)
err = s.medium.WriteBlocks(s.recordLBA, record)
s.state = state
