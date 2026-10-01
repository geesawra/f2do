// Memory: state lasts for the process.
func (m *Memory) IncrementSignatureCounter(id []byte) (uint32, error) {
	// Locking, credential lookup and overflow checks omitted.
	stored.counter++
	return stored.counter, nil
}
