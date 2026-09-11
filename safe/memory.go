package safe

import (
	"bytes"
	"errors"
	"sync"
)

// Memory implements an in-memory Safe.
// Not suited for production use.
// It is safe for concurrent use
type Memory struct {
	mu sync.Mutex

	pin []byte
}

// NewMemory returns a new Memory instance.
func NewMemory() *Memory {
	return &Memory{}
}

func (m *Memory) pinSet() error {
	if bytes.Equal(m.pin, []byte{}) || m.pin == nil {
		return ErrNoPIN
	}

	return nil
}

func (m *Memory) PINSet() bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	return errors.Is(m.pinSet(), ErrNoPIN)
}

func (m *Memory) CheckPIN(candidate []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if errors.Is(m.pinSet(), ErrNoPIN) {
		return ErrNoPIN
	}

	if bytes.Equal(candidate, m.pin) {
		return nil
	}

	return ErrWrongPIN
}

func (m *Memory) SetPIN(candidate []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.pinSet() != nil {
		return ErrPINSet
	}

	m.pin = candidate

	return nil
}

func (m *Memory) Reset() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.pin = []byte{}

	return nil
}
