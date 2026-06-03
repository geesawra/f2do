package tmap

import (
	"iter"
	"sync"
)

type Map[K, V any] struct {
	sm sync.Map
}

// New returns a new empty tmap.
func New[K, V any]() *Map[K, V] {
	return &Map[K, V]{}
}

// Load returns data associated to key, and a boolean signifying if it was found or not.
func (m *Map[K, V]) Load(key K) (res V, ok bool) {
	v, ok := m.sm.Load(key)
	if !ok {
		return res, false
	}

	vv, ok := v.(V)
	if !ok {
		panic("mistyped element found in tmap")
	}

	return vv, true
}

// Store stores val at key inside m.
// Values with the same key will be overwritten.
func (m *Map[K, V]) Store(key K, val V) {
	m.sm.Store(key, val)
}

// Delete deletes the value pointed by key.
func (m *Map[K, V]) Delete(key K) {
	m.sm.Delete(key)
}

// Iter returns an iterator over all key and values of m.
func (m *Map[K, V]) Iter() iter.Seq2[K, V] {
	return func(yield func(K, V) bool) {
		m.sm.Range(func(key, value any) bool {
			k, ok := key.(K)
			if !ok {
				panic("mistyped key found in tmap")
			}

			v, ok := value.(V)
			if !ok {
				panic("mistyped value found in tmap")
			}

			return yield(k, v)
		})
	}
}
