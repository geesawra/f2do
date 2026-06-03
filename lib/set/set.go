package set

// Set is a generic struct to keep a set of elements.
type Set[T comparable] struct {
	set map[T]struct{}
}

// New returns a new set.
func New[T comparable](elems ...T) Set[T] {
	s := Set[T]{
		set: make(map[T]struct{}),
	}

	for _, e := range elems {
		s.Add(e)
	}

	return s
}

// Add adds an element to the set.
func (s Set[T]) Add(e T) {
	s.set[e] = struct{}{}
}

// Del deletes e from the set.
func (s Set[T]) Del(e T) {
	delete(s.set, e)
}

// Has returns true if e is contained in s.
func (s Set[T]) Has(e T) bool {
	_, ok := s.set[e]
	return ok
}
