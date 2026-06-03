package set_test

import (
	"testing"

	. "github.com/empijei/tst"
	"github.com/geesawra/f2do/lib/set"
)

func TestSet(t *testing.T) {
	s := set.New[int]()

	s.Add(1)
	Be(s.Has(1), t)
	s.Del(1)
	Be(!s.Has(1), t)
}
